"""
High-Speed 3-Stage SHA-256 Duplicate File Detector for Windows Multi-Drive Directories.
Stage 1: Group files by exact byte size (zero disk reads for unique sizes).
Stage 2: Compute fast partial hash (first 64 KB + last 64 KB) for same-size collisions.
Stage 3: Verify with full streaming SHA-256 hash only for partial-hash matches.
Supports scanning User Profile on C: as well as additional fixed drives and hidden folders.
"""

import hashlib
import os
import re
import stat
import string
import time
import ctypes
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple


COPY_NAME_PATTERN = re.compile(
    r"(?:\(\d+\)|[-_\s]+copy(?:\s*\d+)?|[-_\s]+salinan(?:\s*\d+)?|^copy\s+of\s+)",
    re.IGNORECASE,
)


def _format_size(bytes_val: int) -> str:
    if bytes_val < 1024:
        return f"{bytes_val} B"
    if bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    if bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    return f"{bytes_val / (1024 * 1024 * 1024):.2f} GB"


def _is_hidden_entry(name: str, st: Optional[os.stat_result] = None) -> bool:
    if name.startswith(".") or name.startswith("$"):
        return True
    if st is not None:
        attrs = getattr(st, "st_file_attributes", 0)
        hidden_flag = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
        if attrs & hidden_flag:
            return True
    return False


class DuplicateScanner:
    """Finds exact byte-for-byte duplicate files safely without false positives."""

    PARTIAL_CHUNK = 65536  # 64 KB head + 64 KB tail
    STREAM_CHUNK = 1048576  # 1 MB streaming buffer
    SKIP_DIRS = {
        "AppData", "node_modules", ".venv", "venv", ".git",
        "$RECYCLE.BIN", "$Recycle.Bin", "System Volume Information",
        "__pycache__", "Windows", "Program Files", "Program Files (x86)",
        "ProgramData", "Recovery", "WinSxS",
    }

    def __init__(self, user_profile: Optional[str] = None):
        self.user_profile = user_profile or os.environ.get("USERPROFILE", "C:\\Users\\Default")

    def default_folders(self) -> List[Tuple[str, str]]:
        return [
            ("Downloads", os.path.join(self.user_profile, "Downloads")),
            ("Documents", os.path.join(self.user_profile, "Documents")),
            ("Desktop", os.path.join(self.user_profile, "Desktop")),
            ("Videos", os.path.join(self.user_profile, "Videos")),
            ("Pictures", os.path.join(self.user_profile, "Pictures")),
            ("Music", os.path.join(self.user_profile, "Music")),
        ]

    def folders_for_drive(self, drive: str = "C:", include_hidden: bool = True) -> List[Tuple[str, str]]:
        """Build scan roots for C:, a specific fixed drive, or ALL fixed drives."""
        raw = str(drive or "C:").strip().upper()
        system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")

        def _non_system_roots(drv_root: str) -> List[Tuple[str, str]]:
            drv_label = drv_root[:2]
            roots: List[Tuple[str, str]] = []
            if not os.path.isdir(drv_root):
                return roots
            try:
                with os.scandir(drv_root) as it:
                    for e in it:
                        if not e.is_dir(follow_symlinks=False):
                            continue
                        if e.name in self.SKIP_DIRS or e.name.lower() in ("$recycle.bin", "system volume information", "recovery", "msocache"):
                            continue
                        if not include_hidden:
                            try:
                                st = e.stat(follow_symlinks=False)
                                if _is_hidden_entry(e.name, st):
                                    continue
                            except OSError:
                                pass
                        roots.append((f"{drv_label}\\{e.name}", e.path))
            except OSError:
                pass
            return roots

        if raw == "ALL":
            roots = list(self.default_folders())
            try:
                bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            except Exception:
                bitmask = 0
            candidates = [f"{string.ascii_uppercase[i]}:\\" for i in range(26) if bitmask & (1 << i)] if bitmask else ["C:\\"]
            for drv_root in candidates:
                try:
                    if ctypes.windll.kernel32.GetDriveTypeW(drv_root) != 3:
                        continue
                except Exception:
                    continue
                if drv_root[:2].upper() == system_drive:
                    continue
                roots.extend(_non_system_roots(drv_root))
            return roots

        drv_letter = raw[0] if raw and raw[0] in string.ascii_uppercase else "C"
        drv_label = f"{drv_letter}:"
        if drv_label == system_drive:
            return self.default_folders()
        return _non_system_roots(f"{drv_label}\\")

    @classmethod
    def _partial_hash(cls, path: str, size: int) -> Optional[str]:
        try:
            h = hashlib.sha256()
            h.update(size.to_bytes(8, "little"))
            with open(path, "rb") as f:
                head = f.read(cls.PARTIAL_CHUNK)
                h.update(head)
                if size > cls.PARTIAL_CHUNK:
                    seek_pos = max(cls.PARTIAL_CHUNK, size - cls.PARTIAL_CHUNK)
                    f.seek(seek_pos)
                    tail = f.read(cls.PARTIAL_CHUNK)
                    h.update(tail)
            return h.hexdigest()
        except (PermissionError, OSError):
            return None

    @classmethod
    def _full_sha256(cls, path: str) -> Optional[str]:
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(cls.STREAM_CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, OSError):
            return None

    @staticmethod
    def _original_rank_key(item: Dict[str, Any]) -> Tuple[int, int, int, float, int]:
        """
        Lower score = stronger candidate to KEEP as the original file:
          0) No '(1)' / '- Copy' suffix in filename
          1) Organized folder (Documents/Pictures/Music/Videos) preferred over Downloads
          2) Shorter filename length
          3) Older mtime (created/downloaded earlier)
          4) Shorter path length
        """
        name_stem = os.path.splitext(item["name"])[0]
        has_copy_marker = 1 if COPY_NAME_PATTERN.search(name_stem) else 0
        in_downloads = 1 if item.get("folder_group", "").lower() == "downloads" else 0
        return (
            has_copy_marker,
            in_downloads,
            len(item["name"]),
            item.get("modified_timestamp", 0.0),
            len(item["path"]),
        )

    def scan_duplicates(
        self,
        min_size_mb: float = 1.0,
        max_groups: int = 120,
        folders: Optional[List[Tuple[str, str]]] = None,
        max_depth: int = 5,
        drive: str = "ALL",
        include_hidden: bool = True,
    ) -> Dict[str, Any]:
        start_time = time.time()
        min_bytes = max(1, int(min_size_mb * 1024 * 1024))
        scan_roots = folders if folders is not None else self.folders_for_drive(drive=drive, include_hidden=include_hidden)

        # Stage 1: Group by exact file size
        by_size: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        total_scanned_files = 0
        skip_lower = {s.lower() for s in self.SKIP_DIRS}

        def _walk(curr_dir: str, group_name: str, depth: int, parent_hidden: bool):
            nonlocal total_scanned_files
            if depth > max_depth:
                return
            try:
                with os.scandir(curr_dir) as it:
                    for entry in it:
                        try:
                            if entry.name in self.SKIP_DIRS or entry.name.lower() in skip_lower:
                                continue
                            st = entry.stat(follow_symlinks=False)
                            item_hidden = parent_hidden or _is_hidden_entry(entry.name, st)
                            if not include_hidden and item_hidden:
                                continue
                            if entry.is_file(follow_symlinks=False):
                                total_scanned_files += 1
                                if st.st_size >= min_bytes:
                                    ext = os.path.splitext(entry.name)[1].lower() or "file"
                                    drv = f"{entry.path[0].upper()}:" if len(entry.path) >= 2 and entry.path[1] == ":" else "C:"
                                    by_size[st.st_size].append({
                                        "name": entry.name,
                                        "path": entry.path,
                                        "directory": curr_dir,
                                        "folder_group": group_name,
                                        "drive": drv,
                                        "is_hidden": item_hidden,
                                        "size_bytes": st.st_size,
                                        "size_formatted": _format_size(st.st_size),
                                        "extension": ext,
                                        "modified_timestamp": st.st_mtime,
                                        "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                                    })
                            elif entry.is_dir(follow_symlinks=False):
                                _walk(entry.path, group_name, depth + 1, item_hidden)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for group_name, folder_path in scan_roots:
            if folder_path and os.path.exists(folder_path):
                try:
                    st_root = os.stat(folder_path)
                    root_hidden = _is_hidden_entry(os.path.basename(folder_path), st_root)
                except OSError:
                    root_hidden = False
                _walk(folder_path, group_name, 0, root_hidden)

        # Stage 2: Partial hash on size-collision buckets
        by_partial: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for sz, items in by_size.items():
            if len(items) < 2:
                continue
            for item in items:
                ph = self._partial_hash(item["path"], sz)
                if ph:
                    by_partial[ph].append(item)

        # Stage 3: Full SHA-256 verification on partial-hash collisions
        by_full: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for ph, items in by_partial.items():
            if len(items) < 2:
                continue
            for item in items:
                fh = self._full_sha256(item["path"])
                if fh:
                    item["sha256"] = fh
                    by_full[fh].append(item)

        # Build duplicate groups & rank original vs copies
        groups: List[Dict[str, Any]] = []
        total_duplicate_files = 0
        reclaimable_bytes = 0

        for fh, items in by_full.items():
            if len(items) < 2:
                continue

            items.sort(key=self._original_rank_key)
            file_sz = items[0]["size_bytes"]
            wasted = file_sz * (len(items) - 1)
            reclaimable_bytes += wasted
            total_duplicate_files += len(items) - 1

            enriched_files = []
            for idx, item in enumerate(items):
                is_original = idx == 0
                enriched_files.append({
                    **item,
                    "role": "original" if is_original else "duplicate",
                    "is_keep_recommended": is_original,
                    "safety": "risky" if is_original else "safe",
                    "safety_emoji": "",
                    "safety_label": "Asli (Simpan)" if is_original else "Salinan Duplikat (Aman)",
                    "safety_reason": (
                        "File asli yang disarankan untuk dipertahankan."
                        if is_original
                        else f"Identik 100% (SHA-256 sama) dengan {items[0]['name']}."
                    ),
                })

            groups.append({
                "group_id": fh[:12],
                "sha256": fh,
                "sha256_short": fh[:12],
                "primary_name": items[0]["name"],
                "extension": items[0]["extension"],
                "size_bytes": file_sz,
                "size_formatted": _format_size(file_sz),
                "wasted_bytes": wasted,
                "wasted_formatted": _format_size(wasted),
                "count": len(items),
                "files": enriched_files,
            })

        groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
        truncated = len(groups) > max_groups
        groups = groups[:max_groups]

        return {
            "status": "success",
            "drive": drive,
            "include_hidden": include_hidden,
            "scan_duration_sec": round(time.time() - start_time, 2),
            "min_size_mb": min_size_mb,
            "total_scanned_files": total_scanned_files,
            "total_groups": len(groups),
            "total_duplicate_files": total_duplicate_files,
            "reclaimable_bytes": reclaimable_bytes,
            "reclaimable_formatted": _format_size(reclaimable_bytes),
            "truncated": truncated,
            "groups": groups,
        }
