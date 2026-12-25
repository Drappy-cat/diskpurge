"""
Persistent path whitelist (exclusions) manager for DiskPurge.
Protects user-chosen files or directories from future scans and cleanup batches.
"""

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class WhitelistManager:
    """Thread-safe persistent JSON manager for user-excluded paths."""

    DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "whitelist.json"

    def __init__(self, whitelist_file: Optional[str] = None):
        self.whitelist_file = Path(whitelist_file) if whitelist_file else self.DEFAULT_PATH
        self._lock = threading.Lock()

    @staticmethod
    def normalize_path(path: str) -> str:
        """Normalize a Windows path for consistent exact and prefix comparisons."""
        raw = str(path or "").strip()
        if not raw:
            return ""
        norm = os.path.normcase(os.path.normpath(raw))
        if len(norm) > 3:
            norm = norm.rstrip("\\")
        return norm

    def _load_unlocked(self) -> List[Dict[str, Any]]:
        if not self.whitelist_file.is_file():
            return []
        try:
            with open(self.whitelist_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                return [e for e in data if isinstance(e, dict) and e.get("norm_path")]
        except Exception:
            pass
        return []

    def _save_unlocked(self, entries: List[Dict[str, Any]]) -> None:
        self.whitelist_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.whitelist_file.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(entries, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, self.whitelist_file)

    def get_all(self) -> Dict[str, Any]:
        """Return all persisted whitelist entries."""
        with self._lock:
            entries = self._load_unlocked()
        return {
            "status": "success",
            "total": len(entries),
            "entries": entries,
        }

    def get_norm_set(self) -> Tuple[str, ...]:
        """Return normalized paths tuple for fast tight-loop filtering."""
        with self._lock:
            entries = self._load_unlocked()
        return tuple(e["norm_path"] for e in entries if e.get("norm_path"))

    @staticmethod
    def is_path_in_norms(path: str, norms: Tuple[str, ...]) -> bool:
        """Fast check whether path equals or sits inside any normalized whitelist path."""
        if not norms or not path:
            return False
        norm = WhitelistManager.normalize_path(path)
        if not norm:
            return False
        for w in norms:
            if w.endswith("\\"):
                if norm == w or norm.startswith(w):
                    return True
            else:
                if norm == w or norm.startswith(w + "\\"):
                    return True
        return False

    def is_excluded(self, path: str) -> bool:
        """Check whether path is excluded under current persisted rules."""
        return self.is_path_in_norms(path, self.get_norm_set())

    def add_path(self, path: str, reason: str = "") -> Dict[str, Any]:
        """Persist a file or directory path into the exclusion whitelist."""
        norm = self.normalize_path(path)
        if not norm:
            return {"status": "error", "message": "Path pengecualian tidak boleh kosong."}

        now = time.time()
        clean_path = os.path.normpath(str(path).strip())
        with self._lock:
            entries = self._load_unlocked()
            for existing in entries:
                if existing.get("norm_path") == norm:
                    return {
                        "status": "success",
                        "already_exists": True,
                        "message": f"Path sudah ada dalam daftar pengecualian: {clean_path}",
                        "entry": existing,
                        "total": len(entries),
                    }
            entry = {
                "id": f"wl_{int(now * 1000)}_{len(entries)}",
                "path": clean_path,
                "norm_path": norm,
                "reason": str(reason or "Ditandai agar tidak dihapus otomatis").strip(),
                "added_date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            }
            entries.insert(0, entry)
            self._save_unlocked(entries)
        return {
            "status": "success",
            "already_exists": False,
            "message": f"Ditambahkan ke pengecualian: {clean_path}",
            "entry": entry,
            "total": len(entries),
        }

    def remove_path(self, path: str) -> Dict[str, Any]:
        """Remove a path (by raw path, normalized path, or entry ID) from whitelist."""
        raw = str(path or "").strip()
        norm = self.normalize_path(raw)
        if not raw:
            return {"status": "error", "message": "Path atau ID wajib diisi."}
        with self._lock:
            entries = self._load_unlocked()
            filtered = [e for e in entries if e.get("norm_path") != norm and e.get("id") != raw]
            removed = len(entries) - len(filtered)
            if removed > 0:
                self._save_unlocked(filtered)
        return {
            "status": "success",
            "removed": removed,
            "total": len(filtered),
            "message": "Pengecualian dihapus." if removed > 0 else "Entri tidak ditemukan.",
        }

    def clear_all(self) -> Dict[str, Any]:
        """Clear all whitelisted exclusion rules."""
        with self._lock:
            self._save_unlocked([])
        return {
            "status": "success",
            "message": "Seluruh daftar pengecualian dikosongkan.",
            "total": 0,
        }
