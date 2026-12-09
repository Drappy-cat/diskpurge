"""
Core high-performance scanning and safe cleaning engine for Windows Disk C.
Designed for maximum safety, accuracy, speed, granular safety classification,
and real usage-frequency intelligence.
"""

import os
import sys
import heapq
import shutil
import string
import time
import subprocess
import ctypes
from ctypes import wintypes
from typing import Dict, List, Any, Optional, Tuple, Callable
import concurrent.futures

from core.analyzer import (
    SAFETY_TIERS,
    USAGE_TIERS,
    UsageTelemetryEngine,
    SafetyClassifier,
    SoftwareAnalyzer,
    StartupAnalyzer,
    _format_age,
)
from core.duplicates import DuplicateScanner
from core.history import HistoryManager


# Windows Recycle Bin API helper
class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.DWORD),
        ('i64Size', ctypes.c_int64),
        ('i64NumItems', ctypes.c_int64),
    ]


def is_admin() -> bool:
    """Check if the current process is running with Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def restart_as_admin() -> bool:
    """Relaunch the current script with elevated Administrator privileges."""
    try:
        script = os.path.abspath(sys.argv[0])
        params = f'"{script}"'
        if len(sys.argv) > 1:
            params += ' ' + ' '.join(f'"{a}"' for a in sys.argv[1:])
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return ret > 32
    except Exception:
        return False


def _normalize_drive_root(drive: Optional[str] = "C:\\") -> str:
    """Normalize drive identifier ('C', 'c:', 'D:\\') into 'X:\\'."""
    raw = str(drive or "C:\\").strip()
    if not raw:
        return "C:\\"
    letter = raw[0].upper()
    if letter not in string.ascii_uppercase:
        return "C:\\"
    return f"{letter}:\\"


def get_disk_info(drive: str = "C:\\") -> Dict[str, Any]:
    """Get total, used, free space for any Windows drive in bytes and GB."""
    drive_root = _normalize_drive_root(drive)
    drive_label = drive_root[:2]
    try:
        total, used, free = shutil.disk_usage(drive_root)
        pct_used = (used / total) * 100 if total > 0 else 0
        status = "normal"
        if free < 3 * (1024**3):
            status = "critical"
        elif free < 10 * (1024**3):
            status = "warning"

        return {
            "drive": drive_label,
            "root": drive_root,
            "total_bytes": total,
            "used_bytes": used,
            "free_bytes": free,
            "percent_used": round(pct_used, 1),
            "total_gb": round(total / (1024**3), 2),
            "used_gb": round(used / (1024**3), 2),
            "free_gb": round(free / (1024**3), 2),
            "status": status,
            "is_admin": is_admin()
        }
    except Exception as e:
        return {
            "drive": drive_label,
            "root": drive_root,
            "error": str(e),
            "total_gb": 0,
            "used_gb": 0,
            "free_gb": 0,
            "percent_used": 0,
            "status": "unknown",
            "is_admin": is_admin()
        }


def get_disk_c_info() -> Dict[str, Any]:
    """Backward-compatible wrapper returning capacity stats for Local Disk (C:)."""
    return get_disk_info("C:\\")


def get_available_drives() -> List[Dict[str, Any]]:
    """Enumerate available fixed Windows local drives (e.g. C:, D:, E:) with labels and usage stats."""
    drives: List[Dict[str, Any]] = []
    system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    except Exception:
        bitmask = 0

    candidates = [f"{string.ascii_uppercase[i]}:\\" for i in range(26) if bitmask & (1 << i)] if bitmask else ["C:\\"]
    for root in candidates:
        try:
            # 3 == DRIVE_FIXED (skip optical/disconnected network drives)
            dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
            if dtype != 3:
                continue
        except Exception:
            if root != "C:\\":
                continue

        vol_buf = ctypes.create_unicode_buffer(128)
        label = ""
        try:
            ctypes.windll.kernel32.GetVolumeInformationW(root, vol_buf, 128, None, None, None, None, 0)
            label = vol_buf.value.strip()
        except Exception:
            pass

        info = get_disk_info(root)
        if info.get("status") == "unknown" and info.get("total_gb", 0) == 0:
            continue
        info["label"] = label or ("Local Disk" if info["drive"] == system_drive else "Data Drive")
        info["is_system"] = (info["drive"] == system_drive)
        drives.append(info)

    return drives or [get_disk_info("C:\\")]


def get_recycle_bin_info(drive: Optional[str] = "C:\\") -> Dict[str, Any]:
    """Query Windows Recycle Bin for the given drive (default C:\\)."""
    drive_root = _normalize_drive_root(drive) if drive else None
    try:
        rbinfo = SHQUERYRBINFO()
        rbinfo.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        res = ctypes.windll.shell32.SHQueryRecycleBinW(drive_root, ctypes.byref(rbinfo))
        if res == 0:
            return {
                "drive": (drive_root[:2] if drive_root else "ALL"),
                "items": rbinfo.i64NumItems,
                "size_bytes": rbinfo.i64Size,
                "size_mb": round(rbinfo.i64Size / (1024**2), 2),
                "size_gb": round(rbinfo.i64Size / (1024**3), 2),
                "size_formatted": JunkScanner.format_size(rbinfo.i64Size)
            }
    except Exception:
        pass
    return {"drive": (drive_root[:2] if drive_root else "ALL"), "items": 0, "size_bytes": 0, "size_mb": 0, "size_gb": 0, "size_formatted": "0 B"}


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", wintypes.LPVOID),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def send_to_recycle_bin(path: str) -> Tuple[bool, str]:
    """
    Safely move a file or folder to the Windows Recycle Bin using SHFileOperationW
    (FO_DELETE + FOF_ALLOWUNDO) so the user can restore it if needed.
    Returns (success, error_message).
    """
    try:
        if not path or not os.path.exists(path):
            return False, "Path tidak ditemukan"
        norm = os.path.abspath(os.path.normpath(path))
        # Double-null terminated buffer required by SHFileOperationW
        p_from_buf = ctypes.create_unicode_buffer(norm + "\0")
        op = SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = 0x0003  # FO_DELETE
        op.pFrom = ctypes.cast(p_from_buf, wintypes.LPCWSTR)
        op.pTo = None
        # FOF_SILENT (0x0004) | FOF_NOCONFIRMATION (0x0010) | FOF_ALLOWUNDO (0x0040) | FOF_NOERRORUI (0x0400)
        op.fFlags = 0x0004 | 0x0010 | 0x0040 | 0x0400
        op.fAnyOperationsAborted = False
        op.hNameMappings = None
        op.lpszProgressTitle = None

        res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if res == 0 and not op.fAnyOperationsAborted:
            return True, ""
        return False, f"SHFileOperationW error code {res}"
    except Exception as e:
        return False, str(e)


def empty_recycle_bin(drive: Optional[str] = "C:\\") -> bool:
    """Empty Windows Recycle Bin without prompt or sound for the given drive."""
    drive_root = _normalize_drive_root(drive) if drive else None
    try:
        SHERB_NOCONFIRMATION = 0x00000001
        SHERB_NOPROGRESSUI = 0x00000002
        SHERB_NOSOUND = 0x00000004
        flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, drive_root, flags)
        return res == 0
    except Exception:
        return False


class WindowsSystemOptimizer:
    """
    Advanced Windows System optimization utilities:
    - DISM Component Store (WinSxS) Cleanup
    - Hibernation (hiberfil.sys) Optimizer & Size Halver
    - Windows Built-in Cleanmgr Launcher
    """
    @staticmethod
    def get_hibernation_info() -> Dict[str, Any]:
        """Check hibernation status and hiberfil.sys size on C:"""
        hiber_path = r"C:\hiberfil.sys"
        exists = os.path.exists(hiber_path)
        size_bytes = 0
        if exists:
            try:
                size_bytes = os.path.getsize(hiber_path)
            except Exception:
                size_bytes = 8 * (1024**3)

        return {
            "enabled": exists or size_bytes > 0,
            "path": hiber_path,
            "size_bytes": size_bytes,
            "size_gb": round(size_bytes / (1024**3), 2),
            "size_formatted": JunkScanner.format_size(size_bytes),
            "can_optimize": True,
            "recommendation": (
                "Jika Anda menggunakan PC Desktop atau hanya menggunakan Sleep/Shutdown, "
                "menonaktifkan Hibernate akan langsung membebaskan ruang disk seketika tanpa risiko crash."
            )
        }

    @staticmethod
    def set_hibernation(mode: str) -> Dict[str, Any]:
        if not is_admin():
            return {
                "status": "error",
                "message": "Pengaturan Hibernate memerlukan hak akses Administrator. Jalankan aplikasi sebagai Admin."
            }

        cmd = ["powercfg", "-h"]
        if mode == "off":
            cmd.append("off")
        elif mode == "reduced":
            cmd = ["powercfg", "-h", "/type", "reduced"]
        elif mode == "on":
            cmd.append("on")
        else:
            return {"status": "error", "message": f"Mode {mode} tidak valid."}

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if res.returncode == 0:
                time.sleep(0.5)
                return {
                    "status": "success",
                    "mode": mode,
                    "message": f"Hibernation berhasil diubah ke mode '{mode}'.",
                    "hibernation_info": WindowsSystemOptimizer.get_hibernation_info(),
                    "new_disk_info": get_disk_c_info()
                }
            return {
                "status": "error",
                "message": res.stderr.strip() or res.stdout.strip() or f"Gagal menjalankan powercfg ({res.returncode})"
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    @staticmethod
    def run_dism_cleanup() -> Dict[str, Any]:
        if not is_admin():
            return {
                "status": "error",
                "message": "DISM Cleanup memerlukan hak Administrator. Silakan klik tombol 'Jadikan Admin'."
            }

        cmd = ["Dism.exe", "/online", "/Cleanup-Image", "/StartComponentCleanup"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if res.returncode == 0:
                return {
                    "status": "success",
                    "message": "Pembersihan komponen Windows Update (DISM WinSxS) berhasil diselesaikan!",
                    "output": res.stdout,
                    "new_disk_info": get_disk_c_info()
                }
            return {
                "status": "error",
                "message": res.stderr.strip() or res.stdout.strip() or f"DISM keluar dengan kode {res.returncode}",
                "output": res.stdout
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Proses DISM melebihi batas waktu (5 menit)."}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    @staticmethod
    def launch_cleanmgr() -> bool:
        try:
            subprocess.Popen(["cleanmgr.exe", "/d", "C:"], shell=False)
            return True
        except Exception:
            return False

    @staticmethod
    def get_summary() -> Dict[str, Any]:
        return {
            "is_admin": is_admin(),
            "hibernation": WindowsSystemOptimizer.get_hibernation_info(),
            "disk": get_disk_c_info()
        }


class StorageAnalyzer:
    """
    Deep multi-drive disk usage analyzer with Safety & Usage Activity classification.
    Helps users immediately distinguish protected system folders from cleanable user/cache folders.
    """
    @classmethod
    def analyze_drive(cls, drive: str = "C:\\") -> Dict[str, Any]:
        drive_root = _normalize_drive_root(drive)
        drive_label = drive_root[:2]
        disk = get_disk_info(drive_root)
        total_used = disk.get("used_bytes", 1)
        user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Default")
        now = time.time()

        if drive_label == "C:":
            c_roots = [
                ("Windows (Sistem Operasi)", r"C:\Windows", "do_not_delete", "Folder inti OS Windows. Jangan dihapus manual — gunakan DISM / Alat Sistem."),
                ("Program Files (64-bit)", r"C:\Program Files", "do_not_delete", "Binary aplikasi 64-bit. Gunakan tab 'Software & Aplikasi' untuk uninstall resmi."),
                ("Program Files (x86)", r"C:\Program Files (x86)", "do_not_delete", "Binary aplikasi 32-bit. Gunakan tab 'Software & Aplikasi' untuk uninstall resmi."),
                ("ProgramData", r"C:\ProgramData", "caution", "Data bersama aplikasi (NVIDIA, Blackmagic, Package Cache). Hanya bersihkan subfolder cache."),
                ("Users (Data Pengguna)", r"C:\Users", "caution", "Berisi profil, dokumen pribadi, dan AppData cache pengguna."),
                ("Laragon / Web Server", r"C:\laragon", "caution", "Server lokal & proyek web. Periksa proyek lama sebelum hapus."),
                ("Xbox & Games", r"C:\XboxGames", "caution", "Instalasi game Microsoft Store / Xbox."),
            ]

            user_folders = [
                ("AppData Local (Cache & Data)", os.path.join(user_profile, "AppData", "Local"), "safe", "Banyak menyimpan cache aplikasi, npm, pip, browser. Aman dibersihkan via tab Sampah & Cache."),
                ("AppData Roaming", os.path.join(user_profile, "AppData", "Roaming"), "caution", "Menyimpan pengaturan aplikasi dan sebagian cache (VS Code, Discord, Canva)."),
                (".gradle (Android/Java Cache)", os.path.join(user_profile, ".gradle"), "safe", "Cache kompilasi Gradle. Aman dibersihkan, akan diunduh ulang saat build."),
                (".cargo & .rustup (Rust)", os.path.join(user_profile, ".rustup"), "caution", "Toolchain Rust. Cache registry Cargo aman dihapus, tetapi toolchain perlu diunduh ulang."),
                ("Downloads (Unduhan)", os.path.join(user_profile, "Downloads"), "caution", "Sering menumpuk installer lama (.exe/.iso) dan arsip ZIP. Cek di tab File Raksasa."),
                ("Videos (Video)", os.path.join(user_profile, "Videos"), "caution", "File video/rekaman layar berukuran besar. Pertimbangkan pindah ke Drive D:/E:."),
                ("Documents (Dokumen)", os.path.join(user_profile, "Documents"), "risky", "Dokumen pribadi & folder proyek. Periksa dengan teliti sebelum menghapus."),
                ("Desktop (Layar Utama)", os.path.join(user_profile, "Desktop"), "risky", "File aktif di layar utama."),
                ("Pictures (Gambar)", os.path.join(user_profile, "Pictures"), "risky", "Foto dan tangkapan layar pribadi."),
            ]
        else:
            c_roots = []
            user_folders = []
            if os.path.isdir(drive_root):
                try:
                    with os.scandir(drive_root) as it:
                        for e in it:
                            if not e.is_dir(follow_symlinks=False):
                                continue
                            if e.name.lower() in ("$recycle.bin", "system volume information", "recovery", "msocache"):
                                continue
                            safety, desc = cls._classify_folder_safety(e.path, is_dir=True)
                            c_roots.append((e.name, e.path, safety, desc))
                except OSError:
                    pass
            # Group notable top directories or cache-named subdirs for secondary panel consistency
            c_roots = c_roots[:24]

        def _scan_dir_stats(entry_tuple: Tuple[str, str, str, str]) -> Optional[Dict[str, Any]]:
            label, path, safety, desc = entry_tuple
            if not os.path.exists(path):
                return None
            total = 0
            file_count = 0
            newest_mtime = 0.0
            max_depth = 3
            max_files = 25000

            def _walk(curr: str, depth: int):
                nonlocal total, file_count, newest_mtime
                if depth > max_depth or file_count >= max_files:
                    return
                try:
                    with os.scandir(curr) as it:
                        for e in it:
                            if file_count >= max_files:
                                return
                            try:
                                if e.is_file(follow_symlinks=False):
                                    st = e.stat(follow_symlinks=False)
                                    total += st.st_size
                                    file_count += 1
                                    if st.st_mtime > newest_mtime:
                                        newest_mtime = st.st_mtime
                                elif e.is_dir(follow_symlinks=False):
                                    _walk(e.path, depth + 1)
                            except (PermissionError, OSError):
                                pass
                except (PermissionError, OSError):
                    pass

            _walk(path, 0)
            pct = round((total / total_used) * 100, 1) if total_used > 0 else 0
            tier = SAFETY_TIERS[safety]
            usage = SafetyClassifier.classify_file_usage(newest_mtime, now=now) if newest_mtime > 0 else {
                "usage_level": "unused", "usage_label": "Tidak diketahui", "usage_emoji": "📁", "age_label": "-"
            }
            return {
                "name": label,
                "path": path,
                "size_bytes": total,
                "size_formatted": JunkScanner.format_size(total),
                "percent_of_used": pct,
                "safety": safety,
                "safety_label": tier["label"],
                "safety_emoji": tier["badge_emoji"],
                "description": desc,
                "usage_level": usage["usage_level"],
                "usage_label": usage["usage_label"],
                "usage_emoji": usage["usage_emoji"],
                "age_label": usage["age_label"],
                "is_estimated": file_count >= max_files,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            root_items = [r for r in ex.map(_scan_dir_stats, c_roots) if r is not None]
            user_items = [r for r in ex.map(_scan_dir_stats, user_folders) if r is not None]

        root_items.sort(key=lambda x: x["size_bytes"], reverse=True)
        user_items.sort(key=lambda x: x["size_bytes"], reverse=True)

        return {
            "status": "success",
            "drive": drive_label,
            "is_system_drive": (drive_label == "C:"),
            "disk": disk,
            "root_folders": root_items,
            "user_folders": user_items
        }

    @classmethod
    def analyze_c_drive(cls) -> Dict[str, Any]:
        """Backward-compatible wrapper analyzing Local Disk (C:)."""
        return cls.analyze_drive("C:\\")

    @staticmethod
    def _classify_folder_safety(full_path: str, is_dir: bool = True) -> Tuple[str, str]:
        """Classify safety level and guidance for an arbitrary inspected path."""
        norm = os.path.normpath(full_path).lower()
        base = os.path.basename(norm)

        critical_exact = (
            r"c:\windows", r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows\winsxs",
            r"c:\windows\boot", r"c:\windows\installer", r"c:\windows\assembly",
            r"c:\windows\servicing", r"c:\program files", r"c:\program files (x86)",
            r"c:\recovery", r"c:\system volume information", r"c:\boot",
        )
        for c in critical_exact:
            if norm == c or (c in (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows\winsxs", r"c:\windows\boot") and norm.startswith(c + "\\")):
                return "do_not_delete", "Folder inti sistem operasi atau instalasi aplikasi. Jangan dihapus manual!"

        if norm.endswith(".vhdx") or norm.endswith(".vhd"):
            return "caution", "Virtual Disk Docker/WSL2. Jangan hapus langsung; gunakan `docker system prune` atau `Optimize-VHD`."

        if base in ("temp", "tmp", "crashdumps", "minidump", "d3dscache", "dxcache", "glcache", "logs", "sessionlogs"):
            return "very_safe", "Folder temporer, log, atau shader cache — sangat aman dibersihkan."

        if any(tok in base for tok in ("cache", "ota-artifacts", "downloader", "npm-cache", "go-build", "ms-playwright")):
            return "safe", "Folder cache atau arsip installer lama — aman dibersihkan dan dapat dibuat ulang."

        if base in ("documents", "desktop", "pictures", "music", "onedrive"):
            return "risky", "Folder data pribadi pengguna. Periksa isinya dengan teliti."

        if not is_dir and os.path.splitext(base)[1] in (".sys", ".dll", ".exe"):
            return "caution", "File biner atau sistem. Pastikan bukan bagian program aktif sebelum menghapus."

        return "caution", "Telusuri sub-folder lebih dalam sebelum memutuskan untuk membersihkan."

    @classmethod
    def inspect_folder(cls, target_path: str, max_children: int = 40) -> Dict[str, Any]:
        """
        Interactive drill-down folder inspector.
        Measures direct child folders & largest files inside `target_path` concurrently.
        """
        if not target_path:
            return {"status": "error", "message": "Path target tidak boleh kosong."}

        norm = os.path.normpath(target_path)
        if len(norm) == 2 and norm[1] == ":":
            norm += "\\"

        if not os.path.isdir(norm):
            return {"status": "error", "message": f"Direktori tidak ditemukan: {target_path}"}

        now = time.time()
        children_dirs: List[Tuple[str, str, float]] = []
        direct_files: List[Dict[str, Any]] = []
        direct_files_total = 0

        try:
            with os.scandir(norm) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if e.name in ("$Recycle.Bin", "System Volume Information"):
                                continue
                            st = e.stat(follow_symlinks=False)
                            children_dirs.append((e.name, e.path, st.st_mtime))
                        elif e.is_file(follow_symlinks=False):
                            st = e.stat(follow_symlinks=False)
                            direct_files_total += st.st_size
                            safety, desc = cls._classify_folder_safety(e.path, is_dir=False)
                            tier = SAFETY_TIERS[safety]
                            usage = SafetyClassifier.classify_file_usage(st.st_mtime, now=now)
                            direct_files.append({
                                "name": e.name,
                                "path": e.path,
                                "is_dir": False,
                                "size_bytes": st.st_size,
                                "size_formatted": JunkScanner.format_size(st.st_size),
                                "safety": safety,
                                "safety_label": tier["label"],
                                "safety_emoji": tier["badge_emoji"],
                                "description": desc,
                                "usage_level": usage["usage_level"],
                                "usage_label": usage["usage_label"],
                                "usage_emoji": usage["usage_emoji"],
                                "age_label": usage["age_label"],
                                "is_estimated": False,
                            })
                    except (PermissionError, FileNotFoundError, OSError):
                        pass
        except (PermissionError, OSError) as e:
            return {"status": "error", "message": f"Tidak dapat mengakses direktori: {e}"}

        def _measure_child_dir(info: Tuple[str, str, float]) -> Dict[str, Any]:
            name, path, fallback_mtime = info
            total = 0
            count = 0
            newest = fallback_mtime
            max_depth = 3
            max_files = 18000

            def _walk(curr: str, depth: int):
                nonlocal total, count, newest
                if depth > max_depth or count >= max_files:
                    return
                try:
                    with os.scandir(curr) as sub_it:
                        for se in sub_it:
                            if count >= max_files:
                                return
                            try:
                                if se.is_file(follow_symlinks=False):
                                    st = se.stat(follow_symlinks=False)
                                    total += st.st_size
                                    count += 1
                                    if st.st_mtime > newest:
                                        newest = st.st_mtime
                                elif se.is_dir(follow_symlinks=False):
                                    _walk(se.path, depth + 1)
                            except (PermissionError, FileNotFoundError, OSError):
                                pass
                except (PermissionError, OSError):
                    pass

            _walk(path, 0)
            safety, desc = cls._classify_folder_safety(path, is_dir=True)
            tier = SAFETY_TIERS[safety]
            usage = SafetyClassifier.classify_file_usage(newest, now=now)
            return {
                "name": name,
                "path": path,
                "is_dir": True,
                "size_bytes": total,
                "size_formatted": JunkScanner.format_size(total),
                "safety": safety,
                "safety_label": tier["label"],
                "safety_emoji": tier["badge_emoji"],
                "description": desc,
                "usage_level": usage["usage_level"],
                "usage_label": usage["usage_label"],
                "usage_emoji": usage["usage_emoji"],
                "age_label": usage["age_label"],
                "is_estimated": count >= max_files,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            dir_results = list(ex.map(_measure_child_dir, children_dirs))

        combined = dir_results + direct_files
        total_bytes = sum(x["size_bytes"] for x in dir_results) + direct_files_total
        for item in combined:
            item["percent_of_parent"] = round((item["size_bytes"] / total_bytes) * 100, 1) if total_bytes > 0 else 0

        combined.sort(key=lambda x: x["size_bytes"], reverse=True)
        combined = combined[:max_children]

        # Build breadcrumbs
        drive, tail = os.path.splitdrive(norm)
        breadcrumbs = [{"name": drive + "\\", "path": drive + "\\"}] if drive else []
        acc = drive + "\\" if drive else ""
        for part in [p for p in tail.split(os.sep) if p]:
            acc = os.path.join(acc, part)
            breadcrumbs.append({"name": part, "path": acc})

        parent_path = os.path.dirname(norm) if len(breadcrumbs) > 1 else None

        return {
            "status": "success",
            "path": norm,
            "parent_path": parent_path,
            "breadcrumbs": breadcrumbs,
            "total_bytes": total_bytes,
            "size_formatted": JunkScanner.format_size(total_bytes),
            "items": combined,
        }


class DependencyScanner:
    """
    Project dependencies scanner (node_modules, .venv, target, build).
    Inspects parent project source activity so developers immediately distinguish
    ACTIVE projects (recently edited) from DORMANT projects (safe to clean).
    """
    @staticmethod
    def scan_dependencies(max_results: int = 60) -> Dict[str, Any]:
        user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Default")
        search_dirs = [
            os.path.join(user_profile, "Documents"),
            os.path.join(user_profile, "Desktop"),
            os.path.join(user_profile, "IdeaProjects"),
            os.path.join(user_profile, "PycharmProjects"),
            r"C:\laragon\www",
        ]

        found_items = []
        total_bytes = 0
        now = time.time()

        def _calc_folder_size(p: str, max_files: int = 25000) -> Tuple[int, int]:
            sz = 0
            cnt = 0
            try:
                for root, dirs, files in os.walk(p):
                    for f in files:
                        try:
                            sz += os.path.getsize(os.path.join(root, f))
                            cnt += 1
                        except OSError:
                            pass
                    if cnt > max_files:
                        break
            except OSError:
                pass
            return sz, cnt

        def _project_latest_source_mtime(project_dir: str) -> float:
            """Find the most recent modification time of actual project files (ignoring node_modules/.venv/.git)."""
            latest = 0.0
            skip = {"node_modules", ".venv", "venv", "env", ".git", "__pycache__", "dist", "build", ".next"}
            try:
                with os.scandir(project_dir) as it:
                    for e in it:
                        if e.name in skip:
                            continue
                        try:
                            mt = e.stat(follow_symlinks=False).st_mtime
                            if mt > latest:
                                latest = mt
                            if e.is_dir(follow_symlinks=False):
                                with os.scandir(e.path) as sub:
                                    for se in sub:
                                        if se.name in skip:
                                            continue
                                        try:
                                            smt = se.stat(follow_symlinks=False).st_mtime
                                            if smt > latest:
                                                latest = smt
                                        except OSError:
                                            pass
                        except OSError:
                            pass
            except OSError:
                pass
            return latest

        for base in search_dirs:
            if not os.path.exists(base):
                continue
            try:
                with os.scandir(base) as it:
                    for project_entry in it:
                        if not project_entry.is_dir(follow_symlinks=False):
                            continue
                        try:
                            with os.scandir(project_entry.path) as sub_it:
                                for sub in sub_it:
                                    if sub.is_dir(follow_symlinks=False):
                                        dep_type = None
                                        reinstall_cmd = ""
                                        if sub.name == "node_modules":
                                            dep_type = "Node.js (node_modules)"
                                            reinstall_cmd = "npm install"
                                        elif sub.name in (".venv", "venv", "env"):
                                            dep_type = "Python Virtualenv"
                                            reinstall_cmd = "pip install -r requirements.txt"

                                        if dep_type:
                                            sz, cnt = _calc_folder_size(sub.path)
                                            if sz > 10 * (1024**2):
                                                dep_mtime = sub.stat(follow_symlinks=False).st_mtime
                                                proj_mtime = _project_latest_source_mtime(project_entry.path) or dep_mtime
                                                usage = SafetyClassifier.classify_file_usage(proj_mtime, now=now)
                                                days = usage["days_unused"]

                                                if days >= 30:
                                                    safety = "safe"
                                                    safety_reason = f"Proyek tidak aktif selama {usage['age_label']}. Sangat aman dihapus & bisa diinstal ulang via `{reinstall_cmd}`."
                                                    rec, rec_label = "prioritize_clean", "Proyek Dormant — Prioritas Hapus"
                                                elif days >= 8:
                                                    safety = "safe"
                                                    safety_reason = f"Proyek terakhir diubah {usage['age_label']}. Aman dibersihkan jika sedang tidak dikerjakan."
                                                    rec, rec_label = "safe_to_clean", "Aman Dibersihkan"
                                                else:
                                                    safety = "caution"
                                                    safety_reason = f"Proyek AKTIF (terakhir diedit {usage['age_label']}). Jika dihapus, Anda perlu menjalankan `{reinstall_cmd}` lagi."
                                                    rec, rec_label = "review_first", "Proyek Aktif — Hati-hati"

                                                tier = SAFETY_TIERS[safety]
                                                total_bytes += sz
                                                found_items.append({
                                                    "id": f"dep_{len(found_items)}",
                                                    "name": f"{project_entry.name} / {sub.name}",
                                                    "project_name": project_entry.name,
                                                    "dependency_type": dep_type,
                                                    "path": sub.path,
                                                    "size_bytes": sz,
                                                    "size_formatted": JunkScanner.format_size(sz),
                                                    "file_count": cnt,
                                                    "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(proj_mtime)),
                                                    "modified_timestamp": proj_mtime,
                                                    "safety": safety,
                                                    "safety_rank": tier["rank"],
                                                    "safety_score": tier["score"],
                                                    "safety_label": tier["label"],
                                                    "safety_emoji": tier["badge_emoji"],
                                                    "safety_reason": safety_reason,
                                                    "delete_impact": f"Dapat dikembalikan kapan saja dengan `{reinstall_cmd}`.",
                                                    "recommendation": rec,
                                                    "recommendation_label": rec_label,
                                                    **usage,
                                                })
                        except (PermissionError, OSError):
                            pass
            except (PermissionError, OSError):
                pass

        found_items.sort(key=lambda x: x["size_bytes"], reverse=True)
        return {
            "status": "success",
            "total_items": len(found_items),
            "total_bytes": total_bytes,
            "size_formatted": JunkScanner.format_size(total_bytes),
            "items": found_items[:max_results]
        }


class JunkScanner:
    def __init__(self):
        self.user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Default")
        self.local_appdata = os.environ.get("LOCALAPPDATA", os.path.join(self.user_profile, "AppData", "Local"))
        self.appdata = os.environ.get("APPDATA", os.path.join(self.user_profile, "AppData", "Roaming"))
        self.temp_dir = os.environ.get("TEMP", os.path.join(self.local_appdata, "Temp"))
        self.windir = os.environ.get("WINDIR", "C:\\Windows")
        self.programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
        self.telemetry = UsageTelemetryEngine()
        self.software_analyzer = SoftwareAnalyzer(telemetry=self.telemetry)
        self.startup_analyzer = StartupAnalyzer(telemetry=self.telemetry)

    @staticmethod
    def _discover_browser_cache_paths(user_data_dir: str, include_service_worker: bool = True) -> List[str]:
        """Discover cache directories across Default, Profile 1, Profile 2, Guest Profile, etc."""
        discovered: List[str] = []
        if not user_data_dir or not os.path.isdir(user_data_dir):
            return discovered

        profile_dirs: List[str] = []
        try:
            with os.scandir(user_data_dir) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False):
                        if e.name == "Default" or e.name.startswith("Profile ") or e.name == "Guest Profile":
                            profile_dirs.append(e.path)
        except OSError:
            pass

        if not profile_dirs:
            profile_dirs = [os.path.join(user_data_dir, "Default")]

        sub_caches = ["Cache", "Code Cache", "GPUCache"]
        if include_service_worker:
            sub_caches.append(os.path.join("Service Worker", "CacheStorage"))

        for prof in profile_dirs:
            for sub in sub_caches:
                discovered.append(os.path.join(prof, sub))
        return discovered

    @staticmethod
    def _discover_jetbrains_cache_paths(local_appdata: str) -> List[str]:
        """Discover JetBrains IDE caches and logs in AppData\\Local (never touches Roaming config)."""
        jb_root = os.path.join(local_appdata, "JetBrains")
        found: List[str] = []
        if not os.path.isdir(jb_root):
            return found
        try:
            with os.scandir(jb_root) as it:
                for ide_dir in it:
                    if ide_dir.is_dir(follow_symlinks=False):
                        for sub in ("caches", "log", "tmp"):
                            cand = os.path.join(ide_dir.path, sub)
                            if os.path.isdir(cand):
                                found.append(cand)
        except OSError:
            pass
        return found

    def get_scan_targets(self) -> Dict[str, Dict[str, Any]]:
        """
        Define known junk, cache, and log paths with granular safety explanations,
        delete impact descriptions, and owning software telemetry tags.
        """
        targets = {
            # =========================================================================
            # 1. System & Windows Temp Files (Sangat Aman)
            # =========================================================================
            "user_temp": {
                "name": "User Temp Files (%TEMP%)",
                "category": "temp",
                "safety": "very_safe",
                "description": "File temporary aplikasi dan software pengguna yang sudah ditutup.",
                "safety_reason": "100% file sementara aplikasi. File yang masih aktif dipakai otomatis dilewati.",
                "delete_impact": "Nol dampak negatif. Windows & aplikasi langsung membuat file temp baru bila perlu.",
                "paths": [self.temp_dir],
                "max_depth": 5
            },
            "windows_temp": {
                "name": "Windows System Temp",
                "category": "temp",
                "safety": "very_safe",
                "description": "File temporary sistem operasi Windows.",
                "safety_reason": "Folder sementara resmi milik Windows — bukan file sistem inti.",
                "delete_impact": "Nol risiko crash. File yang sedang terkunci otomatis dilewati.",
                "paths": [os.path.join(self.windir, "Temp")],
                "max_depth": 5
            },
            "directx_cache": {
                "name": "DirectX & GPU Shader Cache",
                "category": "temp",
                "safety": "very_safe",
                "description": "Kompilasi shader DirectX, NVIDIA, AMD & Intel.",
                "safety_reason": "Cache shader grafis yang dibuat otomatis oleh driver GPU.",
                "delete_impact": "Game/aplikasi 3D mungkin butuh beberapa detik kompilasi ulang shader saat pertama dibuka lagi.",
                "paths": [
                    os.path.join(self.local_appdata, "D3DSCache"),
                    os.path.join(self.local_appdata, r"NVIDIA\DXCache"),
                    os.path.join(self.local_appdata, r"NVIDIA\GLCache"),
                    os.path.join(self.local_appdata, r"AMD\DxCache"),
                    os.path.join(self.local_appdata, r"Intel\ShaderCache"),
                    os.path.join(self.local_appdata, r"Microsoft\DirectX Shader Cache"),
                ],
                "max_depth": 4
            },
            "thumbcache": {
                "name": "Windows Thumbnail & Icon Cache",
                "category": "temp",
                "safety": "very_safe",
                "description": "Cache pratinjau thumbnail gambar & ikon di Windows Explorer.",
                "safety_reason": "Hanya menghapus file thumbcache_*.db & iconcache_*.db (file lain di Explorer dilindungi).",
                "delete_impact": "Pratinjau gambar di Explorer akan dibuat ulang otomatis saat folder dibuka.",
                "paths": [
                    os.path.join(self.local_appdata, r"Microsoft\Windows\Explorer"),
                ],
                "file_filter": lambda n: n.lower().startswith("thumbcache_") or n.lower().startswith("iconcache_"),
                "max_depth": 2
            },

            # =========================================================================
            # 2. Windows Updates, Logs & Crash Dumps (Sangat Aman)
            # =========================================================================
            "windows_update_download": {
                "name": "Windows Update Download Cache",
                "category": "system",
                "safety": "very_safe",
                "description": "Sisa file instalasi pembaruan Windows yang sudah selesai dipasang.",
                "safety_reason": "File unduhan update yang sudah tidak diperlukan setelah instalasi selesai.",
                "delete_impact": "Windows tetap ter-update normal. Update yang belum selesai akan diunduh ulang otomatis.",
                "paths": [
                    os.path.join(self.windir, r"SoftwareDistribution\Download"),
                ],
                "max_depth": 5
            },
            "delivery_optimization": {
                "name": "Windows Delivery Optimization Cache",
                "category": "system",
                "safety": "very_safe",
                "description": "Cache peer-to-peer download Windows Update.",
                "safety_reason": "Salinan paket update yang disimpan hanya untuk berbagi ke PC lain di jaringan.",
                "delete_impact": "Nol dampak pada stabilitas Windows.",
                "paths": [
                    os.path.join(self.windir, r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\cache"),
                ],
                "max_depth": 4
            },
            "crash_dumps": {
                "name": "Crash Dumps & Error Reports (WER)",
                "category": "system",
                "safety": "very_safe",
                "description": "File rekaman saat program crash (.dmp) dan log Windows Error Reporting.",
                "safety_reason": "Hanya catatan diagnostik pasca-crash, tidak pernah dibutuhkan oleh Windows untuk berjalan.",
                "delete_impact": "Nol risiko. Sangat direkomendasikan dihapus.",
                "paths": [
                    os.path.join(self.local_appdata, "CrashDumps"),
                    os.path.join(self.local_appdata, r"Microsoft\Windows\WER\ReportArchive"),
                    os.path.join(self.local_appdata, r"Microsoft\Windows\WER\ReportQueue"),
                    os.path.join(self.programdata, r"Microsoft\Windows\WER\ReportArchive"),
                    os.path.join(self.programdata, r"Microsoft\Windows\WER\ReportQueue"),
                    os.path.join(self.windir, "Minidump"),
                    os.path.join(self.windir, "MEMORY.DMP"),
                ],
                "max_depth": 4
            },
            "windows_logs": {
                "name": "Windows Component & Update Logs (CBS/DISM)",
                "category": "system",
                "safety": "very_safe",
                "description": "Arsip log instalasi Windows Update (CBS.log lama, .cab, DISM logs).",
                "safety_reason": "Log teks riwayat instalasi. Log yang sedang dipakai Windows otomatis dilewati.",
                "delete_impact": "Nol dampak negatif pada performa maupun stabilitas Windows.",
                "paths": [
                    os.path.join(self.windir, r"Logs\CBS"),
                    os.path.join(self.windir, r"Logs\DISM"),
                    os.path.join(self.windir, r"Logs\WindowsUpdate"),
                    os.path.join(self.windir, "Panther"),
                ],
                "max_depth": 3
            },
            "nvidia_installer_cache": {
                "name": "NVIDIA Driver, OTA & Installer Cache",
                "category": "system",
                "safety": "safe",
                "description": "Paket unduhan driver NVIDIA App (UpdateFramework OTA) & installer lama.",
                "safety_reason": "Salinan installer/OTA driver lama — driver GPU aktif berada di Windows DriverStore.",
                "delete_impact": "Driver GPU Anda tetap berjalan 100% normal.",
                "app_exes": ["nvidia app.exe", "nvcontainer.exe"],
                "app_keywords": ["nvidia"],
                "paths": [
                    os.path.join(self.programdata, r"NVIDIA Corporation\Downloader"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NetService"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NV_Cache"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NVIDIA App\Installer"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NVIDIA App\Logs"),
                    os.path.join(self.programdata, r"NVIDIA Corporation\NVIDIA App\SessionLogs"),
                    os.path.join(self.local_appdata, r"NVIDIA Corporation\NVIDIA GeForce Experience\CefCache"),
                ],
                "max_depth": 6
            },
            "windows_upgrade_cache": {
                "name": "Windows Old / Upgrade Setup Files",
                "category": "system",
                "safety": "caution",
                "description": "Sisa file instalasi peningkatan versi Windows lama ($WINDOWS.~BT, Windows.old).",
                "safety_reason": "Folder cadangan rollback ke versi Windows sebelumnya.",
                "delete_impact": "Anda tidak dapat melakukan rollback ke versi Windows lama setelah folder ini dihapus.",
                "paths": [
                    r"C:\$WINDOWS.~BT",
                    r"C:\$WINDOWS.~WS",
                    r"C:\Windows.old",
                ],
                "max_depth": 4
            },

            # =========================================================================
            # 3. Developer & Package Caches (Aman / Safe)
            # =========================================================================
            "npm_cache": {
                "name": "Node.js NPM Cache (_cacache)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache download paket NPM. Proyek Node.js Anda tetap aman.",
                "safety_reason": "Salinan paket lokal NPM — tidak memengaruhi folder node_modules proyek yang sudah ada.",
                "delete_impact": "`npm install` berikutnya akan mengunduh ulang paket dari internet.",
                "app_exes": ["node.exe"],
                "app_keywords": ["nodejs", "npm"],
                "paths": [
                    os.path.join(self.local_appdata, "npm-cache"),
                    os.path.join(self.appdata, "npm-cache"),
                ],
                "max_depth": 8
            },
            "pip_cache": {
                "name": "Python Pip Wheel Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache download wheel (.whl) dan arsip paket pip Python.",
                "safety_reason": "Hanya cache unduhan — library Python yang sudah terpasang tetap aman.",
                "delete_impact": "`pip install` berikutnya akan mengunduh ulang file wheel dari PyPI.",
                "app_exes": ["python.exe"],
                "app_keywords": ["python"],
                "paths": [
                    os.path.join(self.local_appdata, r"pip\cache"),
                ],
                "max_depth": 8
            },
            "gradle_cache": {
                "name": "Gradle Build Cache & Wrappers (Android/Java)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache build tool Gradle dan arsip unduhan wrapper Gradle.",
                "safety_reason": "Cache dependensi kompilasi Android/Java — kode proyek Anda tetap 100% utuh.",
                "delete_impact": "Build Android/Gradle pertama kali setelah hapus akan mengunduh ulang dependensi (butuh internet).",
                "app_exes": ["studio64.exe", "gradle.exe"],
                "app_keywords": ["androidstudio", "gradle"],
                "paths": [
                    os.path.join(self.user_profile, r".gradle\caches"),
                    os.path.join(self.user_profile, r".gradle\wrapper\dists"),
                    os.path.join(self.user_profile, r".gradle\daemon"),
                ],
                "max_depth": 6
            },
            "vscode_cache": {
                "name": "Visual Studio Code Editor Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache editor VS Code (data kompilasi, log, service worker).",
                "safety_reason": "Hanya membersihkan cache & log; ekstensi, pengaturan, dan workspace Anda TETAP AMAN.",
                "delete_impact": "VS Code akan sedikit membangun ulang cache saat dibuka lagi.",
                "app_exes": ["code.exe"],
                "app_keywords": ["visualstudiocode", "vscode"],
                "paths": [
                    os.path.join(self.appdata, r"Code\Cache"),
                    os.path.join(self.appdata, r"Code\CachedData"),
                    os.path.join(self.appdata, r"Code\CachedExtensionVSIXs"),
                    os.path.join(self.appdata, r"Code\Service Worker\CacheStorage"),
                    os.path.join(self.appdata, r"Code\logs"),
                ],
                "max_depth": 5
            },
            "antigravity_cache": {
                "name": "Antigravity IDE Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache internal dan log IDE Antigravity.",
                "safety_reason": "Hanya cache render & log. Pengaturan dan workspace tetap aman.",
                "delete_impact": "File yang sedang dipakai Antigravity otomatis dilewati.",
                "app_exes": ["antigravity.exe"],
                "app_keywords": ["antigravityide", "antigravity"],
                "paths": [
                    os.path.join(self.appdata, r"Antigravity IDE\Cache"),
                    os.path.join(self.appdata, r"Antigravity IDE\CachedData"),
                    os.path.join(self.appdata, r"Antigravity IDE\Service Worker\CacheStorage"),
                    os.path.join(self.appdata, r"Antigravity IDE\logs"),
                ],
                "max_depth": 5
            },
            "go_build_cache": {
                "name": "Go (Golang) Build Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache kompilasi objek Golang (go-build).",
                "safety_reason": "Artefak build sementara Go — sama seperti menjalankan `go clean -cache`.",
                "delete_impact": "Kompilasi `go build` pertama setelah hapus sedikit lebih lama karena kompilasi ulang.",
                "app_exes": ["go.exe"],
                "app_keywords": ["golang"],
                "paths": [
                    os.path.join(self.local_appdata, "go-build"),
                ],
                "max_depth": 5
            },
            "playwright_cache": {
                "name": "Playwright Browser Binaries Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Binary browser pengujian Playwright (Chromium/Firefox/WebKit).",
                "safety_reason": "Browser khusus otomasi tes — tidak memengaruhi Chrome/Firefox utama Anda.",
                "delete_impact": "Jika butuh lagi, jalankan `playwright install` untuk mengunduh ulang.",
                "app_exes": [],
                "app_keywords": ["playwright"],
                "paths": [
                    os.path.join(self.local_appdata, "ms-playwright"),
                ],
                "max_depth": 5
            },
            "rust_cargo_cache": {
                "name": "Rust Cargo Registry & Git Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache unduhan crates.io package registry Rust.",
                "safety_reason": "Salinan arsip `.crate` terkompresi — toolchain Rust tetap aman.",
                "delete_impact": "Cargo akan mengunduh ulang crate yang diperlukan saat build Rust.",
                "app_exes": ["cargo.exe", "rustc.exe"],
                "app_keywords": ["cargo", "rustup"],
                "paths": [
                    os.path.join(self.user_profile, r".cargo\registry\cache"),
                    os.path.join(self.user_profile, r".cargo\git\db"),
                ],
                "max_depth": 5
            },
            "nuget_cache": {
                "name": "NuGet Package Cache (.NET / C#)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache package manager NuGet untuk .NET.",
                "safety_reason": "Cache lokal library .NET — sama seperti `dotnet nuget locals all --clear`.",
                "delete_impact": "Proyek .NET akan restore paket NuGet otomatis saat build berikutnya.",
                "app_exes": ["dotnet.exe"],
                "app_keywords": ["dotnet", "nuget"],
                "paths": [
                    os.path.join(self.user_profile, r".nuget\packages"),
                ],
                "max_depth": 5
            },
            "yarn_cache": {
                "name": "Yarn Package Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache download paket Yarn JS.",
                "safety_reason": "Cache offline Yarn — tidak menyentuh kode proyek.",
                "delete_impact": "`yarn install` akan mengunduh ulang paket jika dibutuhkan.",
                "paths": [
                    os.path.join(self.local_appdata, r"Yarn\Cache"),
                ],
                "max_depth": 5
            },
            "pnpm_cache": {
                "name": "pnpm Store & Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Store cache paket pnpm.",
                "safety_reason": "Cache store pnpm — dapat dipulihkan lewat `pnpm install`.",
                "delete_impact": "Proyek pnpm yang memakai hardlink mungkin perlu `pnpm install` ulang.",
                "paths": [
                    os.path.join(self.local_appdata, r"pnpm\store"),
                    os.path.join(self.local_appdata, "pnpm-cache"),
                ],
                "max_depth": 5
            },
            "jetbrains_cache": {
                "name": "JetBrains IDE Cache & Logs (IntelliJ/PyCharm)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache indeks & log JetBrains IDE di AppData\\Local. Pengaturan proyek TETAP AMAN.",
                "safety_reason": "Hanya indeks/cache sementara di AppData\\Local; konfigurasi & plugin di Roaming aman.",
                "delete_impact": "IDE akan mengindeks ulang proyek saat dibuka kembali.",
                "app_exes": ["idea64.exe", "pycharm64.exe", "webstorm64.exe"],
                "app_keywords": ["jetbrains", "intellij", "pycharm"],
                "paths": self._discover_jetbrains_cache_paths(self.local_appdata),
                "max_depth": 5
            },
            "android_cache": {
                "name": "Android SDK Temp & Build Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache build Android (.android\\cache) & unduhan temp SDK. AVD Emulator tetap aman.",
                "safety_reason": "Hanya membersihkan folder cache & .temp — emulator AVD & SDK platform tidak tersentuh.",
                "delete_impact": "Build Android mungkin membuat ulang cache lokal seperlunya.",
                "app_exes": ["studio64.exe"],
                "app_keywords": ["androidstudio"],
                "paths": [
                    os.path.join(self.user_profile, r".android\cache"),
                    os.path.join(self.user_profile, r".android\build-cache"),
                    os.path.join(self.local_appdata, r"Android\Sdk\.temp"),
                ],
                "max_depth": 5
            },

            # =========================================================================
            # 4. Browser Caches (Multi-Profile - Password & History TETAP AMAN)
            # =========================================================================
            "chrome_cache": {
                "name": "Google Chrome Web Cache (Semua Profil)",
                "category": "browser",
                "safety": "safe",
                "description": "Cache gambar, JS, dan GPU Chrome di semua profil. Riwayat, login & sandi TETAP AMAN.",
                "safety_reason": "Hanya menghapus folder Cache/Code Cache/GPUCache tiap profil — cookie, bookmark & password aman.",
                "delete_impact": "Halaman web memuat gambar ulang sekali saat pertama kali dikunjungi kembali.",
                "app_exes": ["chrome.exe"],
                "app_keywords": ["chrome"],
                "paths": self._discover_browser_cache_paths(
                    os.path.join(self.local_appdata, r"Google\Chrome\User Data"), include_service_worker=True
                ),
                "max_depth": 4
            },
            "edge_cache": {
                "name": "Microsoft Edge Cache (Semua Profil)",
                "category": "browser",
                "safety": "safe",
                "description": "Cache browser Microsoft Edge di semua profil. Riwayat, bookmark & sandi TETAP AMAN.",
                "safety_reason": "Hanya cache web & GPU tiap profil — login dan bookmark tidak dihapus.",
                "delete_impact": "Situs akan memuat ulang aset gambar sekali saja.",
                "app_exes": ["msedge.exe"],
                "app_keywords": ["msedge"],
                "paths": self._discover_browser_cache_paths(
                    os.path.join(self.local_appdata, r"Microsoft\Edge\User Data"), include_service_worker=False
                ),
                "max_depth": 4
            },
            "brave_cache": {
                "name": "Brave Browser Cache (Semua Profil)",
                "category": "browser",
                "safety": "safe",
                "description": "Cache browser Brave di semua profil. Bookmark, dompet & sandi TETAP AMAN.",
                "safety_reason": "Hanya menghapus cache aset web sementara Brave tiap profil.",
                "delete_impact": "Situs akan memuat ulang gambar/skrip sekali saat dibuka kembali.",
                "app_exes": ["brave.exe"],
                "app_keywords": ["brave"],
                "paths": self._discover_browser_cache_paths(
                    os.path.join(self.local_appdata, r"BraveSoftware\Brave-Browser\User Data"), include_service_worker=False
                ),
                "max_depth": 4
            },
            "firefox_cache": {
                "name": "Mozilla Firefox Cache",
                "category": "browser",
                "safety": "safe",
                "description": "Cache lokal browser Mozilla Firefox (AppData\\Local).",
                "safety_reason": "Hanya folder cache lokal Firefox; profil/bookmark/sandi ada di AppData\\Roaming dan tetap aman.",
                "delete_impact": "Halaman web memuat ulang cache aset sekali saat dibuka.",
                "app_exes": ["firefox.exe"],
                "app_keywords": ["firefox"],
                "paths": [
                    os.path.join(self.local_appdata, r"Mozilla\Firefox\Profiles"),
                ],
                "max_depth": 5
            },
            "opera_cache": {
                "name": "Opera / Opera GX Cache",
                "category": "browser",
                "safety": "safe",
                "description": "Cache browser Opera dan Opera GX.",
                "safety_reason": "Hanya cache aset web sementara — sesi login & bookmark tetap aman.",
                "delete_impact": "Situs memuat ulang aset cache saat dibuka kembali.",
                "app_exes": ["opera.exe"],
                "app_keywords": ["opera"],
                "paths": [
                    os.path.join(self.local_appdata, r"Opera Software\Opera Stable\Cache"),
                    os.path.join(self.local_appdata, r"Opera Software\Opera GX Stable\Cache"),
                ],
                "max_depth": 4
            },

            # =========================================================================
            # 5. Application & Communication Caches (Aman / Safe)
            # =========================================================================
            "spotify_cache": {
                "name": "Spotify Media & Storage Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache lagu dan artwork Spotify desktop. Playlist & akun TETAP AMAN.",
                "safety_reason": "Hanya file buffer/cache pemutaran lagu lokal Spotify.",
                "delete_impact": "Lagu yang di-cache akan di-stream ulang dari server Spotify (download offline mungkin perlu sync ulang).",
                "app_exes": ["spotify.exe"],
                "app_keywords": ["spotify"],
                "paths": [
                    os.path.join(self.local_appdata, r"Spotify\Storage"),
                    os.path.join(self.local_appdata, r"Spotify\Data"),
                ],
                "max_depth": 4
            },
            "discord_cache": {
                "name": "Discord Media & GPU Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache gambar, stiker, dan media Discord desktop.",
                "safety_reason": "Hanya salinan lokal gambar/video chat; pesan & akun tersimpan di cloud Discord.",
                "delete_impact": "Gambar lama di chat akan dimuat ulang otomatis saat di-scroll.",
                "app_exes": ["discord.exe"],
                "app_keywords": ["discord"],
                "paths": [
                    os.path.join(self.appdata, r"discord\Cache"),
                    os.path.join(self.appdata, r"discord\Code Cache"),
                    os.path.join(self.appdata, r"discord\GPUCache"),
                ],
                "max_depth": 4
            },
            "telegram_cache": {
                "name": "Telegram Desktop Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache unduhan media sementara Telegram Desktop.",
                "safety_reason": "Salinan lokal media Telegram — seluruh riwayat chat & media tetap tersimpan di cloud Telegram.",
                "delete_impact": "Media lama di chat akan diunduh ulang otomatis saat Anda klik.",
                "app_exes": ["telegram.exe"],
                "app_keywords": ["telegram"],
                "paths": [
                    os.path.join(self.appdata, r"Telegram Desktop\tdata\user_data\cache"),
                ],
                "max_depth": 4
            },
            "whatsapp_cache": {
                "name": "WhatsApp Desktop Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache sementara WhatsApp Desktop.",
                "safety_reason": "Hanya cache tampilan & media sementara WhatsApp Desktop.",
                "delete_impact": "Riwayat chat tetap aman tersinkronisasi dari ponsel Anda.",
                "app_exes": ["whatsapp.exe"],
                "app_keywords": ["whatsapp"],
                "paths": [
                    os.path.join(self.local_appdata, r"Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalCache"),
                    os.path.join(self.appdata, r"WhatsApp\Cache"),
                    os.path.join(self.appdata, r"WhatsApp\Code Cache"),
                ],
                "max_depth": 4
            },
            "canva_cache": {
                "name": "Canva Desktop App Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache gambar dan aset desain aplikasi Canva Desktop.",
                "safety_reason": "Semua desain Canva tersimpan aman di akun cloud Canva Anda.",
                "delete_impact": "Canva memuat ulang pratinjau desain dari cloud saat dibuka lagi.",
                "app_exes": ["canva.exe"],
                "app_keywords": ["canva"],
                "paths": [
                    os.path.join(self.appdata, r"Canva\Cache"),
                    os.path.join(self.appdata, r"Canva\GPUCache"),
                ],
                "max_depth": 4
            },
            "figma_cache": {
                "name": "Figma Desktop App Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache kanvas dan render Figma Desktop.",
                "safety_reason": "Desain tersimpan di cloud Figma — hanya cache lokal yang dihapus.",
                "delete_impact": "Figma mengunduh ulang aset kanvas saat file dibuka.",
                "app_exes": ["figma.exe"],
                "app_keywords": ["figma"],
                "paths": [
                    os.path.join(self.appdata, r"Figma\Cache"),
                    os.path.join(self.appdata, r"Figma\GPUCache"),
                ],
                "max_depth": 4
            },
            "zoom_cache": {
                "name": "Zoom Data & Temporary Files",
                "category": "app",
                "safety": "safe",
                "description": "Cache dan file data sementara aplikasi Zoom.",
                "safety_reason": "Cache pertemuan, avatar, dan aset UI Zoom — bukan rekaman rapat di Documents.",
                "delete_impact": "Zoom akan membangun ulang cache UI saat dibuka lagi.",
                "app_exes": ["zoom.exe"],
                "app_keywords": ["zoom"],
                "paths": [
                    os.path.join(self.appdata, r"Zoom\data"),
                ],
                "max_depth": 4
            },
            "tiktok_cache": {
                "name": "TikTok LIVE Studio Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache temporary dan log TikTok LIVE Studio.",
                "safety_reason": "Hanya cache render efek & log — pengaturan scene akun tetap aman.",
                "delete_impact": "Efek/aset sementara akan diunduh ulang bila dibutuhkan.",
                "app_exes": ["tiktok live studio.exe"],
                "app_keywords": ["tiktoklivestudio"],
                "paths": [
                    os.path.join(self.appdata, r"TikTok LIVE Studio\Cache"),
                    os.path.join(self.appdata, r"TikTok LIVE Studio\logs"),
                ],
                "max_depth": 4
            },
            "steam_cache": {
                "name": "Steam Download & Shader Cache",
                "category": "app",
                "safety": "safe",
                "description": "Sisa file unduhan sementara dan cache shader game Steam.",
                "safety_reason": "Hanya file unduhan gagal/sisa & shader pre-cache — file game & save game TETAP AMAN.",
                "delete_impact": "Steam dapat mengunduh ulang shader pre-cache jika diperlukan game.",
                "app_exes": ["steam.exe"],
                "app_keywords": ["steam"],
                "paths": [
                    r"C:\Program Files (x86)\Steam\steamapps\downloading",
                    r"C:\Program Files (x86)\Steam\steamapps\shadercache",
                ],
                "max_depth": 4
            },
        }
        return targets

    def fast_scan_category(self, target_id: str, target_info: Dict[str, Any], max_items: int = 250) -> Dict[str, Any]:
        """
        High-speed scan using os.scandir + min-heap so the TOP N LARGEST files are always kept.
        Enriches both category and every individual file with granular safety & usage telemetry.
        """
        now = time.time()
        top_heap: List[Tuple[int, int, Dict[str, Any]]] = []
        seq = 0
        total_size = 0
        total_files = 0
        dormant_bytes = 0
        dormant_files = 0
        newest_mtime = 0.0
        oldest_mtime = float("inf")
        dormant_cutoff = now - (30 * 86400)
        subfolder_totals: Dict[str, int] = {}

        paths = target_info.get("paths", [])
        max_depth = target_info.get("max_depth", 4)
        file_filter = target_info.get("file_filter", None)
        base_safety = target_info.get("safety", "safe")

        def _consider_file(entry_name: str, entry_path: str, current_dir: str, sz: int, mtime: float, atime: float, bucket: str):
            nonlocal total_size, total_files, dormant_bytes, dormant_files, newest_mtime, oldest_mtime, seq
            total_size += sz
            total_files += 1
            if bucket:
                subfolder_totals[bucket] = subfolder_totals.get(bucket, 0) + sz
            if mtime < dormant_cutoff:
                dormant_bytes += sz
                dormant_files += 1
            if mtime > newest_mtime:
                newest_mtime = mtime
            if mtime > 0 and mtime < oldest_mtime:
                oldest_mtime = mtime

            # Keep top max_items largest files via min-heap
            if len(top_heap) < max_items or sz > top_heap[0][0]:
                seq += 1
                ext = os.path.splitext(entry_name)[1].lower() or "file"
                raw_item = {
                    "name": entry_name,
                    "path": entry_path,
                    "directory": current_dir,
                    "size_bytes": sz,
                    "size_formatted": self.format_size(sz),
                    "extension": ext,
                    "modified_timestamp": mtime,
                    "accessed_timestamp": atime,
                    "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)) if mtime > 0 else "-",
                    "category": target_info.get("category", "other"),
                    "target_id": target_id,
                }
                if len(top_heap) < max_items:
                    heapq.heappush(top_heap, (sz, seq, raw_item))
                else:
                    heapq.heapreplace(top_heap, (sz, seq, raw_item))

        def _traverse(current_dir: str, depth: int, root_label: str):
            if depth > max_depth:
                return
            try:
                with os.scandir(current_dir) as it:
                    for entry in it:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                if file_filter and not file_filter(entry.name):
                                    continue
                                st = entry.stat(follow_symlinks=False)
                                _consider_file(entry.name, entry.path, current_dir, st.st_size, st.st_mtime, st.st_atime, root_label)
                            elif entry.is_dir(follow_symlinks=False):
                                next_bucket = os.path.join(root_label, entry.name) if depth == 0 and len(paths) == 1 else root_label
                                _traverse(entry.path, depth + 1, next_bucket)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for p in paths:
            if p and os.path.exists(p):
                label = os.path.basename(os.path.normpath(p)) or p
                if os.path.isfile(p):
                    try:
                        st = os.stat(p)
                        _consider_file(os.path.basename(p), p, os.path.dirname(p), st.st_size, st.st_mtime, st.st_atime, label)
                    except OSError:
                        pass
                else:
                    _traverse(p, 0, label)

        # Query owning software telemetry (if this cache belongs to a specific app)
        app_exes = target_info.get("app_exes") or []
        app_keywords = target_info.get("app_keywords") or []
        if app_exes or app_keywords:
            app_activity = self.telemetry.query_app_activity(
                keywords=app_keywords,
                exe_names=app_exes,
                fallback_ts=newest_mtime,
            )
        else:
            file_usage = SafetyClassifier.classify_file_usage(newest_mtime, now=now) if newest_mtime > 0 else {
                "usage_level": "unused", "usage_rank": 1, "usage_label": "Lama Tidak Dipakai",
                "usage_emoji": "🕸️", "days_unused": 999, "age_label": "Lama", "last_active_ts": 0
            }
            app_activity = {
                **file_usage,
                "is_running": False,
                "usage_detail": f"Aktivitas file terbaru: {file_usage['age_label']}",
            }

        # Sort kept top items descending and enrich with per-file safety + usage metadata
        top_heap.sort(key=lambda t: t[0], reverse=True)
        items = []
        for idx, (_, _, raw) in enumerate(top_heap):
            enriched = SafetyClassifier.classify_cache_item(
                base_safety=base_safety,
                ext=raw["extension"],
                mtime=raw["modified_timestamp"],
                atime=raw["accessed_timestamp"],
                target_info=target_info,
                app_activity=app_activity,
                now=now,
            )
            raw["id"] = f"{target_id}_{idx}"
            raw.update(enriched)
            items.append(raw)

        tier = SAFETY_TIERS.get(base_safety, SAFETY_TIERS["safe"])
        dormant_pct = round((dormant_bytes / total_size) * 100, 1) if total_size > 0 else 0

        if base_safety == "very_safe":
            cat_rec, cat_rec_label = "prioritize_clean", "Prioritas Hapus (Nol Risiko)"
        elif base_safety == "safe":
            if app_activity["usage_level"] in ("rare", "unused") or dormant_pct >= 60:
                cat_rec, cat_rec_label = "prioritize_clean", "Prioritas Hapus (Jarang Dipakai)"
            elif app_activity.get("is_running"):
                cat_rec, cat_rec_label = "safe_to_clean", "Aman (App Sedang Aktif)"
            else:
                cat_rec, cat_rec_label = "safe_to_clean", "Aman Dibersihkan"
        else:
            cat_rec, cat_rec_label = "review_first", "Perlu Review"

        newest_days = max(0, int((now - newest_mtime) // 86400)) if newest_mtime > 0 else None
        oldest_days = max(0, int((now - oldest_mtime) // 86400)) if oldest_mtime < float("inf") else None
        subfolder_summary = [
            {"name": k, "size_bytes": v, "size_formatted": self.format_size(v)}
            for k, v in sorted(subfolder_totals.items(), key=lambda x: x[1], reverse=True)[:5]
            if v > 0
        ]

        return {
            "target_id": target_id,
            "name": target_info["name"],
            "category": target_info.get("category", "other"),
            "safety": base_safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": target_info.get("safety_reason", tier["summary"]),
            "delete_impact": target_info.get("delete_impact", tier["summary"]),
            "description": target_info.get("description", ""),
            "recommendation": cat_rec,
            "recommendation_label": cat_rec_label,
            "usage_level": app_activity["usage_level"],
            "usage_rank": app_activity["usage_rank"],
            "usage_label": app_activity["usage_label"],
            "usage_emoji": app_activity["usage_emoji"],
            "usage_detail": app_activity.get("usage_detail", ""),
            "is_app_running": bool(app_activity.get("is_running")),
            "newest_days": newest_days,
            "oldest_days": oldest_days,
            "newest_age_label": _format_age(newest_days),
            "dormant_bytes": dormant_bytes,
            "dormant_formatted": self.format_size(dormant_bytes),
            "dormant_files": dormant_files,
            "dormant_percent": dormant_pct,
            "subfolder_summary": subfolder_summary,
            "paths": [p for p in paths if os.path.exists(p)],
            "total_files": total_files,
            "total_bytes": total_size,
            "size_formatted": self.format_size(total_size),
            "items": items,
            "truncated": total_files > len(items)
        }

    def scan_large_files(
        self,
        min_size_mb: int = 100,
        max_results: int = 300,
        filter_type: str = "all",
        safety_filter: str = "all",
        usage_filter: str = "all",
    ) -> Dict[str, Any]:
        """
        Scan user directories for large files >= min_size_mb, with per-file Safety
        (e.g. safe old installer vs risky personal doc) and Usage Activity classification.
        """
        min_bytes = min_size_mb * 1024 * 1024
        now = time.time()
        folders = [
            ("Downloads", os.path.join(self.user_profile, "Downloads")),
            ("Desktop", os.path.join(self.user_profile, "Desktop")),
            ("Videos", os.path.join(self.user_profile, "Videos")),
            ("Documents", os.path.join(self.user_profile, "Documents")),
            ("Pictures", os.path.join(self.user_profile, "Pictures")),
            ("Music", os.path.join(self.user_profile, "Music")),
        ]

        large_files = []
        total_size = 0
        total_found = 0

        def _scan_folder(path: str, group_name: str, depth: int = 0):
            nonlocal total_size, total_found
            if depth > 4:
                return
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        try:
                            if entry.name.startswith(".") or entry.name in ("AppData", "node_modules", "$RECYCLE.BIN"):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                sz = st.st_size
                                if sz >= min_bytes:
                                    ext = os.path.splitext(entry.name)[1].lower() or "file"

                                    kind = "other"
                                    if ext in SafetyClassifier.VIDEO_EXTS:
                                        kind = "video"
                                    elif ext in SafetyClassifier.INSTALLER_EXTS or ext in (".vhd", ".vhdx"):
                                        kind = "installer"
                                    elif ext in SafetyClassifier.ARCHIVE_EXTS:
                                        kind = "archive"
                                    elif ext in SafetyClassifier.DOC_IMPORTANT_EXTS:
                                        kind = "document"

                                    if filter_type != "all" and filter_type != kind:
                                        continue

                                    meta = SafetyClassifier.classify_large_file(
                                        file_name=entry.name,
                                        file_path=entry.path,
                                        folder_group=group_name,
                                        ext=ext,
                                        mtime=st.st_mtime,
                                        atime=st.st_atime,
                                        now=now,
                                    )

                                    if safety_filter != "all" and meta["safety"] != safety_filter:
                                        continue
                                    if usage_filter == "dormant" and meta["usage_level"] not in ("rare", "unused"):
                                        continue
                                    elif usage_filter not in ("all", "dormant") and meta["usage_level"] != usage_filter:
                                        continue

                                    total_size += sz
                                    total_found += 1
                                    mtime = st.st_mtime

                                    large_files.append({
                                        "id": f"large_{len(large_files)}",
                                        "name": entry.name,
                                        "path": entry.path,
                                        "directory": path,
                                        "folder_group": group_name,
                                        "size_bytes": sz,
                                        "size_formatted": self.format_size(sz),
                                        "extension": ext,
                                        "file_type": kind,
                                        "modified_timestamp": mtime,
                                        "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)),
                                        "category": "large_files",
                                        "target_id": "large_files",
                                        "description": f"File besar ({kind}) di folder {group_name}",
                                        **meta,
                                    })
                            elif entry.is_dir(follow_symlinks=False):
                                _scan_folder(entry.path, group_name, depth + 1)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for group_name, folder_path in folders:
            if os.path.exists(folder_path):
                _scan_folder(folder_path, group_name, depth=0)

        large_files.sort(key=lambda x: x["size_bytes"], reverse=True)
        if len(large_files) > max_results:
            large_files = large_files[:max_results]

        dormant_bytes = sum(lf["size_bytes"] for lf in large_files if lf.get("days_unused", 0) >= 30)
        dormant_pct = round((dormant_bytes / total_size) * 100, 1) if total_size > 0 else 0
        newest_ts = max((lf.get("modified_timestamp", 0) for lf in large_files), default=0.0)
        cat_usage = SafetyClassifier.classify_file_usage(newest_ts, now=now) if newest_ts > 0 else {
            "usage_level": "unused", "usage_rank": 1, "usage_label": "Lama Tidak Dipakai", "usage_emoji": "🕸️", "age_label": "-"
        }

        tier = SAFETY_TIERS["caution"]
        return {
            "target_id": "large_files",
            "name": f"File Raksasa (>= {min_size_mb} MB)",
            "category": "large_files",
            "safety": "caution",
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": "Campuran installer lama (aman) dan dokumen/video pribadi (perlu cek manual).",
            "delete_impact": "Menghapus file pengguna bersifat permanen; cek detail keamanan tiap file terlebih dahulu.",
            "description": "File berukuran besar di folder pengguna (Downloads, Videos, Desktop, dll). Teliti label keamanan tiap file.",
            "recommendation": "review_first",
            "recommendation_label": "Perlu Review",
            "usage_level": cat_usage["usage_level"],
            "usage_rank": cat_usage["usage_rank"],
            "usage_label": cat_usage["usage_label"],
            "usage_emoji": cat_usage["usage_emoji"],
            "usage_detail": f"File besar paling baru: {cat_usage['age_label']}",
            "dormant_bytes": dormant_bytes,
            "dormant_formatted": self.format_size(dormant_bytes),
            "dormant_percent": dormant_pct,
            "paths": [f[1] for f in folders if os.path.exists(f[1])],
            "total_files": total_found,
            "total_bytes": total_size,
            "size_formatted": self.format_size(total_size),
            "items": large_files,
            "truncated": total_found > len(large_files)
        }

    def scan_all(
        self,
        include_large_files: bool = True,
        min_large_mb: int = 100,
        progress_callback: Optional[Callable[[int, int, str, int, int], None]] = None,
    ) -> Dict[str, Any]:
        """
        Perform high-speed multi-threaded scan across all categories with
        real Windows Usage Telemetry + 5-tier Safety Classification summaries.
        Optional `progress_callback(completed, total, current_target, found_bytes, found_files)`
        enables live UI progress updates.
        """
        start_time = time.time()
        self.telemetry.refresh(force=True)
        targets = self.get_scan_targets()
        total_targets = len(targets)
        completed_targets = 0
        if progress_callback:
            try:
                progress_callback(0, total_targets, "Memuat target & telemetri Windows...", 0, 0)
            except Exception:
                pass

        category_results = {}
        total_junk_bytes = 0
        total_junk_files = 0
        total_dormant_bytes = 0

        safety_breakdown = {
            "very_safe": {"bytes": 0, "files": 0, "categories": 0},
            "safe": {"bytes": 0, "files": 0, "categories": 0},
            "caution": {"bytes": 0, "files": 0, "categories": 0},
            "risky": {"bytes": 0, "files": 0, "categories": 0},
        }
        usage_breakdown = {
            "frequent": {"bytes": 0, "categories": 0},
            "occasional": {"bytes": 0, "categories": 0},
            "rare": {"bytes": 0, "categories": 0},
            "unused": {"bytes": 0, "categories": 0},
        }

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            future_to_tid = {
                executor.submit(self.fast_scan_category, tid, tinfo): tid
                for tid, tinfo in targets.items()
            }
            for future in concurrent.futures.as_completed(future_to_tid):
                tid = future_to_tid[future]
                completed_targets += 1
                target_label = targets[tid].get("name", tid)
                try:
                    res = future.result()
                    if res["total_files"] > 0:
                        category_results[tid] = res
                        total_junk_bytes += res["total_bytes"]
                        total_junk_files += res["total_files"]
                        total_dormant_bytes += res.get("dormant_bytes", 0)

                        s_key = res["safety"]
                        if s_key in safety_breakdown:
                            safety_breakdown[s_key]["bytes"] += res["total_bytes"]
                            safety_breakdown[s_key]["files"] += res["total_files"]
                            safety_breakdown[s_key]["categories"] += 1

                        u_key = res.get("usage_level", "unused")
                        if u_key in usage_breakdown:
                            usage_breakdown[u_key]["bytes"] += res["total_bytes"]
                            usage_breakdown[u_key]["categories"] += 1
                except Exception:
                    pass
                if progress_callback:
                    try:
                        progress_callback(completed_targets, total_targets, target_label, total_junk_bytes, total_junk_files)
                    except Exception:
                        pass

        # Add Recycle Bin info
        rb = get_recycle_bin_info()
        if rb["items"] > 0:
            rb_tier = SAFETY_TIERS["caution"]
            category_results["recycle_bin"] = {
                "target_id": "recycle_bin",
                "name": "Recycle Bin (Tempat Sampah C:)",
                "category": "recycle_bin",
                "safety": "caution",
                "safety_rank": rb_tier["rank"],
                "safety_score": rb_tier["score"],
                "safety_label": rb_tier["label"],
                "safety_emoji": rb_tier["badge_emoji"],
                "safety_reason": "File yang sebelumnya sudah Anda hapus ke Tempat Sampah.",
                "delete_impact": "Mengosongkan Recycle Bin menghapus file di dalamnya secara permanen.",
                "description": "Item yang saat ini berada di tempat sampah Windows.",
                "recommendation": "review_first",
                "recommendation_label": "Cek Sebelum Kosongkan",
                "usage_level": "unused",
                "usage_rank": 1,
                "usage_label": "Sudah Dibuang",
                "usage_emoji": "🗑️",
                "usage_detail": f"{rb['items']} item menunggu dikosongkan",
                "is_app_running": False,
                "dormant_bytes": rb["size_bytes"],
                "dormant_formatted": rb["size_formatted"],
                "dormant_files": rb["items"],
                "dormant_percent": 100.0,
                "paths": ["C:\\$Recycle.Bin"],
                "total_files": rb["items"],
                "total_bytes": rb["size_bytes"],
                "size_formatted": rb["size_formatted"],
                "items": [
                    {
                        "id": "rb_c",
                        "name": f"Recycle Bin ({rb['items']} item)",
                        "path": "C:\\$Recycle.Bin",
                        "size_bytes": rb["size_bytes"],
                        "size_formatted": rb["size_formatted"],
                        "extension": "recycle_bin",
                        "category": "recycle_bin",
                        "target_id": "recycle_bin",
                        "safety": "caution",
                        "safety_rank": rb_tier["rank"],
                        "safety_score": rb_tier["score"],
                        "safety_label": rb_tier["label"],
                        "safety_emoji": rb_tier["badge_emoji"],
                        "safety_reason": "Item di tempat sampah Windows.",
                        "delete_impact": "Dihapus permanen dari Recycle Bin.",
                        "usage_level": "unused",
                        "usage_rank": 1,
                        "usage_label": "Di Tempat Sampah",
                        "usage_emoji": "🗑️",
                        "days_unused": 30,
                        "age_label": "Di Bin",
                        "recommendation": "review_first",
                        "recommendation_label": "Cek Bin",
                    }
                ],
                "truncated": False
            }
            total_junk_bytes += rb["size_bytes"]
            total_junk_files += rb["items"]
            safety_breakdown["caution"]["bytes"] += rb["size_bytes"]
            safety_breakdown["caution"]["files"] += rb["items"]
            safety_breakdown["caution"]["categories"] += 1

        # Add Large Files if requested
        large_files_info = None
        if include_large_files:
            lf_res = self.scan_large_files(min_size_mb=min_large_mb)
            if lf_res["total_files"] > 0:
                category_results["large_files"] = lf_res
                large_files_info = {
                    "total_files": lf_res["total_files"],
                    "total_bytes": lf_res["total_bytes"],
                    "size_formatted": lf_res["size_formatted"]
                }

        for v in safety_breakdown.values():
            v["size_formatted"] = self.format_size(v["bytes"])
        for v in usage_breakdown.values():
            v["size_formatted"] = self.format_size(v["bytes"])

        disk_info = get_disk_c_info()
        duration = round(time.time() - start_time, 2)

        return {
            "status": "success",
            "scan_duration_sec": duration,
            "timestamp": time.time(),
            "scan_date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "disk_info": disk_info,
            "total_junk_bytes": total_junk_bytes,
            "total_junk_formatted": self.format_size(total_junk_bytes),
            "total_junk_files": total_junk_files,
            "total_dormant_bytes": total_dormant_bytes,
            "total_dormant_formatted": self.format_size(total_dormant_bytes),
            "safety_breakdown": safety_breakdown,
            "usage_breakdown": usage_breakdown,
            "large_files_summary": large_files_info,
            "categories": category_results
        }

    def _is_path_allowed_for_deletion(self, norm_p: str) -> Tuple[bool, str]:
        """
        Multi-layer safety gate guaranteeing Windows critical folders/files can NEVER be deleted,
        while explicitly allowing verified safe cache roots (e.g., Windows\\Temp, Steam shadercache).
        """
        hard_blocked_exact = {
            "c:\\", "c:", "c:\\users", "c:\\windows", "c:\\programdata",
            os.path.normpath(self.user_profile).lower(),
            os.path.normpath(self.local_appdata).lower(),
            os.path.normpath(self.appdata).lower(),
        }
        # Block any drive root (e.g., C:\, D:\, E:)
        if len(norm_p) <= 3 and len(norm_p) >= 2 and norm_p[1] == ":":
            return False, "DILARANG menghapus root drive secara langsung."
        if norm_p in hard_blocked_exact:
            return False, "DILARANG menghapus folder root/utama sistem atau profil."

        # Explicit safe cache subtrees that may live inside Windows/Program Files
        safe_subtrees = [
            "c:\\windows\\temp\\",
            "c:\\windows\\softwaredistribution\\download\\",
            "c:\\windows\\logs\\cbs\\",
            "c:\\windows\\logs\\dism\\",
            "c:\\windows\\logs\\windowsupdate\\",
            "c:\\windows\\panther\\",
            "c:\\windows\\minidump\\",
            "c:\\windows\\memory.dmp",
            "c:\\windows\\serviceprofiles\\networkservice\\appdata\\local\\microsoft\\windows\\deliveryoptimization\\cache\\",
            "c:\\program files (x86)\\steam\\steamapps\\downloading\\",
            "c:\\program files (x86)\\steam\\steamapps\\shadercache\\",
        ]
        for allowed in safe_subtrees:
            if norm_p == allowed.rstrip("\\") or norm_p.startswith(allowed):
                return True, ""

        protected_prefixes = [
            "c:\\windows\\system32",
            "c:\\windows\\syswow64",
            "c:\\windows\\winsxs",
            "c:\\windows\\system",
            "c:\\windows\\systemapps",
            "c:\\windows\\boot",
            "c:\\windows\\servicing",
            "c:\\windows\\installer",
            "c:\\windows\\assembly",
            "c:\\windows\\microsoft.net",
            "c:\\windows\\fonts",
            "c:\\windows\\inf",
            "c:\\windows\\security",
            "c:\\program files",
            "c:\\program files (x86)",
            "c:\\users\\default",
            "c:\\recovery",
            "c:\\system volume information",
            "c:\\boot",
            "c:\\msdos.sys",
            "c:\\io.sys",
            "c:\\pagefile.sys",
            "c:\\hiberfil.sys",
            "c:\\swapfile.sys",
        ]
        for prot in protected_prefixes:
            if norm_p == prot or norm_p.startswith(prot + "\\"):
                return False, "DILARANG menghapus file/folder sistem kritis Windows atau Program Files."

        return True, ""

    @staticmethod
    def _delete_single_entry(path: str, is_dir: bool, move_to_recycle: bool) -> Tuple[bool, bool, str]:
        """
        Execute physical deletion or Recycle Bin move for a validated path.
        Returns (deleted_ok, skipped_due_to_lock, error_message).
        """
        if move_to_recycle:
            ok, err = send_to_recycle_bin(path)
            if ok:
                return True, False, ""
            return False, True, err

        try:
            if is_dir:
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
            return True, False, ""
        except PermissionError:
            return False, True, ""
        except FileNotFoundError:
            return False, False, ""
        except Exception as e:
            return False, False, str(e)

    def delete_items(self, item_paths: List[str], dry_run: bool = False, move_to_recycle: bool = False) -> Dict[str, Any]:
        """
        Safely delete specific file paths or directories, or move them to Recycle Bin.
        Guarantees Windows stability by strictly forbidding critical system paths.
        Handles locked files gracefully, skips them without crashing.
        """
        deleted_count = 0
        freed_bytes = 0
        skipped_count = 0
        errors = []

        for p in item_paths:
            if p in ("C:\\$Recycle.Bin", "recycle_bin", "recycle_bin_all"):
                if not dry_run:
                    empty_recycle_bin("C:\\")
                deleted_count += 1
                continue

            if not p or not os.path.exists(p):
                continue

            norm_p = os.path.normpath(p).lower()
            allowed, block_reason = self._is_path_allowed_for_deletion(norm_p)
            if not allowed:
                errors.append(f"{block_reason}: {p}")
                skipped_count += 1
                continue

            is_dir = os.path.isdir(p)
            sz = 0
            try:
                if is_dir:
                    for root, _, files in os.walk(p):
                        for f in files:
                            try:
                                sz += os.path.getsize(os.path.join(root, f))
                            except OSError:
                                pass
                else:
                    sz = os.path.getsize(p)
            except OSError:
                pass

            if dry_run:
                freed_bytes += sz
                deleted_count += 1
                continue

            ok, skipped, err = self._delete_single_entry(p, is_dir=is_dir, move_to_recycle=move_to_recycle)
            if ok:
                freed_bytes += sz
                deleted_count += 1
            elif skipped:
                skipped_count += 1
                if err and not move_to_recycle:
                    errors.append(f"Dilewati ({os.path.basename(p)}): {err}")
            elif err:
                errors.append(f"Gagal menghapus {os.path.basename(p)}: {err}")

        return {
            "status": "success",
            "dry_run": dry_run,
            "move_to_recycle": move_to_recycle,
            "delete_mode": "recycle" if move_to_recycle else "permanent",
            "deleted_count": deleted_count,
            "skipped_count": skipped_count,
            "freed_bytes": freed_bytes,
            "freed_formatted": self.format_size(freed_bytes),
            "errors": errors[:25],
            "new_disk_info": get_disk_c_info(),
            "new_recycle_bin": get_recycle_bin_info(),
        }

    def delete_category(
        self,
        category_id: str,
        dry_run: bool = False,
        min_age_days: int = 0,
        move_to_recycle: bool = False,
    ) -> Dict[str, Any]:
        """
        Delete items in a category safely (permanently or moved to Recycle Bin).
        - Respects `file_filter` (e.g., thumbcache_* only in Windows\\Explorer!).
        - Handles single-file paths (e.g., MEMORY.DMP).
        - Supports `min_age_days` (e.g., 30) to clean ONLY dormant/old files while keeping recent cache!
        """
        targets = self.get_scan_targets()
        if category_id == "recycle_bin":
            if not dry_run:
                empty_recycle_bin("C:\\")
            return {
                "status": "success",
                "category_id": "recycle_bin",
                "message": "Recycle Bin telah dikosongkan.",
                "new_disk_info": get_disk_c_info(),
                "new_recycle_bin": get_recycle_bin_info(),
            }

        if category_id not in targets:
            return {"status": "error", "message": f"Kategori {category_id} tidak ditemukan."}

        target_info = targets[category_id]
        paths = target_info.get("paths", [])
        file_filter = target_info.get("file_filter", None)
        cutoff_ts = (time.time() - (min_age_days * 86400)) if min_age_days > 0 else float("inf")

        deleted_count = 0
        freed_bytes = 0
        skipped_count = 0

        def _dir_size(dpath: str) -> int:
            s = 0
            try:
                for root, _, files in os.walk(dpath):
                    for fn in files:
                        try:
                            s += os.path.getsize(os.path.join(root, fn))
                        except OSError:
                            pass
            except OSError:
                pass
            return s

        def _clean_recursive_aged(dpath: str, depth: int, max_d: int):
            nonlocal deleted_count, freed_bytes, skipped_count
            if depth > max_d:
                return
            try:
                with os.scandir(dpath) as it:
                    for entry in it:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                if file_filter and not file_filter(entry.name):
                                    continue
                                st = entry.stat(follow_symlinks=False)
                                if st.st_mtime <= cutoff_ts:
                                    if dry_run:
                                        freed_bytes += st.st_size
                                        deleted_count += 1
                                    else:
                                        ok, skipped, _ = self._delete_single_entry(entry.path, False, move_to_recycle)
                                        if ok:
                                            freed_bytes += st.st_size
                                            deleted_count += 1
                                        elif skipped:
                                            skipped_count += 1
                                else:
                                    skipped_count += 1
                            elif entry.is_dir(follow_symlinks=False):
                                _clean_recursive_aged(entry.path, depth + 1, max_d)
                                if not dry_run and not file_filter:
                                    try:
                                        os.rmdir(entry.path)
                                    except OSError:
                                        pass
                        except (PermissionError, OSError):
                            skipped_count += 1
            except (PermissionError, OSError):
                skipped_count += 1

        for base_path in paths:
            if not base_path or not os.path.exists(base_path):
                continue

            if os.path.isfile(base_path):
                try:
                    st = os.stat(base_path)
                    if st.st_mtime <= cutoff_ts:
                        if dry_run:
                            freed_bytes += st.st_size
                            deleted_count += 1
                        else:
                            ok, skipped, _ = self._delete_single_entry(base_path, False, move_to_recycle)
                            if ok:
                                freed_bytes += st.st_size
                                deleted_count += 1
                            elif skipped:
                                skipped_count += 1
                    else:
                        skipped_count += 1
                except (PermissionError, OSError):
                    skipped_count += 1
                continue

            if min_age_days > 0 or file_filter is not None:
                _clean_recursive_aged(base_path, 0, target_info.get("max_depth", 5))
            else:
                try:
                    with os.scandir(base_path) as it:
                        for entry in it:
                            try:
                                if entry.is_file(follow_symlinks=False):
                                    sz = entry.stat(follow_symlinks=False).st_size
                                    if dry_run:
                                        freed_bytes += sz
                                        deleted_count += 1
                                    else:
                                        ok, skipped, _ = self._delete_single_entry(entry.path, False, move_to_recycle)
                                        if ok:
                                            freed_bytes += sz
                                            deleted_count += 1
                                        elif skipped:
                                            skipped_count += 1
                                elif entry.is_dir(follow_symlinks=False):
                                    sz = _dir_size(entry.path)
                                    if dry_run:
                                        freed_bytes += sz
                                        deleted_count += 1
                                    else:
                                        ok, skipped, _ = self._delete_single_entry(entry.path, True, move_to_recycle)
                                        if ok:
                                            freed_bytes += sz
                                            deleted_count += 1
                                        elif skipped:
                                            skipped_count += 1
                            except (PermissionError, OSError):
                                skipped_count += 1
                except (PermissionError, OSError):
                    skipped_count += 1

        return {
            "status": "success",
            "category_id": category_id,
            "dry_run": dry_run,
            "min_age_days": min_age_days,
            "move_to_recycle": move_to_recycle,
            "delete_mode": "recycle" if move_to_recycle else "permanent",
            "deleted_count": deleted_count,
            "skipped_count": skipped_count,
            "freed_bytes": freed_bytes,
            "freed_formatted": self.format_size(freed_bytes),
            "new_disk_info": get_disk_c_info(),
            "new_recycle_bin": get_recycle_bin_info(),
        }

    @staticmethod
    def format_size(bytes_val: int) -> str:
        """Format bytes to human readable string (B, KB, MB, GB)."""
        if bytes_val < 1024:
            return f"{bytes_val} B"
        elif bytes_val < 1024 * 1024:
            return f"{bytes_val / 1024:.1f} KB"
        elif bytes_val < 1024 * 1024 * 1024:
            return f"{bytes_val / (1024*1024):.1f} MB"
        else:
            return f"{bytes_val / (1024*1024*1024):.2f} GB"

    @staticmethod
    def open_in_explorer(file_path: str) -> bool:
        """Safely highlight and open the file/folder in Windows Explorer without shell injection."""
        try:
            if not file_path:
                return False
            norm = os.path.normpath(file_path)
            if not os.path.exists(norm):
                parent = os.path.dirname(norm)
                if os.path.exists(parent):
                    subprocess.Popen(["explorer.exe", parent])
                    return True
                return False

            if os.path.isdir(norm):
                subprocess.Popen(["explorer.exe", norm])
            else:
                subprocess.Popen(["explorer.exe", f"/select,{norm}"])
            return True
        except Exception:
            return False
