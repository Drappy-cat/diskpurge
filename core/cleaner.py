"""
Core high-performance scanning and safe cleaning engine for Windows Disk C.
Designed for maximum safety, accuracy, speed, granular safety classification,
and real usage-frequency intelligence.
"""

import os
import sys
import re
import stat
import heapq
import shutil
import string
import time
import subprocess
import ctypes
from ctypes import wintypes
from typing import Dict, List, Any, Optional, Tuple, Callable
import concurrent.futures
import winreg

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
from core.exclusions import WhitelistManager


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


def is_hidden_entry(name: str, st: Optional[os.stat_result] = None) -> bool:
    """Return True if filename starts with '.'/'$' or has Windows FILE_ATTRIBUTE_HIDDEN."""
    if name.startswith(".") or name.startswith("$"):
        return True
    if st is not None:
        attrs = getattr(st, "st_file_attributes", 0)
        hidden_flag = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
        if attrs & hidden_flag:
            return True
    return False


def is_admin_required_path(path: str) -> bool:
    """Return True if deleting or inspecting the path typically requires Administrator rights."""
    if not path:
        return False
    norm = os.path.normpath(path).lower()
    admin_markers = (
        "c:\\windows\\",
        "c:\\programdata\\usoshared",
        "c:\\programdata\\usoprivate",
        "c:\\programdata\\microsoft\\windows\\wer",
        "c:\\windows.old",
        "c:\\esd",
        "c:\\config.msi",
        "\\$recycle.bin",
        "\\$windows.~bt",
        "\\$windows.~ws",
        "\\$sysreset",
        "\\$winreagent",
        "\\$getcurrent",
        "\\$inplace.~tr",
        "\\config.msi",
        "\\found.",
    )
    return any(m in norm for m in admin_markers) or (len(norm) >= 4 and norm[2:4] == "\\$")


def restart_as_admin(
    port: Optional[int] = None,
    no_browser: bool = False,
    extra_args: Optional[List[str]] = None,
) -> bool:
    """Relaunch the application with elevated Administrator privileges via Windows UAC."""
    try:
        script = os.path.abspath(sys.argv[0])
        work_dir = os.path.dirname(script) or os.getcwd()
        arg_list: List[str] = [f'"{script}"']

        raw_extra = list(extra_args) if extra_args is not None else list(sys.argv[1:])
        skip_next = False
        for a in raw_extra:
            if skip_next:
                skip_next = False
                continue
            if a in ("--no-elevate", "--no-browser"):
                continue
            if a.isdigit() and port is not None:
                continue
            arg_list.append(f'"{a}"')

        if port is not None:
            arg_list.append(str(int(port)))
        if no_browser:
            arg_list.append("--no-browser")

        params = " ".join(arg_list)
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, work_dir, 1)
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
    """Query Windows Recycle Bin for a given drive, or across ALL drives when drive=='ALL'."""
    raw = str(drive or "C:\\").strip().upper()
    if raw == "ALL":
        total_items = 0
        total_bytes = 0
        per_drive: List[Dict[str, Any]] = []
        for drv in get_available_drives():
            rb = get_recycle_bin_info(drv["root"])
            total_items += rb["items"]
            total_bytes += rb["size_bytes"]
            if rb["items"] > 0 or rb["size_bytes"] > 0:
                per_drive.append(rb)
        return {
            "drive": "ALL",
            "items": total_items,
            "size_bytes": total_bytes,
            "size_mb": round(total_bytes / (1024**2), 2),
            "size_gb": round(total_bytes / (1024**3), 2),
            "size_formatted": JunkScanner.format_size(total_bytes),
            "per_drive": per_drive,
        }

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
    """Empty Windows Recycle Bin without prompt or sound for the given drive (or ALL drives)."""
    raw = str(drive or "").strip().upper()
    drive_root = None if (not drive or raw == "ALL") else _normalize_drive_root(drive)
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
    - DISM Component Store (WinSxS) Analysis & Cleanup
    - DriverStore Duplicate Old Driver Package Scanner & Safe Cleaner (pnputil)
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
    def analyze_winsxs() -> Dict[str, Any]:
        """Run DISM /AnalyzeComponentStore (requires Admin) to report reclaimable WinSxS updates."""
        if not is_admin():
            return {
                "status": "requires_admin",
                "message": "Analisis WinSxS (/AnalyzeComponentStore) memerlukan hak akses Administrator.",
            }
        cmd = ["Dism.exe", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            out = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
            if res.returncode != 0:
                return {
                    "status": "error",
                    "message": res.stderr.strip() or f"DISM Analyze keluar dengan kode {res.returncode}",
                    "output": out.strip(),
                }
            parsed: Dict[str, str] = {}
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kl = k.strip().lower()
                    val = v.strip()
                    if "windows explorer reported size" in kl:
                        parsed["explorer_size"] = val
                    elif "actual size of component store" in kl:
                        parsed["actual_size"] = val
                    elif "backups and disabled features" in kl:
                        parsed["backups_size"] = val
                    elif "cache and temporary data" in kl:
                        parsed["cache_temp_size"] = val
                    elif "component store cleanup recommended" in kl:
                        parsed["cleanup_recommended"] = val
                    elif "number of reclaimable packages" in kl:
                        parsed["reclaimable_packages"] = val
            return {
                "status": "success",
                "metrics": parsed,
                "output": out.strip(),
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Analisis DISM melebihi batas waktu (3 menit)."}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    @staticmethod
    def run_dism_cleanup(restore_health: bool = False) -> Dict[str, Any]:
        if not is_admin():
            return {
                "status": "error",
                "message": "DISM Cleanup memerlukan hak Administrator. Silakan klik tombol 'Aktifkan Admin'."
            }

        logs: List[str] = []
        try:
            if restore_health:
                rh = subprocess.run(
                    ["Dism.exe", "/online", "/Cleanup-Image", "/RestoreHealth"],
                    capture_output=True, text=True, timeout=420,
                )
                logs.append("[RestoreHealth]\n" + (rh.stdout or rh.stderr or "").strip())
                if rh.returncode != 0:
                    return {
                        "status": "error",
                        "message": rh.stderr.strip() or rh.stdout.strip() or f"DISM RestoreHealth gagal ({rh.returncode})",
                        "output": "\n\n".join(logs),
                    }

            res = subprocess.run(
                ["Dism.exe", "/online", "/Cleanup-Image", "/StartComponentCleanup"],
                capture_output=True, text=True, timeout=300,
            )
            logs.append("[StartComponentCleanup]\n" + (res.stdout or res.stderr or "").strip())
            if res.returncode == 0:
                return {
                    "status": "success",
                    "message": "Pembersihan komponen Windows Update (DISM WinSxS) berhasil diselesaikan.",
                    "output": "\n\n".join(logs),
                    "new_disk_info": get_disk_c_info()
                }
            return {
                "status": "error",
                "message": res.stderr.strip() or res.stdout.strip() or f"DISM keluar dengan kode {res.returncode}",
                "output": "\n\n".join(logs),
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Proses DISM melebihi batas waktu."}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    @staticmethod
    def _get_bound_oem_infs() -> set:
        """Read currently bound OEM INF names from HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class."""
        bound = set()
        try:
            base = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Class")
        except OSError:
            return bound
        try:
            i = 0
            while True:
                try:
                    cls_guid = winreg.EnumKey(base, i)
                    i += 1
                except OSError:
                    break
                try:
                    ck = winreg.OpenKey(base, cls_guid)
                except OSError:
                    continue
                try:
                    j = 0
                    while True:
                        try:
                            sub = winreg.EnumKey(ck, j)
                            j += 1
                        except OSError:
                            break
                        try:
                            sk = winreg.OpenKey(ck, sub)
                            try:
                                inf, _ = winreg.QueryValueEx(sk, "InfPath")
                                inf_s = str(inf or "").strip().lower()
                                if inf_s.startswith("oem") and inf_s.endswith(".inf"):
                                    bound.add(inf_s)
                            except OSError:
                                pass
                            winreg.CloseKey(sk)
                        except OSError:
                            pass
                finally:
                    winreg.CloseKey(ck)
        finally:
            winreg.CloseKey(base)
        return bound

    @classmethod
    def scan_duplicate_drivers(cls) -> Dict[str, Any]:
        """
        Detect duplicate/old OEM driver packages in Windows DriverStore\\FileRepository.
        Never marks any actively bound driver (Control\\Class) or the sole remaining version as removable.
        """
        t0 = time.time()
        bound_infs = cls._get_bound_oem_infs()
        try:
            res = subprocess.run(["pnputil", "/enum-drivers"], capture_output=True, text=True, timeout=20)
            lines = (res.stdout or "").splitlines()
        except Exception as e:
            return {"status": "error", "message": str(e), "items": [], "total_bytes": 0}

        drivers: List[Dict[str, Any]] = []
        curr: Dict[str, Any] = {}
        for line in lines:
            s = line.strip()
            if s.startswith("Published Name:"):
                curr = {"published": s.split(":", 1)[1].strip().lower()}
            elif s.startswith("Original Name:"):
                curr["original"] = s.split(":", 1)[1].strip().lower()
            elif s.startswith("Provider Name:"):
                curr["provider"] = s.split(":", 1)[1].strip()
            elif s.startswith("Class Name:"):
                curr["class_name"] = s.split(":", 1)[1].strip()
            elif s.startswith("Driver Version:"):
                curr["version"] = s.split(":", 1)[1].strip()
                if curr.get("published") and curr.get("original"):
                    drivers.append(curr)
                curr = {}

        by_orig: Dict[str, List[Dict[str, Any]]] = {}
        for d in drivers:
            by_orig.setdefault(d["original"], []).append(d)

        dup_origs = {k: v for k, v in by_orig.items() if len(v) > 1}
        repo_root = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), r"System32\DriverStore\FileRepository")
        inf_root = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "INF")

        repo_by_inf: Dict[str, List[Tuple[str, float, int]]] = {}
        if dup_origs and os.path.isdir(repo_root):
            try:
                for entry in os.scandir(repo_root):
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    low = entry.name.lower()
                    if ".inf_" not in low:
                        continue
                    prefix = low.split(".inf_", 1)[0] + ".inf"
                    if prefix not in dup_origs:
                        continue
                    sz = 0
                    for root, _, files in os.walk(entry.path):
                        for fn in files:
                            try:
                                sz += os.path.getsize(os.path.join(root, fn))
                            except OSError:
                                pass
                    try:
                        mt = entry.stat(follow_symlinks=False).st_mtime
                    except OSError:
                        mt = 0.0
                    repo_by_inf.setdefault(prefix, []).append((entry.name, mt, sz))
            except OSError:
                pass

        removable_items: List[Dict[str, Any]] = []
        total_reclaim_bytes = 0

        for orig, grp in dup_origs.items():
            # Enrich each INF with INF file mtime so we can keep the newest if none are directly bound
            enriched_grp = []
            for d in grp:
                inf_file = os.path.join(inf_root, d["published"])
                try:
                    inf_mt = os.path.getmtime(inf_file)
                except OSError:
                    inf_mt = 0.0
                is_bound = d["published"] in bound_infs
                enriched_grp.append({**d, "inf_mtime": inf_mt, "is_bound": is_bound})

            # Keep all bound entries, OR if none are directly bound (e.g., extension INFs), keep the newest entry
            has_bound = any(x["is_bound"] for x in enriched_grp)
            enriched_grp.sort(key=lambda x: (1 if x["is_bound"] else 0, x["inf_mtime"]), reverse=True)
            keep_set = {x["published"] for x in enriched_grp if x["is_bound"]} if has_bound else {enriched_grp[0]["published"]}

            # Pair folders in FileRepository by closest mtime
            folders = list(repo_by_inf.get(orig, []))
            used_folders = set()
            paired_sizes: Dict[str, int] = {}
            for x in enriched_grp:
                best_idx = None
                best_diff = float("inf")
                for idx, (_, fmt, _) in enumerate(folders):
                    if idx in used_folders:
                        continue
                    diff = abs(fmt - x["inf_mtime"])
                    if diff < best_diff:
                        best_diff = diff
                        best_idx = idx
                if best_idx is not None:
                    used_folders.add(best_idx)
                    paired_sizes[x["published"]] = folders[best_idx][2]
                else:
                    paired_sizes[x["published"]] = 0

            for x in enriched_grp:
                if x["published"] in keep_set:
                    continue
                sz = paired_sizes.get(x["published"], 0)
                total_reclaim_bytes += sz
                removable_items.append({
                    "published_name": x["published"],
                    "original_name": orig,
                    "provider": x.get("provider", ""),
                    "class_name": x.get("class_name", ""),
                    "version": x.get("version", ""),
                    "size_bytes": sz,
                    "size_formatted": JunkScanner.format_size(sz),
                    "active_counterparts": sorted(keep_set),
                })

        removable_items.sort(key=lambda x: x["size_bytes"], reverse=True)
        return {
            "status": "success",
            "is_admin": is_admin(),
            "scan_duration_sec": round(time.time() - t0, 2),
            "total_oem_drivers": len(drivers),
            "duplicate_groups": len(dup_origs),
            "removable_count": len(removable_items),
            "total_bytes": total_reclaim_bytes,
            "total_formatted": JunkScanner.format_size(total_reclaim_bytes),
            "items": removable_items,
        }

    @classmethod
    def clean_duplicate_drivers(cls, published_names: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Safely uninstall inactive duplicate OEM drivers via `pnputil /delete-driver <oemXX.inf>`
        WITHOUT `/force` so Windows PnP refuses to remove any driver still bound to hardware.
        """
        if not is_admin():
            return {
                "status": "error",
                "message": "Menghapus driver lama di DriverStore memerlukan hak akses Administrator.",
            }

        scan = cls.scan_duplicate_drivers()
        candidates = {it["published_name"]: it for it in scan.get("items", [])}
        if published_names:
            requested = [str(x).strip().lower() for x in published_names if str(x).strip()]
            targets = [candidates[n] for n in requested if n in candidates]
        else:
            targets = list(candidates.values())

        if not targets:
            return {
                "status": "success",
                "deleted_count": 0,
                "skipped_count": 0,
                "freed_bytes": 0,
                "freed_formatted": "0 B",
                "message": "Tidak ada paket driver duplikat non-aktif yang memenuhi syarat untuk dihapus.",
                "details": [],
                "new_disk_info": get_disk_c_info(),
            }

        deleted_count = 0
        skipped_count = 0
        freed_bytes = 0
        details: List[str] = []

        for item in targets:
            pub = item["published_name"]
            if not re.match(r"^oem\d+\.inf$", pub):
                skipped_count += 1
                continue
            try:
                # Deliberately NEVER pass /force so bound/needed drivers are protected by Windows PnP
                res = subprocess.run(["pnputil", "/delete-driver", pub], capture_output=True, text=True, timeout=30)
                if res.returncode == 0:
                    deleted_count += 1
                    freed_bytes += int(item.get("size_bytes", 0) or 0)
                    details.append(f"[OK] {pub} ({item['original_name']}, {item['size_formatted']}) dihapus.")
                else:
                    skipped_count += 1
                    err_msg = (res.stdout or res.stderr or "").strip().splitlines()[-1] if (res.stdout or res.stderr) else f"kode {res.returncode}"
                    details.append(f"[LEWATI] {pub} ({item['original_name']}): {err_msg}")
            except Exception as e:
                skipped_count += 1
                details.append(f"[ERROR] {pub}: {e}")

        return {
            "status": "success",
            "deleted_count": deleted_count,
            "skipped_count": skipped_count,
            "freed_bytes": freed_bytes,
            "freed_formatted": JunkScanner.format_size(freed_bytes),
            "message": f"Selesai: {deleted_count} driver duplikat dihapus ({JunkScanner.format_size(freed_bytes)}), {skipped_count} dilewati.",
            "details": details,
            "new_disk_info": get_disk_c_info(),
        }

    @staticmethod
    def launch_cleanmgr(drive: str = "C:") -> bool:
        drv = _normalize_drive_root(drive)[:2]
        try:
            subprocess.Popen(["cleanmgr.exe", "/d", drv], shell=False)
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

    @staticmethod
    def scan_shadow_copies() -> Dict[str, Any]:
        """Inspect Volume Shadow Copy storage and snapshots via vssadmin (requires Admin)."""
        if not is_admin():
            return {
                "status": "requires_admin",
                "message": "Memeriksa Volume Shadow Copy (vssadmin) memerlukan hak akses Administrator.",
                "storages": [],
                "shadows_count": 0,
            }
        try:
            stor_res = subprocess.run(["vssadmin", "list", "shadowstorage"], capture_output=True, text=True, timeout=20)
            shd_res = subprocess.run(["vssadmin", "list", "shadows"], capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Perintah vssadmin melebihi batas waktu.", "storages": [], "shadows_count": 0}
        except Exception as e:
            return {"status": "error", "message": str(e), "storages": [], "shadows_count": 0}

        stor_out = (stor_res.stdout or "") + ("\n" + stor_res.stderr if stor_res.stderr else "")
        shd_out = (shd_res.stdout or "") + ("\n" + shd_res.stderr if shd_res.stderr else "")

        storages: List[Dict[str, str]] = []
        curr: Dict[str, str] = {}
        for line in stor_out.splitlines():
            s = line.strip()
            low = s.lower()
            if low.startswith("for volume:"):
                if curr.get("volume"):
                    storages.append(curr)
                m = re.search(r"\(([A-Z]:)\)", s, re.I)
                curr = {"volume": (m.group(1).upper() if m else s.split(":", 1)[1].strip()), "used": "-", "allocated": "-", "max": "-"}
            elif low.startswith("used shadow copy storage space:") and curr:
                curr["used"] = s.split(":", 1)[1].strip()
            elif low.startswith("allocated shadow copy storage space:") and curr:
                curr["allocated"] = s.split(":", 1)[1].strip()
            elif low.startswith("maximum shadow copy storage space:") and curr:
                curr["max"] = s.split(":", 1)[1].strip()
        if curr.get("volume"):
            storages.append(curr)

        shadows_count = len(re.findall(r"(?im)^\s*Shadow Copy ID:", shd_out))
        return {
            "status": "success",
            "is_admin": True,
            "storages": storages,
            "shadows_count": shadows_count,
            "output": (stor_out.strip() + "\n\n" + shd_out.strip()).strip(),
        }

    @staticmethod
    def clean_oldest_shadow_copy(drive: str = "C:") -> Dict[str, Any]:
        """Safely delete ONLY the oldest Volume Shadow Copy snapshot on the given drive."""
        if not is_admin():
            return {"status": "error", "message": "Menghapus Shadow Copy memerlukan hak akses Administrator."}
        drv = f"{str(drive or 'C:').strip()[0].upper()}:"
        if not re.match(r"^[A-Z]:$", drv):
            return {"status": "error", "message": "Drive tidak valid."}
        try:
            res = subprocess.run(
                ["vssadmin", "delete", "shadows", f"/for={drv}", "/oldest", "/quiet"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            out = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
            if res.returncode == 0:
                return {
                    "status": "success",
                    "drive": drv,
                    "message": f"Snapshot Shadow Copy terlama di Drive {drv} berhasil dihapus.",
                    "output": out.strip(),
                    "new_disk_info": get_disk_info(drv),
                }
            return {
                "status": "error",
                "drive": drv,
                "message": out.strip() or f"vssadmin gagal (kode {res.returncode}).",
                "output": out.strip(),
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    @staticmethod
    def scan_vhdx_stores() -> Dict[str, Any]:
        """Discover WSL2 distro (ext4.vhdx) and Docker Desktop (docker_data.vhdx) virtual disks."""
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        user_profile = os.environ.get("USERPROFILE", "")
        candidates: List[Tuple[str, str]] = []

        if local_appdata and os.path.isdir(os.path.join(local_appdata, "Packages")):
            try:
                with os.scandir(os.path.join(local_appdata, "Packages")) as it:
                    for pkg in it:
                        if pkg.is_dir(follow_symlinks=False):
                            p = os.path.join(pkg.path, "LocalState", "ext4.vhdx")
                            if os.path.isfile(p):
                                candidates.append((f"WSL2 ({pkg.name.split('_')[0]})", p))
            except OSError:
                pass

        for docker_sub in (r"Docker\wsl\disk\docker_data.vhdx", r"Docker\wsl\data\ext4.vhdx"):
            if local_appdata:
                dp = os.path.join(local_appdata, docker_sub)
                if os.path.isfile(dp):
                    candidates.append(("Docker Desktop VHDX", dp))

        if user_profile and os.path.isdir(user_profile):
            for base_sub in (".wsl", "WSL", "Docker"):
                root_c = os.path.join(user_profile, base_sub)
                if os.path.isdir(root_c):
                    for r, _, files in os.walk(root_c):
                        for fn in files:
                            if fn.lower() in ("ext4.vhdx", "docker_data.vhdx"):
                                candidates.append(("WSL2 / User VHDX", os.path.join(r, fn)))

        seen = set()
        items: List[Dict[str, Any]] = []
        total_bytes = 0
        for kind, p in candidates:
            norm = os.path.normcase(os.path.normpath(p))
            if norm in seen:
                continue
            seen.add(norm)
            try:
                st = os.stat(p)
                sz = st.st_size
            except OSError:
                continue
            total_bytes += sz
            drv = f"{p[0].upper()}:" if len(p) >= 2 and p[1] == ":" else "C:"
            items.append({
                "kind": kind,
                "name": os.path.basename(p),
                "path": p,
                "drive": drv,
                "size_bytes": sz,
                "size_formatted": JunkScanner.format_size(sz),
            })

        items.sort(key=lambda x: x["size_bytes"], reverse=True)
        return {
            "status": "success",
            "is_admin": is_admin(),
            "total_items": len(items),
            "total_bytes": total_bytes,
            "total_formatted": JunkScanner.format_size(total_bytes),
            "items": items,
        }

    @staticmethod
    def compact_vhdx(vhdx_path: str) -> Dict[str, Any]:
        """
        Safely shut down WSL2 and compact a WSL2/Docker .vhdx virtual disk via diskpart.
        Strictly restricts target path to allowlisted WSL2/Docker VHDX locations.
        """
        if not is_admin():
            return {"status": "error", "message": "Kompresi VHDX (diskpart) memerlukan hak akses Administrator."}
        raw = str(vhdx_path or "").strip()
        if not raw or any(ch in raw for ch in ('"', "\n", "\r")):
            return {"status": "error", "message": "Path VHDX tidak valid."}
        norm = os.path.normcase(os.path.normpath(raw))
        base = os.path.basename(norm)
        if base not in ("ext4.vhdx", "docker_data.vhdx") or not os.path.isfile(raw):
            return {"status": "error", "message": "Hanya file VHDX milik WSL2 (ext4.vhdx) atau Docker Desktop (docker_data.vhdx) yang diizinkan."}

        local_appdata = os.path.normcase(os.path.normpath(os.environ.get("LOCALAPPDATA", "")))
        user_profile = os.path.normcase(os.path.normpath(os.environ.get("USERPROFILE", "")))
        allowed_roots = tuple(r for r in (local_appdata, user_profile) if r and os.path.isdir(r))
        if not allowed_roots or not any(norm.startswith(r + "\\") for r in allowed_roots):
            return {"status": "error", "message": "Lokasi VHDX berada di luar direktori pengguna yang diizinkan."}

        import tempfile
        before_bytes = os.path.getsize(raw)
        script_path = ""
        try:
            subprocess.run(["wsl.exe", "--shutdown"], capture_output=True, text=True, timeout=20)
            fd, script_path = tempfile.mkstemp(suffix=".txt", prefix="diskpurge_vhdx_")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(f'select vdisk file="{raw}"\nattach vdisk readonly\ncompact vdisk\ndetach vdisk\nexit\n')
            res = subprocess.run(["diskpart", "/s", script_path], capture_output=True, text=True, timeout=300)
            out = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
            if res.returncode != 0:
                return {"status": "error", "message": out.strip() or f"diskpart gagal (kode {res.returncode}).", "output": out.strip()}
            after_bytes = os.path.getsize(raw)
            freed = max(0, before_bytes - after_bytes)
            drv = f"{raw[0].upper()}:" if len(raw) >= 2 and raw[1] == ":" else "C:"
            return {
                "status": "success",
                "path": raw,
                "before_bytes": before_bytes,
                "after_bytes": after_bytes,
                "freed_bytes": freed,
                "freed_formatted": JunkScanner.format_size(freed),
                "message": f"Kompresi selesai: {JunkScanner.format_size(before_bytes)} -> {JunkScanner.format_size(after_bytes)} (hemat {JunkScanner.format_size(freed)}).",
                "output": out.strip(),
                "new_disk_info": get_disk_info(drv),
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Kompresi VHDX melebihi batas waktu (5 menit)."}
        except Exception as e:
            return {"status": "error", "message": str(e)}
        finally:
            if script_path and os.path.exists(script_path):
                try:
                    os.remove(script_path)
                except OSError:
                    pass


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
                ("Windows (Sistem Operasi)", r"C:\Windows", "do_not_delete", "Folder inti OS Windows. Jangan dihapus manual, gunakan DISM / Alat Sistem."),
                ("Program Files (64-bit)", r"C:\Program Files", "do_not_delete", "Binary aplikasi 64-bit. Gunakan tab Aplikasi & Startup untuk uninstall resmi."),
                ("Program Files (x86)", r"C:\Program Files (x86)", "do_not_delete", "Binary aplikasi 32-bit. Gunakan tab Aplikasi & Startup untuk uninstall resmi."),
                ("ProgramData", r"C:\ProgramData", "caution", "Data bersama aplikasi (NVIDIA, Blackmagic, Package Cache). Hanya bersihkan subfolder cache."),
                ("Users (Data Pengguna)", r"C:\Users", "caution", "Berisi profil, dokumen pribadi, dan AppData cache pengguna."),
                ("Laragon / Web Server", r"C:\laragon", "caution", "Server lokal & proyek web. Periksa proyek lama sebelum hapus."),
                ("Xbox & Games", r"C:\XboxGames", "caution", "Instalasi game Microsoft Store / Xbox."),
                ("Windows.old (Upgrade Lama)", r"C:\Windows.old", "caution", "Cadangan instalasi Windows sebelumnya (folder tersembunyi/sistem)."),
                ("$WINDOWS.~BT (Setup Update)", r"C:\$WINDOWS.~BT", "caution", "Folder tersembunyi sisa installer fitur Windows Update."),
                ("$WinREAgent (Recovery Setup)", r"C:\$WinREAgent", "caution", "Folder tersembunyi sisa agen Windows Recovery."),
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
                "usage_level": "unused", "usage_rank": 1, "usage_label": "Tidak diketahui", "usage_emoji": "", "age_label": "-"
            }
            try:
                st_root = os.stat(path)
                hidden_flag = is_hidden_entry(os.path.basename(path), st_root)
            except OSError:
                hidden_flag = is_hidden_entry(os.path.basename(path))
            return {
                "name": label,
                "path": path,
                "drive": drive_label,
                "is_hidden": hidden_flag,
                "size_bytes": total,
                "size_formatted": JunkScanner.format_size(total),
                "percent_of_used": pct,
                "safety": safety,
                "safety_label": tier["label"],
                "safety_emoji": "",
                "description": desc,
                "usage_level": usage["usage_level"],
                "usage_label": usage["usage_label"],
                "usage_emoji": "",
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
            return "very_safe", "Folder temporer, log, atau shader cache: sangat aman dibersihkan."

        if any(tok in base for tok in ("cache", "ota-artifacts", "downloader", "npm-cache", "go-build", "ms-playwright")):
            return "safe", "Folder cache atau arsip installer lama: aman dibersihkan dan dapat dibuat ulang."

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
                                "is_hidden": is_hidden_entry(e.name, st),
                                "size_bytes": st.st_size,
                                "size_formatted": JunkScanner.format_size(st.st_size),
                                "safety": safety,
                                "safety_label": tier["label"],
                                "safety_emoji": "",
                                "description": desc,
                                "usage_level": usage["usage_level"],
                                "usage_label": usage["usage_label"],
                                "usage_emoji": "",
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
            try:
                dir_hidden = is_hidden_entry(name, os.stat(path))
            except OSError:
                dir_hidden = is_hidden_entry(name)
            return {
                "name": name,
                "path": path,
                "is_dir": True,
                "is_hidden": dir_hidden,
                "size_bytes": total,
                "size_formatted": JunkScanner.format_size(total),
                "safety": safety,
                "safety_label": tier["label"],
                "safety_emoji": "",
                "description": desc,
                "usage_level": usage["usage_level"],
                "usage_label": usage["usage_label"],
                "usage_emoji": "",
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
    Project dependencies scanner (node_modules, .venv, venv) across all fixed drives.
    Inspects parent project source activity so developers distinguish active vs dormant projects.
    """
    @staticmethod
    def scan_dependencies(max_results: int = 80, drive: str = "ALL") -> Dict[str, Any]:
        user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Default")
        raw_drive = str(drive or "ALL").strip().upper()
        system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")

        search_dirs: List[str] = []
        if raw_drive in ("ALL", system_drive):
            search_dirs.extend([
                os.path.join(user_profile, "Documents"),
                os.path.join(user_profile, "Desktop"),
                os.path.join(user_profile, "IdeaProjects"),
                os.path.join(user_profile, "PycharmProjects"),
                os.path.join(user_profile, "Projects"),
                r"C:\laragon\www",
            ])

        skip_drive_roots = {
            "windows", "program files", "program files (x86)", "programdata",
            "users", "$recycle.bin", "system volume information", "recovery",
            "windowsapps", "xboxgames", "onedrivetemp", "perflogs",
        }
        for drv in get_available_drives():
            if raw_drive != "ALL" and drv["drive"] != raw_drive:
                continue
            if drv["drive"] == system_drive:
                continue
            droot = drv["root"]
            search_dirs.append(droot)
            try:
                with os.scandir(droot) as it:
                    for top in it:
                        if top.is_dir(follow_symlinks=False) and top.name.lower() not in skip_drive_roots:
                            search_dirs.append(top.path)
            except OSError:
                pass

        found_items = []
        seen_paths = set()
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
                        if project_entry.name.lower() in skip_drive_roots:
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
                                            norm_sub = os.path.normpath(sub.path).lower()
                                            if norm_sub in seen_paths:
                                                continue
                                            sz, cnt = _calc_folder_size(sub.path)
                                            if sz > 10 * (1024**2):
                                                seen_paths.add(norm_sub)
                                                dep_mtime = sub.stat(follow_symlinks=False).st_mtime
                                                proj_mtime = _project_latest_source_mtime(project_entry.path) or dep_mtime
                                                usage = SafetyClassifier.classify_file_usage(proj_mtime, now=now)
                                                days = usage["days_unused"]

                                                if days >= 30:
                                                    safety = "safe"
                                                    safety_reason = f"Proyek tidak aktif selama {usage['age_label']}. Sangat aman dihapus dan bisa diinstal ulang via `{reinstall_cmd}`."
                                                    rec, rec_label = "prioritize_clean", "Proyek Dormant (Prioritas Hapus)"
                                                elif days >= 8:
                                                    safety = "safe"
                                                    safety_reason = f"Proyek terakhir diubah {usage['age_label']}. Aman dibersihkan jika sedang tidak dikerjakan."
                                                    rec, rec_label = "safe_to_clean", "Aman Dibersihkan"
                                                else:
                                                    safety = "caution"
                                                    safety_reason = f"Proyek AKTIF (terakhir diedit {usage['age_label']}). Jika dihapus, Anda perlu menjalankan `{reinstall_cmd}` lagi."
                                                    rec, rec_label = "review_first", "Proyek Aktif (Hati-hati)"

                                                tier = SAFETY_TIERS[safety]
                                                total_bytes += sz
                                                drv_lbl = f"{sub.path[0].upper()}:" if len(sub.path) >= 2 and sub.path[1] == ":" else "C:"
                                                found_items.append({
                                                    "id": f"dep_{len(found_items)}",
                                                    "name": f"{project_entry.name} / {sub.name}",
                                                    "project_name": project_entry.name,
                                                    "dependency_type": dep_type,
                                                    "path": sub.path,
                                                    "drive": drv_lbl,
                                                    "is_hidden": is_hidden_entry(sub.name),
                                                    "size_bytes": sz,
                                                    "size_formatted": JunkScanner.format_size(sz),
                                                    "file_count": cnt,
                                                    "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(proj_mtime)),
                                                    "modified_timestamp": proj_mtime,
                                                    "safety": safety,
                                                    "safety_rank": tier["rank"],
                                                    "safety_score": tier["score"],
                                                    "safety_label": tier["label"],
                                                    "safety_emoji": "",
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
            "drive": raw_drive,
            "total_items": len(found_items),
            "total_bytes": total_bytes,
            "size_formatted": JunkScanner.format_size(total_bytes),
            "items": found_items[:max_results]
        }


class JunkScanner:
    def __init__(self, whitelist: Optional[WhitelistManager] = None):
        self.user_profile = os.environ.get("USERPROFILE", "C:\\Users\\Default")
        self.local_appdata = os.environ.get("LOCALAPPDATA", os.path.join(self.user_profile, "AppData", "Local"))
        self.appdata = os.environ.get("APPDATA", os.path.join(self.user_profile, "AppData", "Roaming"))
        self.temp_dir = os.environ.get("TEMP", os.path.join(self.local_appdata, "Temp"))
        self.windir = os.environ.get("WINDIR", "C:\\Windows")
        self.programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
        self.telemetry = UsageTelemetryEngine()
        self.software_analyzer = SoftwareAnalyzer(telemetry=self.telemetry)
        self.startup_analyzer = StartupAnalyzer(telemetry=self.telemetry)
        self.whitelist = whitelist or WhitelistManager()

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
        Define known junk, cache, hidden, and log paths with granular safety explanations,
        delete impact descriptions, and owning software telemetry tags.
        """
        targets = {
            "user_temp": {
                "name": "User Temp Files (%TEMP%)",
                "category": "temp",
                "safety": "very_safe",
                "description": "File temporary aplikasi dan software pengguna yang sudah ditutup.",
                "safety_reason": "100% file sementara aplikasi. File yang masih aktif dipakai otomatis dilewati.",
                "delete_impact": "Nol dampak negatif. Windows dan aplikasi langsung membuat file temp baru bila perlu.",
                "paths": [self.temp_dir],
                "max_depth": 5
            },
            "windows_temp": {
                "name": "Windows System Temp",
                "category": "temp",
                "safety": "very_safe",
                "description": "File temporary sistem operasi Windows.",
                "safety_reason": "Folder sementara resmi milik Windows, bukan file sistem inti.",
                "delete_impact": "Nol risiko crash. File yang sedang terkunci otomatis dilewati.",
                "paths": [os.path.join(self.windir, "Temp")],
                "max_depth": 5
            },
            "directx_cache": {
                "name": "DirectX & GPU Shader Cache",
                "category": "temp",
                "safety": "very_safe",
                "description": "Kompilasi shader DirectX, NVIDIA, AMD, dan Intel.",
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
                "description": "Cache pratinjau thumbnail gambar dan ikon di Windows Explorer.",
                "safety_reason": "Hanya menghapus file thumbcache_*.db & iconcache_*.db (file lain di Explorer dilindungi).",
                "delete_impact": "Pratinjau gambar di Explorer akan dibuat ulang otomatis saat folder dibuka.",
                "paths": [
                    os.path.join(self.local_appdata, r"Microsoft\Windows\Explorer"),
                ],
                "file_filter": lambda n: n.lower().startswith("thumbcache_") or n.lower().startswith("iconcache_"),
                "max_depth": 2
            },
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
                "description": "Cache tersembunyi peer-to-peer download Windows Update.",
                "safety_reason": "Salinan paket update yang disimpan hanya untuk berbagi ke PC lain di jaringan (butuh Administrator).",
                "delete_impact": "Nol dampak pada stabilitas Windows.",
                "paths": [
                    os.path.join(self.windir, r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\cache"),
                ],
                "max_depth": 4
            },
            "crash_dumps": {
                "name": "Crash Dumps, Kernel Reports & WER",
                "category": "system",
                "safety": "very_safe",
                "description": "File rekaman saat program/kernel crash (.dmp) dan log Windows Error Reporting.",
                "safety_reason": "Hanya catatan diagnostik pasca-crash, tidak pernah dibutuhkan oleh Windows untuk berjalan.",
                "delete_impact": "Nol risiko. Sangat direkomendasikan dihapus.",
                "paths": [
                    os.path.join(self.local_appdata, "CrashDumps"),
                    os.path.join(self.local_appdata, r"Microsoft\Windows\WER\ReportArchive"),
                    os.path.join(self.local_appdata, r"Microsoft\Windows\WER\ReportQueue"),
                    os.path.join(self.programdata, r"Microsoft\Windows\WER\ReportArchive"),
                    os.path.join(self.programdata, r"Microsoft\Windows\WER\ReportQueue"),
                    os.path.join(self.windir, "Minidump"),
                    os.path.join(self.windir, "LiveKernelReports"),
                    os.path.join(self.windir, "MEMORY.DMP"),
                ],
                "max_depth": 4
            },
            "windows_logs": {
                "name": "Windows Update, Servicing & USO Logs",
                "category": "system",
                "safety": "very_safe",
                "description": "Arsip log instalasi Windows Update (CBS, DISM, NetSetup, PITR, USOShared, Panther).",
                "safety_reason": "Log teks/ETL riwayat instalasi. Log yang sedang dipakai Windows otomatis dilewati (butuh Administrator).",
                "delete_impact": "Nol dampak negatif pada performa maupun stabilitas Windows.",
                "paths": [
                    os.path.join(self.windir, r"Logs\CBS"),
                    os.path.join(self.windir, r"Logs\DISM"),
                    os.path.join(self.windir, r"Logs\WindowsUpdate"),
                    os.path.join(self.windir, r"Logs\NetSetup"),
                    os.path.join(self.windir, r"Logs\PITR"),
                    os.path.join(self.windir, r"Logs\waasmedic"),
                    os.path.join(self.windir, r"Logs\MeasuredBoot"),
                    os.path.join(self.windir, r"Logs\SIH"),
                    os.path.join(self.windir, "Panther"),
                    os.path.join(self.programdata, r"USOShared\Logs"),
                ],
                "max_depth": 4
            },
            "updater_download_cache": {
                "name": "Cache Updater Browser & INetCache",
                "category": "system",
                "safety": "very_safe",
                "description": "Sisa unduhan pembaruan otomatis Edge/Google Update dan temporary INetCache.",
                "safety_reason": "Hanya paket updater lama dan cache internet sementara sistem.",
                "delete_impact": "Browser dan Windows tetap berjalan normal.",
                "paths": [
                    os.path.join(self.local_appdata, r"Microsoft\Windows\INetCache"),
                    os.path.join(self.programdata, r"Microsoft\EdgeUpdate\Download"),
                    os.path.join(self.programdata, r"Google\Update\Download"),
                ],
                "max_depth": 4
            },
            "nvidia_installer_cache": {
                "name": "NVIDIA Driver, OTA & Installer Cache",
                "category": "system",
                "safety": "safe",
                "description": "Paket unduhan driver NVIDIA App (UpdateFramework OTA) dan installer lama.",
                "safety_reason": "Salinan installer/OTA driver lama; driver GPU aktif berada di Windows DriverStore.",
                "delete_impact": "Driver GPU Anda tetap berjalan normal.",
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
                "name": "Folder Tersembunyi Setup & Rollback Windows",
                "category": "hidden",
                "safety": "caution",
                "description": "Folder tersembunyi sisa upgrade/recovery Windows ($WINDOWS.~BT, $SysReset, $WinREAgent, Windows.old, ESD, Config.Msi).",
                "safety_reason": "Folder cadangan instalasi atau rollback versi Windows sebelumnya (butuh Administrator).",
                "delete_impact": "Anda tidak dapat melakukan rollback ke versi Windows lama setelah folder ini dihapus.",
                "paths": [
                    r"C:\$WINDOWS.~BT",
                    r"C:\$Windows.~WS",
                    r"C:\$SysReset",
                    r"C:\$GetCurrent",
                    r"C:\$INPLACE.~TR",
                    r"C:\$WinREAgent",
                    r"C:\Windows.old",
                    r"C:\ESD",
                    r"C:\Config.Msi",
                ],
                "max_depth": 4
            },
            "npm_cache": {
                "name": "Node.js NPM Cache (_cacache)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache download paket NPM. Proyek Node.js Anda tetap aman.",
                "safety_reason": "Salinan paket lokal NPM; tidak memengaruhi folder node_modules proyek yang sudah ada.",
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
                "name": "Python Pip & uv Package Cache",
                "category": "dev",
                "safety": "safe",
                "description": "Cache download wheel (.whl) dan arsip paket pip / uv Python.",
                "safety_reason": "Hanya cache unduhan; library Python yang sudah terpasang tetap aman.",
                "delete_impact": "`pip install` atau `uv` berikutnya akan mengunduh ulang file wheel.",
                "app_exes": ["python.exe", "uv.exe"],
                "app_keywords": ["python", "uv"],
                "paths": [
                    os.path.join(self.local_appdata, r"pip\cache"),
                    os.path.join(self.local_appdata, r"uv\cache"),
                ],
                "max_depth": 8
            },
            "gradle_cache": {
                "name": "Gradle Build Cache & Wrappers (Android/Java)",
                "category": "dev",
                "safety": "safe",
                "description": "Cache build tool Gradle dan arsip unduhan wrapper Gradle.",
                "safety_reason": "Cache dependensi kompilasi Android/Java; kode proyek Anda tetap utuh.",
                "delete_impact": "Build Android/Gradle pertama kali setelah hapus akan mengunduh ulang dependensi.",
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
                "delete_impact": "VS Code akan membangun ulang cache saat dibuka lagi.",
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
                "safety_reason": "Artefak build sementara Go, sama seperti menjalankan `go clean -cache`.",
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
                "safety_reason": "Browser khusus otomasi tes; tidak memengaruhi Chrome/Firefox utama Anda.",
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
                "safety_reason": "Salinan arsip `.crate` terkompresi; toolchain Rust tetap aman.",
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
                "safety_reason": "Cache lokal library .NET, sama seperti `dotnet nuget locals all --clear`.",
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
                "safety_reason": "Cache offline Yarn; tidak menyentuh kode proyek.",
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
                "safety_reason": "Cache store pnpm; dapat dipulihkan lewat `pnpm install`.",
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
                "safety_reason": "Hanya membersihkan folder cache & .temp; emulator AVD & SDK platform tidak tersentuh.",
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
            "chrome_cache": {
                "name": "Google Chrome Web Cache (Semua Profil)",
                "category": "browser",
                "safety": "safe",
                "description": "Cache gambar, JS, dan GPU Chrome di semua profil. Riwayat, login & sandi TETAP AMAN.",
                "safety_reason": "Hanya menghapus folder Cache/Code Cache/GPUCache tiap profil; cookie, bookmark & password aman.",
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
                "safety_reason": "Hanya cache web & GPU tiap profil; login dan bookmark tidak dihapus.",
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
                "safety_reason": "Hanya cache aset web sementara; sesi login & bookmark tetap aman.",
                "delete_impact": "Situs memuat ulang aset cache saat dibuka kembali.",
                "app_exes": ["opera.exe"],
                "app_keywords": ["opera"],
                "paths": [
                    os.path.join(self.local_appdata, r"Opera Software\Opera Stable\Cache"),
                    os.path.join(self.local_appdata, r"Opera Software\Opera GX Stable\Cache"),
                ],
                "max_depth": 4
            },
            "spotify_cache": {
                "name": "Spotify Media & Storage Cache",
                "category": "app",
                "safety": "safe",
                "description": "Cache lagu dan artwork Spotify desktop. Playlist & akun TETAP AMAN.",
                "safety_reason": "Hanya file buffer/cache pemutaran lagu lokal Spotify.",
                "delete_impact": "Lagu yang di-cache akan di-stream ulang dari server Spotify.",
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
                "safety_reason": "Salinan lokal media Telegram; seluruh riwayat chat & media tetap tersimpan di cloud Telegram.",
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
                "safety_reason": "Desain tersimpan di cloud Figma; hanya cache lokal yang dihapus.",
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
                "safety_reason": "Cache pertemuan, avatar, dan aset UI Zoom; bukan rekaman rapat di Documents.",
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
                "safety_reason": "Hanya cache render efek & log; pengaturan scene akun tetap aman.",
                "delete_impact": "Efek/aset sementara akan diunduh ulang bila dibutuhkan.",
                "app_exes": ["tiktok live studio.exe"],
                "app_keywords": ["tiktoklivestudio"],
                "paths": [
                    os.path.join(self.appdata, r"TikTok LIVE Studio\Cache"),
                    os.path.join(self.appdata, r"TikTok LIVE Studio\logs"),
                ],
                "max_depth": 4
            },
            "modern_app_caches": {
                "name": "Cache Aplikasi Produktivitas (Teams, Slack, Notion, CapCut)",
                "category": "app",
                "safety": "safe",
                "description": "Cache lokal Microsoft Teams, Slack, Notion, Obsidian, dan CapCut.",
                "safety_reason": "Hanya file cache tampilan sementara; akun dan dokumen cloud Anda tetap aman.",
                "delete_impact": "Aplikasi akan memuat ulang aset cache saat dibuka kembali.",
                "paths": [
                    os.path.join(self.local_appdata, r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache"),
                    os.path.join(self.appdata, r"Slack\Cache"),
                    os.path.join(self.appdata, r"Slack\Code Cache"),
                    os.path.join(self.appdata, r"Notion\Cache"),
                    os.path.join(self.appdata, r"obsidian\Cache"),
                    os.path.join(self.local_appdata, r"CapCut\User Data\Cache"),
                ],
                "max_depth": 4
            },
            "steam_cache": {
                "name": "Steam Download & Shader Cache",
                "category": "app",
                "safety": "safe",
                "description": "Sisa file unduhan sementara dan cache shader game Steam.",
                "safety_reason": "Hanya file unduhan gagal/sisa & shader pre-cache; file game & save game TETAP AMAN.",
                "delete_impact": "Steam dapat mengunduh ulang shader pre-cache jika diperlukan game.",
                "app_exes": ["steam.exe"],
                "app_keywords": ["steam"],
                "paths": [
                    r"C:\Program Files (x86)\Steam\steamapps\downloading",
                    r"C:\Program Files (x86)\Steam\steamapps\shadercache",
                ],
                "max_depth": 4
            },
            "pkg_manager_cache": {
                "name": "Cache Package Manager (WinGet, Scoop, Choco, Bun, Composer)",
                "category": "dev",
                "safety": "safe",
                "description": "Sisa arsip instalasi dan metadata sementara package manager Windows dan dev.",
                "safety_reason": "Hanya cache paket installer & log lama; program yang sudah terpasang tidak terpengaruh.",
                "delete_impact": "Paket akan diunduh ulang jika Anda menjalankan install ulang di kemudian hari.",
                "paths": [
                    os.path.join(self.local_appdata, r"Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState"),
                    os.path.join(self.temp_dir, "WinGet"),
                    os.path.join(self.user_profile, r"scoop\cache"),
                    os.path.join(self.temp_dir, "chocolatey"),
                    os.path.join(self.programdata, r"chocolatey\lib-bad"),
                    os.path.join(self.programdata, r"chocolatey\logs"),
                    os.path.join(self.user_profile, r".bun\install\cache"),
                    os.path.join(self.local_appdata, r"Composer\cache"),
                ],
                "max_depth": 4
            },
            "ai_ml_cache": {
                "name": "Cache Model AI Lokal (HuggingFace, PyTorch, Triton, Whisper)",
                "category": "dev",
                "safety": "caution",
                "description": "Cache unduhan model dan tensor lokal AI/ML (~/.cache/huggingface, torch, triton, whisper).",
                "safety_reason": "Berukuran besar dan aman dihapus secara teknis, tetapi perlu review sebelum mengunduh ulang.",
                "delete_impact": "Skrip atau aplikasi AI lokal perlu mengunduh ulang file model saat dijalankan lagi.",
                "paths": [
                    os.path.join(self.user_profile, r".cache\huggingface\hub"),
                    os.path.join(self.user_profile, r".cache\torch"),
                    os.path.join(self.user_profile, r".triton\cache"),
                    os.path.join(self.user_profile, r".cache\whisper"),
                ],
                "max_depth": 5
            },
            "adobe_media_cache": {
                "name": "Adobe Media & Peak Cache",
                "category": "app",
                "safety": "safe",
                "description": "File media cache dan peak audio waveform Adobe Premiere / After Effects / Audition.",
                "safety_reason": "File preview cache yang aman; file proyek (.prproj/.aep) dan video mentah tetap utuh.",
                "delete_impact": "Adobe akan membentuk ulang peak audio dan cache pratinjau saat proyek dibuka kembali.",
                "paths": [
                    os.path.join(self.appdata, r"Adobe\Common\Media Cache Files"),
                    os.path.join(self.appdata, r"Adobe\Common\Media Cache"),
                    os.path.join(self.appdata, r"Adobe\Common\Peak Files"),
                    os.path.join(self.temp_dir, "Adobe"),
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
        wl_norms = self.whitelist.get_norm_set() if self.whitelist else ()

        def _consider_file(entry_name: str, entry_path: str, current_dir: str, sz: int, mtime: float, atime: float, bucket: str, hidden_flag: bool = False):
            nonlocal total_size, total_files, dormant_bytes, dormant_files, newest_mtime, oldest_mtime, seq
            if WhitelistManager.is_path_in_norms(entry_path, wl_norms):
                return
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

            if len(top_heap) < max_items or sz > top_heap[0][0]:
                seq += 1
                ext = os.path.splitext(entry_name)[1].lower() or "file"
                drv = f"{entry_path[0].upper()}:" if len(entry_path) >= 2 and entry_path[1] == ":" else "C:"
                raw_item = {
                    "name": entry_name,
                    "path": entry_path,
                    "directory": current_dir,
                    "drive": drv,
                    "is_hidden": hidden_flag,
                    "requires_admin": is_admin_required_path(entry_path),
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

        def _traverse(current_dir: str, depth: int, root_label: str, parent_hidden: bool = False):
            if depth > max_depth:
                return
            try:
                with os.scandir(current_dir) as it:
                    for entry in it:
                        try:
                            st = entry.stat(follow_symlinks=False)
                            item_hidden = parent_hidden or is_hidden_entry(entry.name, st)
                            if entry.is_file(follow_symlinks=False):
                                if file_filter and not file_filter(entry.name):
                                    continue
                                _consider_file(entry.name, entry.path, current_dir, st.st_size, st.st_mtime, st.st_atime, root_label, item_hidden)
                            elif entry.is_dir(follow_symlinks=False):
                                if WhitelistManager.is_path_in_norms(entry.path, wl_norms):
                                    continue
                                next_bucket = os.path.join(root_label, entry.name) if depth == 0 and len(paths) == 1 else root_label
                                _traverse(entry.path, depth + 1, next_bucket, item_hidden)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for p in paths:
            if p and os.path.exists(p):
                label = os.path.basename(os.path.normpath(p)) or p
                try:
                    p_hidden = is_hidden_entry(label, os.stat(p))
                except OSError:
                    p_hidden = is_hidden_entry(label)
                if os.path.isfile(p):
                    try:
                        st = os.stat(p)
                        _consider_file(os.path.basename(p), p, os.path.dirname(p), st.st_size, st.st_mtime, st.st_atime, label, p_hidden)
                    except OSError:
                        pass
                else:
                    _traverse(p, 0, label, p_hidden)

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
                "usage_emoji": "", "days_unused": 999, "age_label": "Lama", "last_active_ts": 0
            }
            app_activity = {
                **file_usage,
                "is_running": False,
                "usage_detail": f"Aktivitas file terbaru: {file_usage['age_label']}",
            }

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

        existing_paths = [p for p in paths if p and os.path.exists(p)]
        cat_drives = sorted({f"{p[0].upper()}:" for p in existing_paths if len(p) >= 2 and p[1] == ":"})
        cat_hidden = any(it.get("is_hidden") for it in items) or target_info.get("category") == "hidden" or any(is_hidden_entry(os.path.basename(p)) for p in existing_paths)
        cat_requires_admin = any(is_admin_required_path(p) for p in existing_paths)

        return {
            "target_id": target_id,
            "name": target_info["name"],
            "category": target_info.get("category", "other"),
            "drive": cat_drives[0] if len(cat_drives) == 1 else ("Multi" if len(cat_drives) > 1 else "C:"),
            "drives": cat_drives,
            "is_hidden": cat_hidden,
            "requires_admin": cat_requires_admin,
            "safety": base_safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": "",
            "safety_reason": target_info.get("safety_reason", tier["summary"]),
            "delete_impact": target_info.get("delete_impact", tier["summary"]),
            "description": target_info.get("description", ""),
            "recommendation": cat_rec,
            "recommendation_label": cat_rec_label,
            "usage_level": app_activity["usage_level"],
            "usage_rank": app_activity["usage_rank"],
            "usage_label": app_activity["usage_label"],
            "usage_emoji": "",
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
            "paths": existing_paths,
            "total_files": total_files,
            "total_bytes": total_size,
            "size_formatted": self.format_size(total_size),
            "items": items,
            "truncated": total_files > len(items)
        }

    def scan_hidden_multi_drive_junk(
        self,
        drives: Optional[List[Dict[str, Any]]] = None,
        include_hidden: bool = True,
        max_items: int = 250,
    ) -> Dict[str, Dict[str, Any]]:
        """
        Scan ALL fixed drives for hidden system/upgrade leftovers, CHKDSK fragments,
        thumbnail databases, temp/dump files, and hidden cache folders.
        Returns dynamic category dicts keyed by target_id.
        """
        now = time.time()
        drive_list = drives if drives is not None else get_available_drives()
        system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")

        junk_dir_names = {
            "temp", "tmp", ".cache", "__pycache__", ".pytest_cache",
            ".mypy_cache", ".ruff_cache", "crashdumps", "shadercache", "d3dscache",
        }
        junk_exact_files = {"thumbs.db", "ehthumbs.db", "ehthumbs_vista.db"}
        junk_exts = {".tmp", ".temp", ".dmp", ".mdmp", ".hdmp"}
        hidden_extra_exts = {".log", ".cache", ".bak", ".old"}
        skip_system_dirs = {
            "windows", "program files", "program files (x86)", "programdata",
            "users", "$recycle.bin", "system volume information", "recovery",
            "windowsapps", "node_modules", ".venv", "venv", ".git",
        }

        buckets: Dict[str, Dict[str, Any]] = {
            "hidden_drive_leftovers": {
                "target_id": "hidden_drive_leftovers",
                "name": "Sisaan Tersembunyi Upgrade & Recovery Lintas Disk",
                "category": "hidden",
                "safety": "caution",
                "description": "Folder tersembunyi ($WINDOWS.~BT, Config.Msi, ESD, FOUND.000) di drive non-sistem atau root disk.",
                "safety_reason": "Folder sisa setup/recovery atau fragmen CHKDSK yang tersembunyi (sering butuh Administrator).",
                "delete_impact": "Rollback upgrade lama atau fragmen pemulihan CHKDSK tidak dapat dipulihkan setelah dihapus.",
                "heap": [],
                "seq": 0,
                "total_bytes": 0,
                "total_files": 0,
                "dormant_bytes": 0,
                "dormant_files": 0,
                "newest_mtime": 0.0,
                "subtotals": {},
                "paths": set(),
            },
            "hidden_multi_drive_junk": {
                "target_id": "hidden_multi_drive_junk",
                "name": "Cache, Temp & File Tersembunyi Lintas Disk",
                "category": "hidden",
                "safety": "very_safe",
                "description": "File sampah tersembunyi (Thumbs.db, *.tmp, *.dmp, __pycache__, .cache, Steam shader/downloading) di semua disk.",
                "safety_reason": "File sementara, thumbnail Explorer, atau cache build yang aman dibuat ulang otomatis.",
                "delete_impact": "Nol dampak pada file data pribadi. Thumbnail & cache dibuat ulang bila diperlukan.",
                "heap": [],
                "seq": 0,
                "total_bytes": 0,
                "total_files": 0,
                "dormant_bytes": 0,
                "dormant_files": 0,
                "newest_mtime": 0.0,
                "subtotals": {},
                "paths": set(),
            },
        }

        dormant_cutoff = now - (30 * 86400)
        wl_norms = self.whitelist.get_norm_set() if self.whitelist else ()

        def _add_to_bucket(bkey: str, entry_name: str, entry_path: str, current_dir: str, drv_label: str, sz: int, mtime: float, atime: float, is_hid: bool):
            if WhitelistManager.is_path_in_norms(entry_path, wl_norms):
                return
            b = buckets[bkey]
            b["total_bytes"] += sz
            b["total_files"] += 1
            b["paths"].add(drv_label + "\\")
            b["subtotals"][drv_label] = b["subtotals"].get(drv_label, 0) + sz
            if mtime < dormant_cutoff:
                b["dormant_bytes"] += sz
                b["dormant_files"] += 1
            if mtime > b["newest_mtime"]:
                b["newest_mtime"] = mtime
            heap = b["heap"]
            if len(heap) < max_items or sz > heap[0][0]:
                b["seq"] += 1
                ext = os.path.splitext(entry_name)[1].lower() or "file"
                raw = {
                    "name": entry_name,
                    "path": entry_path,
                    "directory": current_dir,
                    "drive": drv_label,
                    "is_hidden": is_hid,
                    "requires_admin": is_admin_required_path(entry_path),
                    "size_bytes": sz,
                    "size_formatted": self.format_size(sz),
                    "extension": ext,
                    "modified_timestamp": mtime,
                    "accessed_timestamp": atime,
                    "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)) if mtime > 0 else "-",
                    "category": b["category"],
                    "target_id": bkey,
                }
                if len(heap) < max_items:
                    heapq.heappush(heap, (sz, b["seq"], raw))
                else:
                    heapq.heapreplace(heap, (sz, b["seq"], raw))

        def _walk_junk_dir(bkey: str, dir_path: str, drv_label: str, depth: int, max_d: int, parent_hidden: bool):
            if depth > max_d:
                return
            try:
                with os.scandir(dir_path) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                            hid = parent_hidden or is_hidden_entry(e.name, st)
                            if e.is_file(follow_symlinks=False):
                                _add_to_bucket(bkey, e.name, e.path, dir_path, drv_label, st.st_size, st.st_mtime, st.st_atime, hid)
                            elif e.is_dir(follow_symlinks=False):
                                _walk_junk_dir(bkey, e.path, drv_label, depth + 1, max_d, hid)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        def _scan_drive_tree(curr_dir: str, drv_label: str, depth: int, parent_hidden: bool):
            if depth > 4:
                return
            try:
                with os.scandir(curr_dir) as it:
                    for e in it:
                        try:
                            low = e.name.lower()
                            if low in skip_system_dirs:
                                continue
                            if WhitelistManager.is_path_in_norms(e.path, wl_norms):
                                continue
                            st = e.stat(follow_symlinks=False)
                            hid = parent_hidden or is_hidden_entry(e.name, st)
                            if e.is_dir(follow_symlinks=False):
                                if depth == 0 and (
                                    low in ("$windows.~bt", "$windows.~ws", "$sysreset", "$getcurrent", "$inplace.~tr", "$winreagent", "windows.old", "esd", "config.msi", "msdownld.tmp")
                                    or low.startswith("found.")
                                ):
                                    if drv_label != system_drive or low.startswith("found.") or low == "msdownld.tmp":
                                        _walk_junk_dir("hidden_drive_leftovers", e.path, drv_label, 0, 4, True)
                                    continue
                                if low == "steamlibrary":
                                    for sub in ("downloading", "shadercache"):
                                        cand = os.path.join(e.path, "steamapps", sub)
                                        if os.path.isdir(cand):
                                            _walk_junk_dir("hidden_multi_drive_junk", cand, drv_label, 0, 4, hid)
                                    continue
                                if low in junk_dir_names:
                                    _walk_junk_dir("hidden_multi_drive_junk", e.path, drv_label, 0, 4, hid)
                                    continue
                                if include_hidden or not hid:
                                    _scan_drive_tree(e.path, drv_label, depth + 1, hid)
                            elif e.is_file(follow_symlinks=False):
                                if not include_hidden and hid:
                                    continue
                                ext = os.path.splitext(low)[1]
                                if low in junk_exact_files or ext in junk_exts or (hid and ext in hidden_extra_exts):
                                    _add_to_bucket("hidden_multi_drive_junk", e.name, e.path, curr_dir, drv_label, st.st_size, st.st_mtime, st.st_atime, hid)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for drv in drive_list:
            droot = drv.get("root") or _normalize_drive_root(drv.get("drive"))
            dlbl = drv.get("drive") or droot[:2]
            if not os.path.isdir(droot):
                continue
            _scan_drive_tree(droot, dlbl, 0, False)

        result: Dict[str, Dict[str, Any]] = {}
        for bkey, b in buckets.items():
            if b["total_files"] == 0:
                continue
            heap = b["heap"]
            heap.sort(key=lambda t: t[0], reverse=True)
            tier = SAFETY_TIERS[b["safety"]]
            newest = b["newest_mtime"]
            file_usage = SafetyClassifier.classify_file_usage(newest, now=now) if newest > 0 else {
                "usage_level": "unused", "usage_rank": 1, "usage_label": "Lama Tidak Dipakai",
                "usage_emoji": "", "days_unused": 999, "age_label": "Lama", "last_active_ts": 0
            }
            items = []
            for idx, (_, _, raw) in enumerate(heap):
                enriched = SafetyClassifier.classify_cache_item(
                    base_safety=b["safety"],
                    ext=raw["extension"],
                    mtime=raw["modified_timestamp"],
                    atime=raw["accessed_timestamp"],
                    target_info=b,
                    app_activity=file_usage,
                    now=now,
                )
                raw["id"] = f"{bkey}_{idx}"
                raw.update(enriched)
                items.append(raw)

            dormant_pct = round((b["dormant_bytes"] / b["total_bytes"]) * 100, 1) if b["total_bytes"] > 0 else 0
            drives_hit = sorted(b["subtotals"].keys())
            subfolder_summary = [
                {"name": f"Drive {k}", "size_bytes": v, "size_formatted": self.format_size(v)}
                for k, v in sorted(b["subtotals"].items(), key=lambda x: x[1], reverse=True)
                if v > 0
            ]
            result[bkey] = {
                "target_id": bkey,
                "name": b["name"],
                "category": b["category"],
                "drive": drives_hit[0] if len(drives_hit) == 1 else "Multi",
                "drives": drives_hit,
                "is_hidden": True,
                "requires_admin": any(it.get("requires_admin") for it in items),
                "safety": b["safety"],
                "safety_rank": tier["rank"],
                "safety_score": tier["score"],
                "safety_label": tier["label"],
                "safety_emoji": "",
                "safety_reason": b["safety_reason"],
                "delete_impact": b["delete_impact"],
                "description": b["description"],
                "recommendation": "prioritize_clean" if b["safety"] == "very_safe" else "review_first",
                "recommendation_label": "Prioritas Hapus (Lintas Disk)" if b["safety"] == "very_safe" else "Perlu Review",
                "usage_level": file_usage["usage_level"],
                "usage_rank": file_usage["usage_rank"],
                "usage_label": file_usage["usage_label"],
                "usage_emoji": "",
                "usage_detail": f"Ditemukan di {', '.join(drives_hit)}",
                "is_app_running": False,
                "dormant_bytes": b["dormant_bytes"],
                "dormant_formatted": self.format_size(b["dormant_bytes"]),
                "dormant_files": b["dormant_files"],
                "dormant_percent": dormant_pct,
                "subfolder_summary": subfolder_summary,
                "paths": sorted(b["paths"]),
                "total_files": b["total_files"],
                "total_bytes": b["total_bytes"],
                "size_formatted": self.format_size(b["total_bytes"]),
                "items": items,
                "truncated": b["total_files"] > len(items),
            }
        return result

    def scan_large_files(
        self,
        min_size_mb: int = 100,
        max_results: int = 300,
        filter_type: str = "all",
        safety_filter: str = "all",
        usage_filter: str = "all",
        drive: str = "ALL",
        include_hidden: bool = True,
    ) -> Dict[str, Any]:
        """
        Scan user directories and additional drives for large files >= min_size_mb,
        including hidden files/folders when include_hidden=True.
        """
        min_bytes = min_size_mb * 1024 * 1024
        now = time.time()
        raw_drive = str(drive or "ALL").strip().upper()
        system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")

        folders: List[Tuple[str, str]] = []
        if raw_drive in ("ALL", system_drive):
            folders.extend([
                ("Downloads", os.path.join(self.user_profile, "Downloads")),
                ("Desktop", os.path.join(self.user_profile, "Desktop")),
                ("Videos", os.path.join(self.user_profile, "Videos")),
                ("Documents", os.path.join(self.user_profile, "Documents")),
                ("Pictures", os.path.join(self.user_profile, "Pictures")),
                ("Music", os.path.join(self.user_profile, "Music")),
            ])

        skip_names = {"appdata", "node_modules", "$recycle.bin", "system volume information", ".git", ".venv", "venv", "windows", "program files", "program files (x86)", "programdata", "windowsapps"}
        if raw_drive == "ALL":
            for d in get_available_drives():
                if d["drive"] != system_drive:
                    folders.append((f"Drive {d['drive']}", d["root"]))
        elif raw_drive != system_drive:
            folders.append((f"Drive {raw_drive}", _normalize_drive_root(raw_drive)))

        large_files = []
        total_size = 0
        total_found = 0
        wl_norms = self.whitelist.get_norm_set() if self.whitelist else ()

        def _scan_folder(path: str, group_name: str, depth: int = 0, parent_hidden: bool = False):
            nonlocal total_size, total_found
            if depth > 4:
                return
            if WhitelistManager.is_path_in_norms(path, wl_norms):
                return
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        try:
                            low = entry.name.lower()
                            if low in skip_names:
                                continue
                            if WhitelistManager.is_path_in_norms(entry.path, wl_norms):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            hid = parent_hidden or is_hidden_entry(entry.name, st)
                            if not include_hidden and hid:
                                continue
                            if entry.is_file(follow_symlinks=False):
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
                                    drv_lbl = f"{entry.path[0].upper()}:" if len(entry.path) >= 2 and entry.path[1] == ":" else "C:"

                                    large_files.append({
                                        "id": f"large_{len(large_files)}",
                                        "name": entry.name,
                                        "path": entry.path,
                                        "directory": path,
                                        "folder_group": group_name,
                                        "drive": drv_lbl,
                                        "is_hidden": hid,
                                        "size_bytes": sz,
                                        "size_formatted": self.format_size(sz),
                                        "extension": ext,
                                        "file_type": kind,
                                        "modified_timestamp": mtime,
                                        "modified_date": time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)),
                                        "category": "large_files",
                                        "target_id": "large_files",
                                        "description": f"File besar ({kind}) di {group_name}",
                                        **meta,
                                    })
                            elif entry.is_dir(follow_symlinks=False):
                                _scan_folder(entry.path, group_name, depth + 1, hid)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
            except (PermissionError, FileNotFoundError, OSError):
                pass

        for group_name, folder_path in folders:
            if os.path.exists(folder_path):
                _scan_folder(folder_path, group_name, depth=0, parent_hidden=False)

        large_files.sort(key=lambda x: x["size_bytes"], reverse=True)
        if len(large_files) > max_results:
            large_files = large_files[:max_results]

        dormant_bytes = sum(lf["size_bytes"] for lf in large_files if lf.get("days_unused", 0) >= 30)
        dormant_pct = round((dormant_bytes / total_size) * 100, 1) if total_size > 0 else 0
        newest_ts = max((lf.get("modified_timestamp", 0) for lf in large_files), default=0.0)
        cat_usage = SafetyClassifier.classify_file_usage(newest_ts, now=now) if newest_ts > 0 else {
            "usage_level": "unused", "usage_rank": 1, "usage_label": "Lama Tidak Dipakai", "usage_emoji": "", "age_label": "-"
        }

        tier = SAFETY_TIERS["caution"]
        return {
            "target_id": "large_files",
            "name": f"File Raksasa (>= {min_size_mb} MB)",
            "category": "large_files",
            "drive": raw_drive,
            "safety": "caution",
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": "",
            "safety_reason": "Campuran installer lama (aman) dan dokumen/video pribadi (perlu cek manual).",
            "delete_impact": "Menghapus file pengguna bersifat permanen; cek detail keamanan tiap file terlebih dahulu.",
            "description": "File berukuran besar di semua disk yang dipilih. Teliti label keamanan tiap file.",
            "recommendation": "review_first",
            "recommendation_label": "Perlu Review",
            "usage_level": cat_usage["usage_level"],
            "usage_rank": cat_usage["usage_rank"],
            "usage_label": cat_usage["usage_label"],
            "usage_emoji": "",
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
        drive: str = "ALL",
        include_hidden: bool = True,
    ) -> Dict[str, Any]:
        """
        Perform high-speed multi-threaded scan across all fixed drives (or a chosen drive),
        including hidden system leftovers, caches, multi-drive Recycle Bin, and telemetry.
        """
        start_time = time.time()
        self.telemetry.refresh(force=True)
        raw_drive = str(drive or "ALL").strip().upper()
        system_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")
        all_drives = get_available_drives()
        scanned_drives = all_drives if raw_drive == "ALL" else [d for d in all_drives if d["drive"] == raw_drive]
        if not scanned_drives:
            scanned_drives = [get_disk_info(raw_drive if raw_drive != "ALL" else "C:")]

        targets = self.get_scan_targets() if raw_drive in ("ALL", system_drive) else {}
        extra_steps = 2
        total_targets = len(targets) + extra_steps
        completed_targets = 0
        if progress_callback:
            try:
                progress_callback(0, total_targets, "Memuat target & telemetri Windows...", 0, 0)
            except Exception:
                pass

        category_results: Dict[str, Dict[str, Any]] = {}
        total_junk_bytes = 0
        total_junk_files = 0
        total_dormant_bytes = 0
        hidden_bytes = 0
        admin_required_bytes = 0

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

        def _record_category(cid: str, res: Dict[str, Any]):
            nonlocal total_junk_bytes, total_junk_files, total_dormant_bytes, hidden_bytes, admin_required_bytes
            category_results[cid] = res
            total_junk_bytes += res["total_bytes"]
            total_junk_files += res["total_files"]
            total_dormant_bytes += res.get("dormant_bytes", 0)
            if res.get("is_hidden"):
                hidden_bytes += res["total_bytes"]
            if res.get("requires_admin"):
                admin_required_bytes += res["total_bytes"]

            s_key = res["safety"]
            if s_key in safety_breakdown:
                safety_breakdown[s_key]["bytes"] += res["total_bytes"]
                safety_breakdown[s_key]["files"] += res["total_files"]
                safety_breakdown[s_key]["categories"] += 1

            u_key = res.get("usage_level", "unused")
            if u_key in usage_breakdown:
                usage_breakdown[u_key]["bytes"] += res["total_bytes"]
                usage_breakdown[u_key]["categories"] += 1

        if targets:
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
                            if not include_hidden and res.get("is_hidden"):
                                pass
                            else:
                                _record_category(tid, res)
                    except Exception:
                        pass
                    if progress_callback:
                        try:
                            progress_callback(completed_targets, total_targets, target_label, total_junk_bytes, total_junk_files)
                        except Exception:
                            pass

        completed_targets += 1
        try:
            hidden_cats = self.scan_hidden_multi_drive_junk(drives=scanned_drives, include_hidden=include_hidden)
            for h_id, h_res in hidden_cats.items():
                if h_res["total_files"] > 0:
                    _record_category(h_id, h_res)
        except Exception:
            pass
        if progress_callback:
            try:
                progress_callback(completed_targets, total_targets, "Memindai file tersembunyi lintas disk...", total_junk_bytes, total_junk_files)
            except Exception:
                pass

        completed_targets += 1
        rb_tier = SAFETY_TIERS["caution"]
        for drv in scanned_drives:
            dlbl = drv.get("drive", "C:")
            rb = get_recycle_bin_info(drv.get("root", dlbl))
            if rb["items"] > 0:
                cid = "recycle_bin" if dlbl == "C:" else f"recycle_bin_{dlbl[0].lower()}"
                rb_cat = {
                    "target_id": cid,
                    "name": f"Recycle Bin (Tempat Sampah {dlbl})",
                    "category": "recycle_bin",
                    "drive": dlbl,
                    "drives": [dlbl],
                    "is_hidden": True,
                    "requires_admin": False,
                    "safety": "caution",
                    "safety_rank": rb_tier["rank"],
                    "safety_score": rb_tier["score"],
                    "safety_label": rb_tier["label"],
                    "safety_emoji": "",
                    "safety_reason": f"File yang sebelumnya dihapus ke Tempat Sampah di Drive {dlbl}.",
                    "delete_impact": "Mengosongkan Recycle Bin menghapus file di dalamnya secara permanen.",
                    "description": f"Item tersembunyi di {dlbl}\\$Recycle.Bin.",
                    "recommendation": "review_first",
                    "recommendation_label": "Cek Sebelum Kosongkan",
                    "usage_level": "unused",
                    "usage_rank": 1,
                    "usage_label": "Sudah Dibuang",
                    "usage_emoji": "",
                    "usage_detail": f"{rb['items']} item di Drive {dlbl}",
                    "is_app_running": False,
                    "dormant_bytes": rb["size_bytes"],
                    "dormant_formatted": rb["size_formatted"],
                    "dormant_files": rb["items"],
                    "dormant_percent": 100.0,
                    "paths": [f"{dlbl}\\$Recycle.Bin"],
                    "total_files": rb["items"],
                    "total_bytes": rb["size_bytes"],
                    "size_formatted": rb["size_formatted"],
                    "items": [
                        {
                            "id": f"rb_{dlbl[0].lower()}",
                            "name": f"Recycle Bin {dlbl} ({rb['items']} item)",
                            "path": f"{dlbl}\\$Recycle.Bin",
                            "drive": dlbl,
                            "is_hidden": True,
                            "requires_admin": False,
                            "size_bytes": rb["size_bytes"],
                            "size_formatted": rb["size_formatted"],
                            "extension": "recycle_bin",
                            "category": "recycle_bin",
                            "target_id": cid,
                            "safety": "caution",
                            "safety_rank": rb_tier["rank"],
                            "safety_score": rb_tier["score"],
                            "safety_label": rb_tier["label"],
                            "safety_emoji": "",
                            "safety_reason": "Item di tempat sampah Windows.",
                            "delete_impact": "Dihapus permanen dari Recycle Bin.",
                            "usage_level": "unused",
                            "usage_rank": 1,
                            "usage_label": "Di Tempat Sampah",
                            "usage_emoji": "",
                            "days_unused": 30,
                            "age_label": "Di Bin",
                            "recommendation": "review_first",
                            "recommendation_label": "Cek Bin",
                        }
                    ],
                    "truncated": False
                }
                _record_category(cid, rb_cat)

        if progress_callback:
            try:
                progress_callback(completed_targets, total_targets, "Menyelesaikan ringkasan multi-disk...", total_junk_bytes, total_junk_files)
            except Exception:
                pass

        large_files_info = None
        if include_large_files:
            lf_res = self.scan_large_files(min_size_mb=min_large_mb, drive=raw_drive, include_hidden=include_hidden)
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

        disk_info = get_disk_info(system_drive if raw_drive == "ALL" else raw_drive)
        duration = round(time.time() - start_time, 2)

        return {
            "status": "success",
            "drive": raw_drive,
            "drives_scanned": [d["drive"] for d in scanned_drives],
            "include_hidden": include_hidden,
            "is_admin": is_admin(),
            "scan_duration_sec": duration,
            "timestamp": time.time(),
            "scan_date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "disk_info": disk_info,
            "total_junk_bytes": total_junk_bytes,
            "total_junk_formatted": self.format_size(total_junk_bytes),
            "total_junk_files": total_junk_files,
            "total_dormant_bytes": total_dormant_bytes,
            "total_dormant_formatted": self.format_size(total_dormant_bytes),
            "hidden_bytes": hidden_bytes,
            "hidden_formatted": self.format_size(hidden_bytes),
            "admin_required_bytes": admin_required_bytes,
            "admin_required_formatted": self.format_size(admin_required_bytes),
            "safety_breakdown": safety_breakdown,
            "usage_breakdown": usage_breakdown,
            "large_files_summary": large_files_info,
            "categories": category_results
        }

    def _is_path_allowed_for_deletion(self, norm_p: str) -> Tuple[bool, str]:
        """
        Multi-layer safety gate guaranteeing Windows critical folders/files can NEVER be deleted,
        while explicitly allowing verified safe cache roots across drives.
        """
        hard_blocked_exact = {
            "c:\\", "c:", "c:\\users", "c:\\windows", "c:\\programdata",
            os.path.normpath(self.user_profile).lower(),
            os.path.normpath(self.local_appdata).lower(),
            os.path.normpath(self.appdata).lower(),
        }
        if len(norm_p) <= 3 and len(norm_p) >= 2 and norm_p[1] == ":":
            return False, "DILARANG menghapus root drive secara langsung."
        if norm_p in hard_blocked_exact:
            return False, "DILARANG menghapus folder root/utama sistem atau profil."
        if "\\system volume information" in norm_p:
            return False, "DILARANG menghapus System Volume Information."

        safe_subtrees = [
            "c:\\windows\\temp\\",
            "c:\\windows\\softwaredistribution\\download\\",
            "c:\\windows\\logs\\cbs\\",
            "c:\\windows\\logs\\dism\\",
            "c:\\windows\\logs\\windowsupdate\\",
            "c:\\windows\\logs\\netsetup\\",
            "c:\\windows\\logs\\pitr\\",
            "c:\\windows\\logs\\waasmedic\\",
            "c:\\windows\\logs\\measuredboot\\",
            "c:\\windows\\logs\\sih\\",
            "c:\\windows\\panther\\",
            "c:\\windows\\minidump\\",
            "c:\\windows\\livekernelreports\\",
            "c:\\windows\\memory.dmp",
            "c:\\windows\\serviceprofiles\\networkservice\\appdata\\local\\microsoft\\windows\\deliveryoptimization\\cache\\",
            "c:\\programdata\\usoshared\\logs\\",
            "c:\\program files (x86)\\steam\\steamapps\\downloading\\",
            "c:\\program files (x86)\\steam\\steamapps\\shadercache\\",
        ]
        for allowed in safe_subtrees:
            if norm_p == allowed.rstrip("\\") or norm_p.startswith(allowed):
                return True, ""

        if "\\steamlibrary\\steamapps\\downloading" in norm_p or "\\steamlibrary\\steamapps\\shadercache" in norm_p:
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
    def _clear_readonly_attr(path: str) -> None:
        """Clear read-only/hidden attributes on a validated safe cache item before deletion."""
        try:
            ctypes.windll.kernel32.SetFileAttributesW(path, 0x80)
        except Exception:
            pass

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
            JunkScanner._clear_readonly_attr(path)
            try:
                if is_dir:
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.remove(path)
                return True, False, ""
            except PermissionError:
                return False, True, "Terkunci oleh proses atau butuh hak Administrator"
            except Exception as retry_err:
                return False, False, str(retry_err)
        except FileNotFoundError:
            return False, False, ""
        except Exception as e:
            return False, False, str(e)

    def delete_items(
        self,
        item_paths: List[str],
        dry_run: bool = False,
        move_to_recycle: bool = False,
        min_age_days: int = 0,
    ) -> Dict[str, Any]:
        """
        Safely delete specific file paths or directories, or move them to Recycle Bin.
        Respects Whitelist exclusions and optional min_age_days filter.
        """
        deleted_count = 0
        freed_bytes = 0
        skipped_count = 0
        errors = []
        wl_norms = self.whitelist.get_norm_set() if self.whitelist else ()
        cutoff_ts = (time.time() - (min_age_days * 86400)) if min_age_days and min_age_days > 0 else None

        for p in item_paths:
            if isinstance(p, str) and (p.lower().endswith("\\$recycle.bin") or p in ("recycle_bin", "recycle_bin_all")):
                if not dry_run:
                    if p == "recycle_bin_all":
                        empty_recycle_bin("ALL")
                    elif len(p) >= 2 and p[1] == ":":
                        empty_recycle_bin(f"{p[0].upper()}:\\")
                    else:
                        empty_recycle_bin("C:\\")
                deleted_count += 1
                continue

            if not p or not os.path.exists(p):
                continue

            if WhitelistManager.is_path_in_norms(p, wl_norms):
                errors.append(f"Diabaikan (Whitelist): {os.path.basename(p)}")
                skipped_count += 1
                continue

            norm_p = os.path.normpath(p).lower()
            allowed, block_reason = self._is_path_allowed_for_deletion(norm_p)
            if not allowed:
                errors.append(f"{block_reason}: {p}")
                skipped_count += 1
                continue

            is_dir = os.path.isdir(p)
            if cutoff_ts is not None:
                try:
                    st_age = os.stat(p)
                    if st_age.st_mtime > cutoff_ts:
                        skipped_count += 1
                        continue
                except OSError:
                    pass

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
        Supports multi-drive Recycle Bin IDs (recycle_bin, recycle_bin_c, recycle_bin_d, ...).
        """
        if category_id == "recycle_bin" or category_id.startswith("recycle_bin_"):
            drv_arg = "ALL" if category_id == "recycle_bin_all" else (
                f"{category_id.split('_')[-1].upper()}:\\" if category_id != "recycle_bin" else "C:\\"
            )
            if not dry_run:
                empty_recycle_bin(drv_arg)
            return {
                "status": "success",
                "category_id": category_id,
                "message": "Recycle Bin telah dikosongkan.",
                "new_disk_info": get_disk_c_info(),
                "new_recycle_bin": get_recycle_bin_info(drv_arg),
            }

        targets = self.get_scan_targets()
        if category_id in ("hidden_drive_leftovers", "hidden_multi_drive_junk"):
            dyn = self.scan_hidden_multi_drive_junk()
            if category_id in dyn:
                item_paths = [it["path"] for it in dyn[category_id].get("items", [])]
                if min_age_days > 0:
                    cutoff = time.time() - (min_age_days * 86400)
                    item_paths = [it["path"] for it in dyn[category_id].get("items", []) if it.get("modified_timestamp", 0) <= cutoff]
                res = self.delete_items(item_paths, dry_run=dry_run, move_to_recycle=move_to_recycle)
                res["category_id"] = category_id
                return res
            return {"status": "success", "category_id": category_id, "deleted_count": 0, "skipped_count": 0, "freed_bytes": 0, "freed_formatted": "0 B"}

        if category_id not in targets:
            return {"status": "error", "message": f"Kategori {category_id} tidak ditemukan."}

        target_info = targets[category_id]
        paths = target_info.get("paths", [])
        file_filter = target_info.get("file_filter", None)
        cutoff_ts = (time.time() - (min_age_days * 86400)) if min_age_days > 0 else float("inf")

        deleted_count = 0
        freed_bytes = 0
        skipped_count = 0
        wl_norms = self.whitelist.get_norm_set() if self.whitelist else ()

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
                            if WhitelistManager.is_path_in_norms(entry.path, wl_norms):
                                skipped_count += 1
                                continue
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
                                if WhitelistManager.is_path_in_norms(entry.path, wl_norms):
                                    skipped_count += 1
                                    continue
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
