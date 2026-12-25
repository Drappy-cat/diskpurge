"""
Intelligent Usage Telemetry, Multi-Tier Safety Classification, and Installed Software Analyzer.
Uses 100% Python standard library + read-only Windows Registry & Process APIs.
Zero risk to Windows stability: strictly read-only telemetry with safe official uninstall launchers.
"""

import os
import re
import json
import time
import codecs
import struct
import subprocess
import winreg
import xml.etree.ElementTree as ET
from typing import Dict, List, Any, Optional, Set


# =============================================================================
# Safety Tier Metadata (5-Tier Granular System)
# =============================================================================
SAFETY_TIERS = {
    "very_safe": {
        "level": "very_safe",
        "rank": 5,
        "score": 98,
        "label": "Sangat Aman",
        "short_label": "Sangat Aman",
        "badge_emoji": "",
        "summary": "File sampah murni atau temporer. Windows atau aplikasi akan membuat ulang otomatis tanpa efek samping."
    },
    "safe": {
        "level": "safe",
        "rank": 4,
        "score": 82,
        "label": "Aman (Cache)",
        "short_label": "Aman",
        "badge_emoji": "",
        "summary": "Cache aplikasi atau paket developer. Data pribadi, akun, dan sistem Windows tetap aman."
    },
    "caution": {
        "level": "caution",
        "rank": 3,
        "score": 55,
        "label": "Perlu Review",
        "short_label": "Review",
        "badge_emoji": "",
        "summary": "File pengguna, installer, atau dependencies proyek. Periksa terlebih dahulu sebelum dihapus."
    },
    "risky": {
        "level": "risky",
        "rank": 2,
        "score": 25,
        "label": "Risiko Tinggi",
        "short_label": "Risiko",
        "badge_emoji": "",
        "summary": "Dokumen pribadi, database, atau aplikasi aktif penting. Menghapus dapat menghilangkan data atau mengganggu kerja."
    },
    "do_not_delete": {
        "level": "do_not_delete",
        "rank": 1,
        "score": 5,
        "label": "Sistem / Jangan Hapus",
        "short_label": "Jangan Hapus",
        "badge_emoji": "",
        "summary": "Komponen sistem operasi Windows, runtime, atau driver vital. Menghapus ini berisiko membuat Windows atau aplikasi crash."
    },
}

USAGE_TIERS = {
    "frequent": {
        "level": "frequent",
        "rank": 4,
        "label": "Sering Dipakai",
        "badge_emoji": "",
    },
    "occasional": {
        "level": "occasional",
        "rank": 3,
        "label": "Sesekali Dipakai",
        "badge_emoji": "",
    },
    "rare": {
        "level": "rare",
        "rank": 2,
        "label": "Jarang Dipakai",
        "badge_emoji": "",
    },
    "unused": {
        "level": "unused",
        "rank": 1,
        "label": "Lama Tidak Dipakai",
        "badge_emoji": "",
    },
}

# Known critical Windows runtimes, drivers, and system packages (NEVER recommend uninstall)
CRITICAL_SOFTWARE_PATTERNS = [
    r"visual c\+\+",
    r"redistributable",
    r"\.net\s*(runtime|desktop|framework|core|sdk|host|targeting)",
    r"windows\s*(sdk|driver|subsystem|app runtime|desktop runtime|security|update|installer|software development kit)",
    r"webview2",
    r"microsoft edge webview",
    r"nvidia\s*(graphics|display|physx|hd audio|usbc|frameview|cuda|driver|app|backend|nview|nsight)",
    r"intel(?:\(r\)|®)?\s*(graphics|chipset|management|serial|wireless|wifi|bluetooth|rst|rapid|dynamic|driver)",
    r"oneapi",
    r"amd\s*(chipset|graphics|radeon|software|driver|gpio|psp|smbus)",
    r"realtek",
    r"dolby",
    r"\bdts\b",
    r"synaptics",
    r"elan\s*touchpad",
    r"bluetooth",
    r"wi-?fi\s*driver",
    r"ethernet",
    r"lan\s*driver",
    r"audio\s*driver",
    r"vulkan\s*runtime",
    r"directx",
    r"openal",
    r"opencl",
    r"universal crt",
    r"msvc",
    r"antivirus",
    r"windows defender",
    r"security health",
    r"update health tools",
    r"kits configuration installer",
    r"click-to-run",
    r"office.*licensing",
    r"bonjour",
    r"apple mobile device support",
    r"apple application support",
    r"anticheatexpert|vanguard|easyanticheat|battleye",
    r"microsoft\.windowsstore|storepurchaseapp|desktopappinstaller|winget",
    r"sechealthui|windowssubsystemforlinux|applicationcompatibilityenhancements",
    r"heifimageextension|webpimageextension|vp9videoextensions|av1videoextension|rawimageextension",
    r"ui\.xaml|vclibs|windowsappruntime|xboxidentityprovider",
    r"fn\s*hot\s*keys|hotkey.*osd",
]

# Critical startup background tasks (NEVER suggest disabling via Startup Optimizer)
STARTUP_CRITICAL_PATTERNS = [
    r"securityhealth",
    r"windows\s*defender",
    r"msmpeng",
    r"rtkaud",
    r"realtek",
    r"synaptics",
    r"elan",
    r"touchpad",
    r"igfx|intel.*graphics",
    r"amd.*radeon|amdrsserv",
    r"nvbackend|nvcontainer|nvidia.*tray",
    r"hotkey|fnkey|atkex",
    r"Windows\s*Terminal|ctfmon",
]

# Core development / productivity tools (Caution / Important rather than blindly safe)
IMPORTANT_SOFTWARE_PATTERNS = [
    r"microsoft office",
    r"microsoft 365",
    r"microsoft project",
    r"microsoft visio",
    r"visual studio",
    r"antigravity",
    r"\bgit\b",
    r"python\s*3",
    r"node\.js",
    r"java\b|\bjdk\b",
    r"go programming|golang",
    r"rustup|cargo",
    r"docker",
    r"vmware",
    r"virtualbox",
    r"winrar",
    r"7-zip",
    r"google chrome",
    r"microsoft edge",
    r"brave",
    r"mozilla firefox",
    r"opera",
    r"android studio",
    r"jetbrains|intellij|pycharm|webstorm",
    r"laragon",
    r"xampp",
    r"postgresql|mysql|mariadb|mongodb",
    r"cloudflare warp",
    r"tailscale|wireguard|openvpn",
    r"github cli",
]

GENERIC_WRAPPER_EXES = {
    "pwahelper.exe", "msedge_proxy.exe", "chrome_proxy.exe", "cmd.exe", "powershell.exe",
    "pwsh.exe", "rundll32.exe", "msiexec.exe", "explorer.exe", "conhost.exe",
    "unins000.exe", "uninstall.exe", "uninst.exe", "setup.exe", "update.exe",
    "installer.exe", "launcher.exe", "helper.exe", "javaw.exe", "java.exe",
}

STOP_TOKENS = {
    "the", "inc", "llc", "ltd", "corp", "corporation", "software", "app",
    "application", "desktop", "for", "windows", "x64", "x86", "bit", "en",
    "us", "edition", "pro", "plus", "professional", "studio", "setup",
    "installer", "launcher", "client", "service", "helper", "exe", "lnk",
    "com", "microsoft", "google", "program", "files", "local", "users",
    "version", "update", "runtime", "tool", "tools", "utility", "browser",
    "visual", "nvidia", "intel", "amd", "adobe", "system", "control",
    "pack", "kit", "development", "documentation", "integration", "sdk",
    "core", "audio", "driver", "drivers", "connect", "level", "zero",
    "release", "language", "programming", "code", "project", "office",
    "ltsc", "standard", "home", "student", "enterprise", "community",
    "maintenance", "common", "shared", "data", "media", "video", "game",
    "games", "web", "online", "cloud", "sync", "manager", "player",
    "editor", "viewer", "reader", "writer", "server", "host", "agent",
    "plugin", "extension", "addon", "module", "package", "bundle",
}


def _format_size(bytes_val: int) -> str:
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    return f"{bytes_val / (1024 * 1024 * 1024):.2f} GB"


def _format_age(days: Optional[int]) -> str:
    if days is None:
        return "Belum tercatat"
    if days <= 0:
        return "Hari ini"
    if days == 1:
        return "Kemarin"
    if days < 7:
        return f"{days} hari lalu"
    if days < 30:
        weeks = max(1, days // 7)
        return f"{weeks} minggu lalu"
    if days < 365:
        months = max(1, days // 30)
        return f"{months} bulan lalu"
    years = days // 365
    rem_months = (days % 365) // 30
    if rem_months > 0:
        return f"{years} thn {rem_months} bln lalu"
    return f"{years} tahun lalu"


def _extract_distinctive_tokens(text: str) -> List[str]:
    """Extract distinctive lowercase tokens for accurate telemetry matching (low false-positive rate)."""
    if not text:
        return []
    cleaned = re.sub(r"\([^)]*\)", " ", text.lower())
    cleaned = re.sub(r"[^a-z0-9]+", " ", cleaned)
    tokens = []
    for t in cleaned.split():
        if len(t) >= 4 and t not in STOP_TOKENS and not t.isdigit():
            if t not in tokens:
                tokens.append(t)
    return tokens


class UsageTelemetryEngine:
    """
    Collects read-only Windows usage telemetry to identify frequently used vs dormant software and files:
      1. Currently running processes (tasklist)
      2. Windows UserAssist (run count, focus duration in minutes, exact last run timestamp)
      3. Windows FeatureUsage AppSwitched & AppLaunch (window switch & launch counters)
      4. Windows Background Activity Moderator / BAM (exact execution FILETIME per binary)
    """

    def __init__(self):
        self._cache_ts = 0.0
        self._cache_ttl = 15.0
        self.running_exes: Set[str] = set()
        self.user_assist: List[Dict[str, Any]] = []
        self.app_switched: Dict[str, int] = {}
        self.app_launch: Dict[str, int] = {}
        self.bam_records: Dict[str, float] = {}
        self.refresh(force=True)

    def refresh(self, force: bool = False):
        now = time.time()
        if not force and (now - self._cache_ts) < self._cache_ttl:
            return
        self._cache_ts = now
        self.running_exes = self._read_running_processes()
        self.user_assist = self._read_user_assist()
        self.app_switched = self._read_feature_usage("AppSwitched")
        self.app_launch = self._read_feature_usage("AppLaunch")
        self.bam_records = self._read_bam_activity()

    @staticmethod
    def _read_running_processes() -> Set[str]:
        procs: Set[str] = set()
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=creationflags,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if line.startswith('"'):
                        parts = line.split('","')
                        if parts:
                            exe = parts[0].strip('"').lower()
                            if exe:
                                procs.add(exe)
        except Exception:
            pass
        return procs

    @staticmethod
    def _read_user_assist() -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        guids = [
            "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}",  # Executables & UWP
            "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}",  # Shortcuts (.lnk)
        ]
        now = time.time()
        for guid in guids:
            reg_path = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{guid}\Count"
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            decoded = codecs.decode(name, "rot_13")
                            if "UEME_CTL" in decoded:
                                continue
                            if isinstance(val, bytes) and len(val) >= 72:
                                run_count = struct.unpack_from("<I", val, 4)[0]
                                focus_count = struct.unpack_from("<I", val, 8)[0]
                                focus_ms = struct.unpack_from("<I", val, 12)[0]
                                filetime = struct.unpack_from("<Q", val, 60)[0]
                                last_ts = 0.0
                                if filetime > 116444736000000000:
                                    ts_cand = (filetime / 10000000.0) - 11644473600.0
                                    if 946684800 < ts_cand <= now + 86400:
                                        last_ts = ts_cand
                                if run_count > 0 or focus_count > 0 or last_ts > 0:
                                    entries.append({
                                        "id": decoded,
                                        "id_lower": decoded.lower(),
                                        "basename": os.path.basename(decoded).lower(),
                                        "run_count": run_count,
                                        "focus_count": focus_count,
                                        "focus_minutes": focus_ms // 60000,
                                        "last_used_ts": last_ts,
                                    })
                        except OSError:
                            break
            except OSError:
                continue
        return entries

    @staticmethod
    def _read_feature_usage(subkey: str) -> Dict[str, int]:
        out: Dict[str, int] = {}
        reg_path = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\{subkey}"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        if isinstance(val, int) and val > 0:
                            out[name.lower()] = val
                    except OSError:
                        break
        except OSError:
            pass
        return out

    @staticmethod
    def _read_bam_activity() -> Dict[str, float]:
        """
        Read Windows Background Activity Moderator (BAM) registry timestamps per executable.
        Requires elevated privileges on most Windows systems; degrades silently to {} when unprivileged.
        """
        records: Dict[str, float] = {}
        now = time.time()
        root_subkey = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_subkey) as root_k:
                s_idx = 0
                while True:
                    try:
                        sid = winreg.EnumKey(root_k, s_idx)
                        s_idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_k, sid) as sid_k:
                            v_idx = 0
                            while True:
                                try:
                                    name, val, _ = winreg.EnumValue(sid_k, v_idx)
                                    v_idx += 1
                                except OSError:
                                    break
                                if not isinstance(val, bytes) or len(val) < 8:
                                    continue
                                if not name or name.lower() in ("version", "sequence", "sequencenumber"):
                                    continue
                                filetime = struct.unpack_from("<Q", val, 0)[0]
                                if filetime > 116444736000000000:
                                    ts_cand = (filetime / 10000000.0) - 11644473600.0
                                    if 946684800 < ts_cand <= now + 86400:
                                        key_l = name.lower()
                                        if ts_cand > records.get(key_l, 0.0):
                                            records[key_l] = ts_cand
                    except OSError:
                        continue
        except OSError:
            pass
        return records

    def query_app_activity(
        self,
        keywords: List[str],
        exe_names: Optional[List[str]] = None,
        exact_phrases: Optional[List[str]] = None,
        fallback_ts: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Query combined Windows telemetry for a given application (used by both JunkScanner & SoftwareAnalyzer).
        Strict matching prioritizes exact executable names and phrases before distinctive keywords.
        """
        self.refresh()
        now = time.time()
        exe_set = {e.lower() for e in (exe_names or []) if e and e.lower() not in GENERIC_WRAPPER_EXES}
        phrases = [p.lower() for p in (exact_phrases or []) if p and len(p) >= 5]
        kw_list = [k.lower() for k in keywords if k and len(k) >= 4 and k.lower() not in STOP_TOKENS]

        is_running = False
        for exe in exe_set:
            if exe in self.running_exes:
                is_running = True
                break
        if not is_running and kw_list:
            for proc in self.running_exes:
                if proc in GENERIC_WRAPPER_EXES:
                    continue
                stem = proc[:-4] if proc.endswith(".exe") else proc
                if len(stem) >= 5 and any(stem == kw for kw in kw_list):
                    is_running = True
                    break

        total_runs = 0
        total_switches = 0
        total_focus_min = 0
        best_ts = 0.0
        bam_hit = False

        def _matches(identifier: str, basename: str = "") -> bool:
            if exe_set:
                for e in exe_set:
                    if basename == e or identifier.endswith("\\" + e) or identifier == e:
                        return True
            if phrases:
                for ph in phrases:
                    if ph in identifier:
                        return True
            if kw_list:
                for kw in kw_list:
                    if self._token_in_identifier(kw, identifier):
                        return True
            return False

        # Match against UserAssist
        for ua in self.user_assist:
            if _matches(ua["id_lower"], ua["basename"]):
                total_runs += ua["run_count"]
                total_focus_min += ua["focus_minutes"]
                if ua["last_used_ts"] > best_ts:
                    best_ts = ua["last_used_ts"]

        # Match against AppSwitched & AppLaunch
        for source_dict, is_launch in ((self.app_switched, False), (self.app_launch, True)):
            for key_id, count in source_dict.items():
                if _matches(key_id, os.path.basename(key_id)):
                    if is_launch:
                        total_runs = max(total_runs, count)
                    else:
                        total_switches += count

        # Match against BAM (Background Activity Moderator) timestamps if accessible
        for bam_path, bam_ts in self.bam_records.items():
            if _matches(bam_path, os.path.basename(bam_path)):
                bam_hit = True
                if bam_ts > best_ts:
                    best_ts = bam_ts

        has_direct_telemetry = is_running or total_runs > 0 or total_switches > 0 or best_ts > 0 or bam_hit
        effective_ts = max(best_ts, fallback_ts)
        if is_running:
            effective_ts = max(effective_ts, now)

        days_unused: Optional[int] = None
        if effective_ts > 0:
            days_unused = max(0, int((now - effective_ts) // 86400))

        # Determine usage tier (recency overrides stale historical switches if untouched > 90 days)
        if is_running:
            usage_level = "frequent"
        elif days_unused is not None and days_unused > 120:
            usage_level = "rare" if (total_switches >= 5 or total_runs >= 2) else "unused"
        elif days_unused is not None and days_unused > 60:
            usage_level = "rare"
        elif (
            total_switches >= 40
            or total_runs >= 8
            or total_focus_min >= 45
            or (has_direct_telemetry and days_unused is not None and days_unused <= 7)
            or (days_unused is not None and days_unused <= 3 and fallback_ts > 0)
        ):
            usage_level = "frequent"
        elif (
            (days_unused is not None and days_unused <= 30)
            or total_switches >= 8
            or total_runs >= 2
            or total_focus_min >= 5
        ):
            usage_level = "occasional"
        elif (days_unused is not None and days_unused <= 60) or total_switches >= 1 or total_runs >= 1:
            usage_level = "rare"
        else:
            usage_level = "unused"

        # Build concise human-readable telemetry detail string
        details = []
        if is_running:
            details.append("Sedang berjalan")
        if bam_hit:
            details.append("Tercatat BAM")
        if total_runs > 0:
            details.append(f"{total_runs}x dibuka")
        if total_switches > 0:
            details.append(f"{total_switches}x aktif")
        if total_focus_min >= 60:
            details.append(f"{round(total_focus_min / 60, 1)} jam fokus")
        elif total_focus_min > 0:
            details.append(f"{total_focus_min} mnt fokus")
        if effective_ts > 0 and not is_running:
            details.append(f"Terakhir: {_format_age(days_unused)}")
        elif not details:
            details.append("Tidak pernah tercatat dibuka")

        tier = USAGE_TIERS[usage_level]
        return {
            "usage_level": usage_level,
            "usage_rank": tier["rank"],
            "usage_label": tier["label"],
            "usage_emoji": tier["badge_emoji"],
            "usage_detail": " • ".join(details),
            "is_running": is_running,
            "run_count": total_runs,
            "switch_count": total_switches,
            "focus_minutes": total_focus_min,
            "last_used_ts": effective_ts,
            "last_used_date": time.strftime("%Y-%m-%d", time.localtime(effective_ts)) if effective_ts > 0 else "-",
            "days_unused": days_unused,
            "age_label": _format_age(days_unused),
        }

    @staticmethod
    def _token_in_identifier(token: str, identifier: str) -> bool:
        """Boundary-aware substring match to prevent false positives."""
        if len(token) < 4:
            return False
        pattern = r"(?:^|[^a-z0-9])" + re.escape(token) + r"(?:$|[^a-z0-9])"
        if re.search(pattern, identifier):
            return True
        if len(token) >= 7 and token in identifier:
            return True
        return False


class SafetyClassifier:
    """
    Granular per-file and per-category safety & recommendation engine.
    Combines file type, location, age/usage activity, and owning app activity
    so users know precisely WHAT is safe, WHY it is safe/risky, and WHETHER it is actively used.
    """

    TEMP_EXTS = {".tmp", ".temp", ".bak", ".old", ".dmp", ".mdmp", ".log", ".etl", ".cache", ".crdownload", ".part"}
    INSTALLER_EXTS = {".iso", ".exe", ".msi", ".msix", ".appx", ".dmg", ".cab"}
    ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"}
    VIDEO_EXTS = {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v"}
    DOC_IMPORTANT_EXTS = {
        ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".pdf",
        ".psd", ".ai", ".fig", ".aep", ".prproj", ".drp", ".blend",
        ".db", ".sqlite", ".sqlite3", ".sql", ".kdbx", ".key", ".pem", ".pfx", ".p12",
        ".py", ".js", ".ts", ".java", ".cpp", ".cs", ".go", ".rs",
    }

    @staticmethod
    def classify_file_usage(mtime: float, atime: float = 0.0, now: Optional[float] = None) -> Dict[str, Any]:
        """Classify a single file's activity level from its modification/access timestamps."""
        if now is None:
            now = time.time()
        # Use mtime as primary reliable indicator (Windows Defender can bump atime on scans)
        effective_ts = mtime
        days = max(0, int((now - effective_ts) // 86400)) if effective_ts > 0 else 999

        if days <= 7:
            level = "frequent"
        elif days <= 30:
            level = "occasional"
        elif days <= 90:
            level = "rare"
        else:
            level = "unused"

        tier = USAGE_TIERS[level]
        return {
            "usage_level": level,
            "usage_rank": tier["rank"],
            "usage_label": tier["label"],
            "usage_emoji": tier["badge_emoji"],
            "days_unused": days,
            "age_label": _format_age(days),
            "last_active_ts": effective_ts,
        }

    @classmethod
    def classify_cache_item(
        cls,
        base_safety: str,
        ext: str,
        mtime: float,
        atime: float,
        target_info: Dict[str, Any],
        app_activity: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Produce rich safety + usage + recommendation metadata for a scanned cache/junk file."""
        usage = cls.classify_file_usage(mtime, atime, now=now)
        safety = base_safety if base_safety in SAFETY_TIERS else "safe"
        tier = SAFETY_TIERS[safety]
        days = usage["days_unused"]
        is_running = bool(app_activity and app_activity.get("is_running"))

        if safety == "very_safe":
            if days == 0 and is_running:
                reason = "Sampah/temp terbaru saat aplikasi aktif. File yang terkunci otomatis dilewati aman."
                rec = "safe_to_clean"
                rec_label = "Aman Dibersihkan"
            else:
                reason = target_info.get("safety_reason") or "File sementara/log sistem murni: aman dihapus tanpa risiko crash."
                rec = "prioritize_clean"
                rec_label = "Prioritas Hapus"
        elif safety == "safe":
            if days >= 30:
                reason = f"Cache lama ({usage['age_label']}) yang jarang tersentuh. Sangat aman dibersihkan untuk menghemat ruang."
                rec = "prioritize_clean"
                rec_label = "Prioritas Hapus"
            elif is_running or days <= 3:
                reason = "Cache baru/aktif. Tetap aman dihapus, hanya saja aplikasi akan membangun ulang cache saat dipakai lagi."
                rec = "safe_to_clean"
                rec_label = "Aman (Cache Aktif)"
            else:
                reason = target_info.get("safety_reason") or "Cache aplikasi/developer: aman dihapus dan akan dibuat ulang otomatis saat dibutuhkan."
                rec = "safe_to_clean"
                rec_label = "Aman Dibersihkan"
        elif safety == "caution":
            reason = target_info.get("safety_reason") or "Perlu diperiksa manual sebelum dihapus."
            rec = "review_first"
            rec_label = "Perlu Review"
        else:
            reason = tier["summary"]
            rec = "keep"
            rec_label = "Sebaiknya Simpan"

        return {
            "safety": safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": reason,
            "delete_impact": target_info.get("delete_impact") or tier["summary"],
            "recommendation": rec,
            "recommendation_label": rec_label,
            **usage,
        }

    @classmethod
    def classify_large_file(
        cls,
        file_name: str,
        file_path: str,
        folder_group: str,
        ext: str,
        mtime: float,
        atime: float,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Granular per-file safety + usage classification for Large Files in user folders.
        Separates safe old installers/temp archives from risky personal documents/active files.
        """
        usage = cls.classify_file_usage(mtime, atime, now=now)
        days = usage["days_unused"]
        ext_l = ext.lower()
        name_l = file_name.lower()
        in_downloads = folder_group.lower() == "downloads"

        if ext_l in cls.TEMP_EXTS:
            safety = "very_safe"
            reason = f"File temporer/log ({ext_l}) berukuran besar: aman langsung dihapus."
            impact = "Tidak memengaruhi sistem atau data utama."
            rec, rec_label = "prioritize_clean", "Prioritas Hapus"
        elif ext_l in cls.INSTALLER_EXTS or any(k in name_l for k in ("setup", "installer", "redist", "update")):
            if in_downloads and days >= 14:
                safety = "safe"
                reason = f"Installer di Downloads ({usage['age_label']}). Aman dihapus jika aplikasinya sudah terpasang."
                impact = "Aplikasi terpasang tetap berjalan normal; hanya file instalernya yang dihapus."
                rec, rec_label = "prioritize_clean", "Kandidat Kuat Hapus"
            else:
                safety = "caution"
                reason = f"File installer/ISO ({usage['age_label']}). Pastikan aplikasi sudah terpasang atau sudah dibackup."
                impact = "Perlu unduh ulang installer jika suatu saat ingin instal ulang."
                rec, rec_label = "review_first", "Cek Dulu"
        elif ext_l in cls.DOC_IMPORTANT_EXTS:
            safety = "risky"
            reason = f"Dokumen/project/database penting ({ext_l}) di {folder_group}. Jangan hapus tanpa cek isinya!"
            impact = "PERINGATAN: Menghapus file ini dapat menghilangkan dokumen/pekerjaan pribadi permanen."
            rec, rec_label = "keep", "Sebaiknya Simpan"
        elif ext_l in cls.ARCHIVE_EXTS:
            if in_downloads and days >= 60:
                safety = "caution"
                reason = f"Arsip lama di Downloads ({usage['age_label']}). Kemungkinan sudah diekstrak; cek isinya sebelum hapus."
                impact = "File arsip terkompresi akan dihapus permanen."
                rec, rec_label = "review_first", "Cek & Pertimbangkan"
            else:
                safety = "caution"
                reason = f"File arsip ({ext_l}) di {folder_group}. Pastikan isinya sudah dipindah/tidak dibutuhkan."
                impact = "File arsip akan dihapus permanen."
                rec, rec_label = "review_first", "Perlu Review"
        elif ext_l in cls.VIDEO_EXTS:
            if days >= 90:
                safety = "caution"
                reason = f"Video lama ({usage['age_label']}) di {folder_group}. Pertimbangkan pindah ke Drive D:/E: atau hapus."
                impact = "Video akan terhapus permanen jika tidak dipindahkan dulu."
                rec, rec_label = "review_first", "Pindah / Review"
            else:
                safety = "risky" if days <= 7 else "caution"
                reason = f"Video baru ({usage['age_label']}) di {folder_group}. Kemungkinan masih dipakai/diedit."
                impact = "Video pribadi/rekaman akan terhapus permanen."
                rec, rec_label = ("keep", "Baru Dipakai") if days <= 7 else ("review_first", "Perlu Review")
        else:
            if days >= 90 and in_downloads:
                safety = "caution"
                reason = f"File unduhan lama ({usage['age_label']}) di Downloads. Periksa sebelum membersihkan."
                impact = "File akan terhapus permanen."
                rec, rec_label = "review_first", "Perlu Review"
            else:
                safety = "risky" if days <= 7 else "caution"
                reason = f"File pengguna di {folder_group} ({usage['age_label']}). Pastikan bukan data penting."
                impact = "Data pengguna akan terhapus permanen."
                rec, rec_label = ("keep", "Sebaiknya Simpan") if days <= 7 else ("review_first", "Perlu Review")

        tier = SAFETY_TIERS[safety]
        return {
            "safety": safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": reason,
            "delete_impact": impact,
            "recommendation": rec,
            "recommendation_label": rec_label,
            **usage,
        }


class SoftwareAnalyzer:
    """
    Scans installed Windows applications from Registry Uninstall keys, estimates C: disk footprint,
    correlates with real Windows Usage Telemetry (UserAssist, AppSwitched, AppLaunch, Running Processes, AppData),
    and classifies both USAGE FREQUENCY (frequently used vs unused) and UNINSTALL SAFETY (critical system vs safe).
    """

    UNINSTALL_HIVES = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    # Exact alias mapping for popular Windows software whose Registry name differs from Registry Telemetry ID
    KNOWN_APP_ALIASES = {
        "microsoft edge": (["msedge.exe"], ["msedge"]),
        "google chrome": (["chrome.exe"], ["chrome"]),
        "brave": (["brave.exe"], ["brave"]),
        "mozilla firefox": (["firefox.exe"], ["firefox"]),
        "opera": (["opera.exe"], ["opera"]),
        "visual studio code": (["code.exe"], ["visualstudiocode", "vscode"]),
        "antigravity": (["antigravity.exe"], ["antigravityide", "antigravity"]),
        "discord": (["discord.exe"], ["discord"]),
        "spotify": (["spotify.exe"], ["spotify"]),
        "whatsapp": (["whatsapp.exe"], ["whatsapp"]),
        "telegram": (["telegram.exe"], ["telegram"]),
        "tiktok live studio": (["tiktok live studio.exe"], ["tiktoklivestudio"]),
        "capcut": (["capcut.exe"], ["capcut"]),
        "figma": (["figma.exe"], ["figma"]),
        "canva": (["canva.exe"], ["canva"]),
        "zoom": (["zoom.exe"], ["zoom"]),
        "steam": (["steam.exe"], ["steam"]),
        "epic games": (["epicgameslauncher.exe"], ["epicgames"]),
        "davinci resolve": (["resolve.exe"], ["davinci", "resolve"]),
        "android studio": (["studio64.exe"], ["androidstudio", "studio64"]),
        "microsoft office": (["winword.exe", "excel.exe", "powerpnt.exe"], ["winword", "excel", "powerpnt"]),
        "microsoft project": (["winproj.exe"], ["winproj"]),
        "wiztree": (["wiztree64.exe", "wiztree.exe"], ["wiztree"]),
        "obs studio": (["obs64.exe"], ["obs64", "obs studio"]),
        "vlc": (["vlc.exe"], ["vlc"]),
        "postman": (["postman.exe"], ["postman"]),
        "laragon": (["laragon.exe"], ["laragon"]),
        "git": (["git.exe", "git-bash.exe"], ["git-bash"]),
        "putty": (["putty.exe"], ["putty"]),
    }

    def __init__(self, telemetry: Optional[UsageTelemetryEngine] = None):
        self.telemetry = telemetry or UsageTelemetryEngine()
        self.local_appdata = os.environ.get("LOCALAPPDATA", "")
        self.appdata = os.environ.get("APPDATA", "")

    def scan_installed_software(self) -> Dict[str, Any]:
        start_time = time.time()
        self.telemetry.refresh()

        raw_apps: Dict[str, Dict[str, Any]] = {}
        appdata_index = self._build_appdata_mtime_index()
        dir_size_cache: Dict[str, int] = {}

        for hive, reg_path in self.UNINSTALL_HIVES:
            try:
                with winreg.OpenKey(hive, reg_path) as root_key:
                    idx = 0
                    while True:
                        try:
                            sub_name = winreg.EnumKey(root_key, idx)
                            idx += 1
                            try:
                                with winreg.OpenKey(root_key, sub_name) as sk:
                                    info = self._read_uninstall_entry(sk, sub_name, dir_size_cache)
                                    if not info:
                                        continue
                                    dedup_key = info["display_name"].lower().strip()
                                    if dedup_key not in raw_apps or info["size_bytes"] > raw_apps[dedup_key]["size_bytes"]:
                                        raw_apps[dedup_key] = info
                            except OSError:
                                pass
                        except OSError:
                            break
            except OSError:
                continue

        software_list: List[Dict[str, Any]] = []
        stats = {
            "total_apps": 0,
            "apps_on_c": 0,
            "win32_count": 0,
            "uwp_count": 0,
            "frequent_count": 0,
            "occasional_count": 0,
            "rare_unused_count": 0,
            "safe_uninstall_count": 0,
            "critical_system_count": 0,
            "reclaimable_c_bytes": 0,
        }

        # Discover UWP / Microsoft Store apps as well and merge cleanly
        for uwp_app in self._read_uwp_apps():
            dedup_key = uwp_app["display_name"].lower().strip()
            raw_key = uwp_app.get("id", "").lower().strip()
            # Avoid duplicate entries if Win32 registry already captured the same product
            already_present = (
                dedup_key in raw_apps
                or any(dedup_key in existing or existing in dedup_key for existing in raw_apps if len(existing) >= 6)
            )
            if not already_present and raw_key not in raw_apps:
                raw_apps[dedup_key] = uwp_app

        for app in raw_apps.values():
            enriched = self._enrich_software(app, appdata_index)
            software_list.append(enriched)

            stats["total_apps"] += 1
            if enriched.get("source") == "Microsoft Store (UWP)":
                stats["uwp_count"] += 1
            else:
                stats["win32_count"] += 1
            if enriched["on_drive_c"]:
                stats["apps_on_c"] += 1
            if enriched["usage_level"] == "frequent":
                stats["frequent_count"] += 1
            elif enriched["usage_level"] == "occasional":
                stats["occasional_count"] += 1
            else:
                stats["rare_unused_count"] += 1

            if enriched["safety"] == "do_not_delete":
                stats["critical_system_count"] += 1
            elif enriched["safety"] == "safe":
                stats["safe_uninstall_count"] += 1
                if enriched["on_drive_c"]:
                    stats["reclaimable_c_bytes"] += enriched["size_bytes"]

        # Default sort: largest size descending
        software_list.sort(key=lambda x: (x["size_bytes"], x["safety_rank"]), reverse=True)

        stats["reclaimable_c_formatted"] = _format_size(stats["reclaimable_c_bytes"])
        return {
            "status": "success",
            "scan_duration_sec": round(time.time() - start_time, 2),
            "stats": stats,
            "items": software_list,
        }

    def _build_appdata_mtime_index(self) -> Dict[str, float]:
        """Index top-level AppData Local & Roaming folder mtimes for fallback activity matching."""
        index: Dict[str, float] = {}
        for base in (self.local_appdata, self.appdata):
            if not base or not os.path.isdir(base):
                continue
            try:
                with os.scandir(base) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                key = e.name.lower()
                                if key in STOP_TOKENS or len(key) < 4:
                                    continue
                                mtime = e.stat(follow_symlinks=False).st_mtime
                                if mtime > index.get(key, 0.0):
                                    index[key] = mtime
                        except OSError:
                            pass
            except OSError:
                pass
        return index

    @staticmethod
    def _q(sk, name: str, default: Any = "") -> Any:
        try:
            val, _ = winreg.QueryValueEx(sk, name)
            return val if val is not None else default
        except OSError:
            return default

    def _read_uninstall_entry(self, sk, sub_name: str, dir_size_cache: Dict[str, int]) -> Optional[Dict[str, Any]]:
        display_name = str(self._q(sk, "DisplayName", "")).strip()
        if not display_name:
            return None

        if self._q(sk, "SystemComponent", 0) == 1:
            return None
        if self._q(sk, "ParentKeyName", ""):
            return None
        release_type = str(self._q(sk, "ReleaseType", "")).lower()
        if release_type in ("security update", "update rollup", "hotfix"):
            return None

        publisher = str(self._q(sk, "Publisher", "")).strip()
        version = str(self._q(sk, "DisplayVersion", "")).strip()
        install_date_raw = str(self._q(sk, "InstallDate", "")).strip()
        install_loc = str(self._q(sk, "InstallLocation", "")).strip().strip('"')
        display_icon = str(self._q(sk, "DisplayIcon", "")).strip().strip('"')
        uninstall_str = str(self._q(sk, "UninstallString", "")).strip()
        est_kb = self._q(sk, "EstimatedSize", 0)
        size_bytes = int(est_kb) * 1024 if isinstance(est_kb, int) and est_kb > 0 else 0

        # Parse InstallDate YYYYMMDD -> YYYY-MM-DD
        install_date = "-"
        install_ts = 0.0
        if len(install_date_raw) == 8 and install_date_raw.isdigit():
            try:
                t_struct = time.strptime(install_date_raw, "%Y%m%d")
                install_ts = time.mktime(t_struct)
                install_date = time.strftime("%Y-%m-%d", t_struct)
            except Exception:
                pass

        # Extract candidate exe path from DisplayIcon (ignore generic PWA/browser wrappers)
        icon_exe = ""
        is_pwa_wrapper = False
        if display_icon:
            clean_icon = display_icon.split(",")[0].strip().strip('"')
            if clean_icon.lower().endswith(".exe"):
                exe_base = os.path.basename(clean_icon).lower()
                if exe_base in ("pwahelper.exe", "msedge_proxy.exe", "chrome_proxy.exe"):
                    is_pwa_wrapper = True
                else:
                    icon_exe = clean_icon

        folder_path = install_loc
        if not folder_path and icon_exe and not is_pwa_wrapper and os.path.exists(icon_exe):
            cand_dir = os.path.dirname(icon_exe)
            if cand_dir.lower() not in (
                r"c:\windows", r"c:\windows\system32", r"c:\program files", r"c:\program files (x86)"
            ):
                folder_path = cand_dir

        # Avoid attributing Edge/Chrome shared browser size to PWA web shortcuts (e.g., Copilot/WhatsApp PWA)
        if ("msedge" in uninstall_str.lower() or "chrome" in uninstall_str.lower()) and "--uninstall-app-id" in uninstall_str.lower():
            is_pwa_wrapper = True
            size_bytes = 0
        drive = "C:"
        for probe in (folder_path, icon_exe, uninstall_str):
            m = re.search(r"([A-Za-z]):\\", probe or "")
            if m:
                drive = f"{m.group(1).upper()}:"
                break

        # Fast cached size estimation if EstimatedSize == 0 (skip browser PWA wrappers & shared roots)
        if size_bytes == 0 and not is_pwa_wrapper and folder_path and os.path.isdir(folder_path):
            norm_f = os.path.normpath(folder_path).lower()
            shared_roots = {
                r"c:", r"c:\windows", r"c:\program files", r"c:\program files (x86)",
                r"c:\program files\common files", r"c:\users", r"c:\programdata",
                r"c:\program files (x86)\microsoft\edge\application",
                r"c:\program files\google\chrome\application",
            }
            if norm_f not in shared_roots and len(norm_f) > 16:
                if norm_f in dir_size_cache:
                    # Shared suite folder already counted once (e.g., CUDA subcomponents)
                    size_bytes = 0
                else:
                    est = self._estimate_dir_size_fast(folder_path)
                    dir_size_cache[norm_f] = est
                    size_bytes = est

        return {
            "id": sub_name,
            "display_name": display_name,
            "publisher": publisher or "Tidak diketahui",
            "version": version or "-",
            "install_date": install_date,
            "install_ts": install_ts,
            "install_location": folder_path,
            "icon_exe": icon_exe,
            "uninstall_string": uninstall_str,
            "drive": drive,
            "on_drive_c": drive == "C:",
            "size_bytes": size_bytes,
            "size_formatted": _format_size(size_bytes) if size_bytes > 0 else "Tidak terlapor",
            "is_pwa": is_pwa_wrapper,
            "source": "Registry (Win32)",
        }

    @staticmethod
    def _estimate_dir_size_fast(path: str, max_depth: int = 2, max_files: int = 1800) -> int:
        total = 0
        count = 0

        def _walk(curr: str, depth: int):
            nonlocal total, count
            if depth > max_depth or count >= max_files:
                return
            try:
                with os.scandir(curr) as it:
                    for e in it:
                        if count >= max_files:
                            return
                        try:
                            if e.is_file(follow_symlinks=False):
                                total += e.stat(follow_symlinks=False).st_size
                                count += 1
                            elif e.is_dir(follow_symlinks=False):
                                _walk(e.path, depth + 1)
                        except OSError:
                            pass
            except OSError:
                pass

        _walk(path, 0)
        return total

    @staticmethod
    def _parse_appx_manifest(manifest_path: str) -> Dict[str, str]:
        """Extract clean DisplayName, PublisherDisplayName, and primary Executable from AppxManifest.xml."""
        out = {"display_name": "", "publisher_display": "", "executable": ""}
        if not manifest_path or not os.path.isfile(manifest_path):
            return out
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            for elem in root.iter():
                tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                if tag == "DisplayName" and not out["display_name"]:
                    txt = (elem.text or "").strip()
                    if txt and not txt.lower().startswith("ms-resource:"):
                        out["display_name"] = txt
                elif tag == "PublisherDisplayName" and not out["publisher_display"]:
                    txt = (elem.text or "").strip()
                    if txt and not txt.lower().startswith("ms-resource:"):
                        out["publisher_display"] = txt
                elif tag == "Application" and not out["executable"]:
                    exe = (elem.attrib.get("Executable") or "").strip()
                    if exe:
                        out["executable"] = exe
        except Exception:
            pass
        return out

    def _read_uwp_apps(self) -> List[Dict[str, Any]]:
        """Discover installed UWP / Microsoft Store apps via Get-AppxPackage + local package metadata."""
        apps: List[Dict[str, Any]] = []
        ps_cmd = (
            "Get-AppxPackage | "
            "Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage -and $_.SignatureKind -ne 'System' } | "
            "Select-Object Name, PackageFamilyName, Publisher, Version, InstallLocation, SignatureKind | "
            "ConvertTo-Json -Compress"
        )
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=creationflags,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return apps
            parsed = json.loads(res.stdout)
            if isinstance(parsed, dict):
                parsed = [parsed]
            if not isinstance(parsed, list):
                return apps
        except Exception:
            return apps

        packages_root = os.path.join(self.local_appdata, "Packages")
        skip_prefixes = (
            "microsoft.net.", "microsoft.vclibs", "microsoft.services.store",
            "microsoft.advertising", "microsoft.windows.cloudexperiencehost",
        )
        guid_like_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-", re.I)

        for pkg in parsed:
            if not isinstance(pkg, dict):
                continue
            raw_name = str(pkg.get("Name") or "").strip()
            pfn = str(pkg.get("PackageFamilyName") or "").strip()
            install_loc = str(pkg.get("InstallLocation") or "").strip()
            version = str(pkg.get("Version") or "-").strip()
            raw_pub = str(pkg.get("Publisher") or "").strip()
            if not raw_name:
                continue
            if raw_name.lower().startswith(skip_prefixes):
                continue

            manifest_info = self._parse_appx_manifest(
                os.path.join(install_loc, "AppxManifest.xml") if install_loc else ""
            )
            display_name = manifest_info["display_name"]
            if not display_name:
                if guid_like_re.match(raw_name):
                    # Internal unnamed Windows shell picker/dialog extension
                    continue
                display_name = raw_name.replace(".", " ")

            publisher = manifest_info["publisher_display"]
            if not publisher and "CN=" in raw_pub:
                m_cn = re.search(r"CN=([^,]+)", raw_pub)
                if m_cn:
                    publisher = m_cn.group(1).strip('" ')
            if not publisher:
                publisher = "Microsoft Store"

            size_bytes = 0
            install_ts = 0.0
            if install_loc and os.path.isdir(install_loc):
                size_bytes += self._estimate_dir_size_fast(install_loc, max_depth=2, max_files=600)
                try:
                    install_ts = os.path.getmtime(install_loc)
                except OSError:
                    pass

            appdata_mtime = 0.0
            if pfn and os.path.isdir(packages_root):
                uwp_data_dir = os.path.join(packages_root, pfn)
                if os.path.isdir(uwp_data_dir):
                    size_bytes += self._estimate_dir_size_fast(uwp_data_dir, max_depth=2, max_files=400)
                    for sub in ("LocalState", "Settings", "AC"):
                        cand = os.path.join(uwp_data_dir, sub)
                        if os.path.isdir(cand):
                            try:
                                mt = os.path.getmtime(cand)
                                if mt > appdata_mtime:
                                    appdata_mtime = mt
                            except OSError:
                                pass

            drive = "C:"
            if install_loc and len(install_loc) >= 2 and install_loc[1] == ":":
                drive = f"{install_loc[0].upper()}:"

            apps.append({
                "id": pfn or raw_name,
                "display_name": display_name,
                "publisher": publisher,
                "version": version or "-",
                "install_date": time.strftime("%Y-%m-%d", time.localtime(install_ts)) if install_ts > 0 else "-",
                "install_ts": install_ts,
                "install_location": install_loc,
                "icon_exe": manifest_info["executable"],
                "manifest_exe": manifest_info["executable"],
                "package_family_name": pfn,
                "appdata_mtime": appdata_mtime,
                "uninstall_string": "",
                "drive": drive,
                "on_drive_c": drive == "C:",
                "size_bytes": size_bytes,
                "size_formatted": _format_size(size_bytes) if size_bytes > 0 else "Tidak terlapor",
                "is_pwa": False,
                "source": "Microsoft Store (UWP)",
            })

        return apps

    def _enrich_software(self, app: Dict[str, Any], appdata_index: Dict[str, float]) -> Dict[str, Any]:
        name = app["display_name"]
        name_l = name.lower()
        pub_l = app["publisher"].lower()
        combined = f"{name_l} {pub_l}"

        exe_names: List[str] = []
        exact_phrases: List[str] = []

        # Apply known app alias table first for precision
        for alias_key, (exes, phrases) in self.KNOWN_APP_ALIASES.items():
            if alias_key in name_l:
                exe_names.extend(exes)
                exact_phrases.extend(phrases)

        if app["icon_exe"]:
            base_exe = os.path.basename(app["icon_exe"]).lower()
            if base_exe not in GENERIC_WRAPPER_EXES and base_exe not in exe_names:
                exe_names.append(base_exe)

        if app["install_location"] and os.path.isdir(app["install_location"]):
            try:
                with os.scandir(app["install_location"]) as it:
                    for e in it:
                        if e.is_file(follow_symlinks=False) and e.name.lower().endswith(".exe"):
                            ex_l = e.name.lower()
                            if ex_l not in GENERIC_WRAPPER_EXES and not any(
                                x in ex_l for x in ("unins", "setup", "update", "crash", "helper", "report", "elevat")
                            ):
                                if ex_l not in exe_names:
                                    exe_names.append(ex_l)
                                if len(exe_names) >= 5:
                                    break
            except OSError:
                pass

        keywords = _extract_distinctive_tokens(name)

        appdata_mtime = app.get("appdata_mtime", 0.0) or 0.0
        fallback_ts = appdata_mtime
        for cand in [name_l] + keywords + exact_phrases:
            if cand in appdata_index and appdata_index[cand] > fallback_ts:
                fallback_ts = appdata_index[cand]

        if app.get("package_family_name"):
            exact_phrases.append(app["package_family_name"].lower())
        if app.get("manifest_exe"):
            m_exe = os.path.basename(app["manifest_exe"]).lower()
            if m_exe not in GENERIC_WRAPPER_EXES and m_exe not in exe_names:
                exe_names.insert(0, m_exe)

        activity = self.telemetry.query_app_activity(
            keywords=keywords,
            exe_names=exe_names,
            exact_phrases=exact_phrases,
            fallback_ts=fallback_ts,
        )

        # Classify Uninstall Safety
        is_critical = any(re.search(pat, combined) for pat in CRITICAL_SOFTWARE_PATTERNS)
        is_important = any(re.search(pat, combined) for pat in IMPORTANT_SOFTWARE_PATTERNS)

        if is_critical:
            safety = "do_not_delete"
            safety_reason = "Komponen runtime, driver, atau modul sistem Windows vital."
            delete_impact = "JANGAN HAPUS: Menghapus komponen ini dapat menyebabkan aplikasi lain error atau Windows tidak stabil."
            rec, rec_label = "keep", "Wajib Simpan (Sistem)"
        elif activity["usage_level"] == "frequent":
            safety = "risky"
            safety_reason = f"Software ini sering Anda gunakan ({activity['usage_detail']})."
            delete_impact = "Menghapus akan mengganggu aktivitas harian Anda."
            rec, rec_label = "keep", "Aktif Dipakai (Simpan)"
        elif is_important:
            safety = "caution"
            safety_reason = "Aplikasi inti/produktivitas/developer penting. Pastikan benar-benar tidak dipakai lagi."
            delete_impact = "Dapat di-uninstall lewat Windows Settings bila sudah tidak dibutuhkan."
            rec, rec_label = "review_first", "Review Sebelum Uninstall"
        elif activity["usage_level"] in ("rare", "unused"):
            safety = "safe"
            if app["on_drive_c"]:
                safety_reason = f"Aplikasi non-sistem di Drive C: yang jarang/belum pernah dibuka ({activity['usage_detail']})."
                delete_impact = "Aman di-uninstall melalui Windows Apps Settings untuk membebaskan ruang C:."
                rec, rec_label = "prioritize_clean", "Kandidat Uninstall Hemat C:"
            else:
                safety_reason = f"Aplikasi non-sistem di Drive {app['drive']} yang jarang dipakai."
                delete_impact = "Aman di-uninstall melalui Windows Apps Settings (berada di luar Drive C:)."
                rec, rec_label = "safe_to_clean", "Jarang Dipakai (Non-C:)"
        else:
            safety = "caution"
            safety_reason = f"Aplikasi non-sistem yang sesekali dipakai ({activity['usage_detail']})."
            delete_impact = "Periksa apakah masih dibutuhkan sebelum uninstall."
            rec, rec_label = "review_first", "Sesekali Dipakai"

        tier = SAFETY_TIERS[safety]
        return {
            **app,
            **activity,
            "source": app.get("source", "Registry (Win32)"),
            "safety": safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": safety_reason,
            "delete_impact": delete_impact,
            "recommendation": rec,
            "recommendation_label": rec_label,
        }

    @staticmethod
    def open_windows_apps_settings() -> bool:
        """Safely open Windows Installed Apps Settings so the user can cleanly uninstall software."""
        try:
            os.startfile("ms-settings:appsfeatures")
            return True
        except Exception:
            try:
                subprocess.Popen(["control.exe", "appwiz.cpl"])
                return True
            except Exception:
                return False


class StartupAnalyzer:
    """
    Analyzes Windows Startup Registry Run keys and Startup folders, combines them with
    StartupApproved enable/disable states and real UsageTelemetryEngine activity, and
    provides safe non-destructive HKCU StartupApproved toggling (same mechanism as Task Manager).
    """

    STARTUP_REG_SOURCES = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run", "User Registry (Run)"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce", "User Registry (RunOnce)"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run", "System Registry (Run)"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Software\Microsoft\Windows\CurrentVersion\Run", "Run32", "System 32-bit Registry (Run)"),
    ]

    STARTUP_APPROVED_PATHS = {
        ("HKCU", "Run"): (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        ("HKCU", "StartupFolder"): (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
        ("HKLM", "Run"): (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        ("HKLM", "Run32"): (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
        ("HKLM", "StartupFolder"): (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
    }

    def __init__(self, telemetry: Optional[UsageTelemetryEngine] = None):
        self.telemetry = telemetry or UsageTelemetryEngine()
        self.appdata = os.environ.get("APPDATA", "")
        self.programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")

    @staticmethod
    def _extract_exe_path(command: str) -> str:
        """Extract the executable path from a Windows Run command string."""
        if not command:
            return ""
        cmd = command.strip()
        if cmd.startswith('"'):
            end_q = cmd.find('"', 1)
            if end_q > 1:
                return os.path.expandvars(cmd[1:end_q].strip())
        # Unquoted command: split before first switch or take up to .exe/.bat/.vbs/.cmd
        m_ext = re.search(r"^(.*?\.(?:exe|bat|cmd|vbs|ps1|lnk))(?:\s|$)", cmd, re.I)
        if m_ext:
            return os.path.expandvars(m_ext.group(1).strip())
        return os.path.expandvars(cmd.split()[0].strip())

    def _read_approved_map(self, scope: str, kind: str) -> Dict[str, bool]:
        """Read Windows StartupApproved binary flags: even first byte = Enabled, odd = Disabled."""
        mapping: Dict[str, bool] = {}
        target = self.STARTUP_APPROVED_PATHS.get((scope, kind))
        if not target:
            return mapping
        hive, reg_path = target
        try:
            with winreg.OpenKey(hive, reg_path) as k:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    if isinstance(val, bytes) and len(val) >= 1:
                        mapping[name.lower()] = (val[0] % 2 == 0)
        except OSError:
            pass
        return mapping

    def _classify_startup_item(
        self,
        name: str,
        command: str,
        exe_path: str,
        enabled: bool,
        activity: Dict[str, Any],
    ) -> Dict[str, Any]:
        combined = f"{name} {command} {exe_path}".lower()
        is_critical = any(re.search(pat, combined) for pat in STARTUP_CRITICAL_PATTERNS)

        # Important dev/cloud sync tools deserve review rather than automatic blind disable
        important_startup_re = r"onedrive|dropbox|google\s*drive|icloud|docker|tailscale|wireguard|cloudflare|proton"
        is_important_service = bool(re.search(important_startup_re, combined))

        if is_critical:
            safety = "do_not_delete"
            safety_reason = "Layanan sistem, keamanan, audio, atau driver hardware penting saat booting."
            impact_label = "JANGAN NONAKTIFKAN: Menonaktifkan dapat mengganggu keamanan, audio, atau hardware PC."
            rec, rec_label = "keep", "Wajib Aktif (Sistem)"
        elif activity["usage_level"] == "frequent" or is_important_service:
            safety = "caution"
            if is_important_service:
                safety_reason = "Layanan sinkronisasi cloud/VPN/jaringan yang umum dibutuhkan otomatis saat login."
            else:
                safety_reason = f"Aplikasi ini sering Anda pakai ({activity['usage_detail']})."
            impact_label = "Boleh dinonaktifkan jika ingin boot lebih cepat, namun Anda harus membukanya manual."
            rec, rec_label = "review_first", "Review (Sering Dipakai)"
        else:
            safety = "safe"
            safety_reason = (
                f"Startup opsional (launcher/updater/background app) dengan aktivitas {activity['usage_label'].lower()}."
            )
            impact_label = "Aman dinonaktifkan agar boot Windows & RAM lebih ringan; aplikasi tetap bisa dibuka manual kapan saja."
            rec, rec_label = ("prioritize_clean" if enabled else "safe_to_clean"), (
                "Kandidat Nonaktif Hemat Boot" if enabled else "Sudah Dinonaktifkan"
            )

        tier = SAFETY_TIERS[safety]
        return {
            "safety": safety,
            "safety_rank": tier["rank"],
            "safety_score": tier["score"],
            "safety_label": tier["label"],
            "safety_emoji": tier["badge_emoji"],
            "safety_reason": safety_reason,
            "impact_label": impact_label,
            "recommendation": rec,
            "recommendation_label": rec_label,
        }

    def scan_startup_items(self) -> Dict[str, Any]:
        start_time = time.time()
        self.telemetry.refresh()

        approved_cache: Dict[tuple, Dict[str, bool]] = {}
        for key in self.STARTUP_APPROVED_PATHS:
            approved_cache[key] = self._read_approved_map(*key)

        raw_entries: List[Dict[str, Any]] = []

        # 1. Registry Run & RunOnce entries
        for scope, hive, reg_path, kind, loc_label in self.STARTUP_REG_SOURCES:
            try:
                with winreg.OpenKey(hive, reg_path) as key:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                        except OSError:
                            break
                        cmd = str(val or "").strip()
                        if not name or not cmd:
                            continue
                        approved_map = approved_cache.get((scope, kind), {})
                        enabled = approved_map.get(name.lower(), True)
                        raw_entries.append({
                            "name": name,
                            "command": cmd,
                            "exe_path": self._extract_exe_path(cmd),
                            "scope": scope,
                            "kind": kind,
                            "location_label": loc_label,
                            "enabled": enabled,
                            "can_toggle": scope == "HKCU" and kind == "Run",
                        })
            except OSError:
                continue

        # 2. Startup Folders (User + Common)
        startup_folders = [
            ("HKCU", os.path.join(self.appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), "Startup Folder (User)"),
            ("HKLM", os.path.join(self.programdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), "Startup Folder (All Users)"),
        ]
        for scope, folder_path, loc_label in startup_folders:
            if not folder_path or not os.path.isdir(folder_path):
                continue
            approved_map = approved_cache.get((scope, "StartupFolder"), {})
            try:
                with os.scandir(folder_path) as it:
                    for e in it:
                        if e.name.lower() == "desktop.ini":
                            continue
                        if e.is_file(follow_symlinks=False):
                            enabled = approved_map.get(e.name.lower(), True)
                            raw_entries.append({
                                "name": e.name,
                                "command": e.path,
                                "exe_path": e.path,
                                "scope": scope,
                                "kind": "StartupFolder",
                                "location_label": loc_label,
                                "enabled": enabled,
                                "can_toggle": scope == "HKCU",
                            })
            except OSError:
                continue

        items: List[Dict[str, Any]] = []
        stats = {
            "total_items": 0,
            "enabled_count": 0,
            "disabled_count": 0,
            "hkcu_count": 0,
            "hklm_count": 0,
            "safe_disable_count": 0,
            "critical_count": 0,
        }

        for entry in raw_entries:
            exe_path = entry["exe_path"]
            exe_base = os.path.basename(exe_path).lower() if exe_path else ""
            exe_names = [exe_base] if exe_base and exe_base.endswith(".exe") and exe_base not in GENERIC_WRAPPER_EXES else []
            stem = os.path.splitext(entry["name"])[0]
            keywords = _extract_distinctive_tokens(f"{stem} {os.path.splitext(exe_base)[0]}")

            fallback_ts = 0.0
            if exe_path and os.path.exists(exe_path):
                try:
                    fallback_ts = os.path.getmtime(exe_path)
                except OSError:
                    pass

            activity = self.telemetry.query_app_activity(
                keywords=keywords,
                exe_names=exe_names,
                fallback_ts=fallback_ts,
            )
            cls_meta = self._classify_startup_item(
                name=entry["name"],
                command=entry["command"],
                exe_path=exe_path,
                enabled=entry["enabled"],
                activity=activity,
            )

            stats["total_items"] += 1
            if entry["enabled"]:
                stats["enabled_count"] += 1
            else:
                stats["disabled_count"] += 1
            if entry["scope"] == "HKCU":
                stats["hkcu_count"] += 1
            else:
                stats["hklm_count"] += 1
            if cls_meta["safety"] == "do_not_delete":
                stats["critical_count"] += 1
            elif cls_meta["safety"] == "safe" and entry["enabled"]:
                stats["safe_disable_count"] += 1

            # Block toggling critical Windows/hardware startup items directly for safety
            can_toggle = bool(entry["can_toggle"] and cls_meta["safety"] != "do_not_delete")

            items.append({
                "id": f"{entry['scope']}:{entry['kind']}:{entry['name']}",
                **entry,
                "can_toggle": can_toggle,
                **activity,
                **cls_meta,
            })

        # Enabled bloat/safe candidates first, then by safety_rank desc
        items.sort(
            key=lambda x: (
                1 if x["enabled"] else 0,
                x["safety_rank"],
                0 if x["usage_level"] in ("rare", "unused") else -1,
                x["name"].lower(),
            ),
            reverse=True,
        )

        return {
            "status": "success",
            "scan_duration_sec": round(time.time() - start_time, 2),
            "stats": stats,
            "items": items,
        }

    def toggle_hkcu_startup(self, entry_name: str, kind: str, enable: bool) -> Dict[str, Any]:
        """
        Non-destructively enable or disable a user-level (HKCU) startup entry via
        Windows StartupApproved registry binary flags (identical to Task Manager Startup tab).
        Never removes the Run value and never touches HKLM or critical system tasks.
        """
        if not entry_name or kind not in ("Run", "StartupFolder"):
            return {
                "status": "error",
                "message": "Hanya item startup HKCU (Run / StartupFolder) yang dapat diubah langsung.",
            }

        combined = entry_name.lower()
        # Verify entry exists in HKCU source and isn't critical
        found_cmd = ""
        if kind == "Run":
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                    val, _ = winreg.QueryValueEx(k, entry_name)
                    found_cmd = str(val or "")
            except OSError:
                return {"status": "error", "message": f"Item startup '{entry_name}' tidak ditemukan di HKCU Run."}
        else:
            folder = os.path.join(self.appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
            cand = os.path.join(folder, entry_name)
            if not os.path.isfile(cand):
                return {"status": "error", "message": f"File startup '{entry_name}' tidak ditemukan di Startup Folder."}
            found_cmd = cand

        if not enable and any(re.search(pat, f"{combined} {found_cmd.lower()}") for pat in STARTUP_CRITICAL_PATTERNS):
            return {
                "status": "error",
                "message": "Item ini dilindungi sebagai komponen sistem/keamanan penting dan tidak bisa dinonaktifkan dari sini.",
            }

        approved_path = self.STARTUP_APPROVED_PATHS[("HKCU", kind)][1]
        if enable:
            blob = b"\x02\x00\x00\x00" + (b"\x00" * 8)
        else:
            filetime = int((time.time() + 11644473600.0) * 10000000.0)
            blob = b"\x03\x00\x00\x00" + struct.pack("<Q", filetime)

        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER,
                approved_path,
                0,
                winreg.KEY_SET_VALUE,
            ) as reg_key:
                winreg.SetValueEx(reg_key, entry_name, 0, winreg.REG_BINARY, blob)
            return {
                "status": "success",
                "name": entry_name,
                "kind": kind,
                "enabled": bool(enable),
                "message": f"Startup '{entry_name}' berhasil {'diaktifkan' if enable else 'dinonaktifkan'}.",
            }
        except OSError as e:
            return {"status": "error", "message": f"Gagal mengubah status startup: {e}"}

    @staticmethod
    def open_windows_startup_settings() -> bool:
        """Open Windows Startup Apps Settings."""
        try:
            os.startfile("ms-settings:startupapps")
            return True
        except Exception:
            try:
                subprocess.Popen(["taskmgr.exe", "/0", "/startup"])
                return True
            except Exception:
                return False
