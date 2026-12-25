"""
Disk C: Cleaner & Junk Scanner - Web Application Server
Lightweight, fast, and 100% self-contained using Python's standard library.
"""

import os
import sys
import csv
import io
import time
import json
import socket
import threading
import webbrowser
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
sys.path.insert(0, str(BASE_DIR))

from core.duplicates import DuplicateScanner
from core.history import HistoryManager
from core.exclusions import WhitelistManager
from core.cleaner import (
    JunkScanner,
    SoftwareAnalyzer,
    StartupAnalyzer,
    get_disk_info,
    get_disk_c_info,
    get_available_drives,
    get_recycle_bin_info,
    empty_recycle_bin,
    is_admin,
    restart_as_admin,
    WindowsSystemOptimizer,
    StorageAnalyzer,
    DependencyScanner,
)

whitelist_manager = WhitelistManager()
scanner = JunkScanner(whitelist=whitelist_manager)
history_manager = HistoryManager()

_scan_lock = threading.Lock()
_scan_job_state = {
    "job_id": 0,
    "status": "idle",  # idle | running | completed | error
    "progress_pct": 0,
    "scanned_count": 0,
    "total_targets": 0,
    "current_target": "",
    "found_bytes": 0,
    "found_formatted": "0 B",
    "found_files": 0,
    "result": None,
    "error": "",
    "started_at": 0.0,
}


def _get_scan_status_snapshot():
    with _scan_lock:
        return dict(_scan_job_state)


_active_server = None
_active_port = 5231


def _start_async_scan(
    inc_large: bool = False,
    min_large: int = 100,
    drive: str = "ALL",
    include_hidden: bool = True,
):
    with _scan_lock:
        if _scan_job_state["status"] == "running":
            snap = dict(_scan_job_state)
            snap["result"] = None
            return snap

        job_id = _scan_job_state["job_id"] + 1
        _scan_job_state.update({
            "job_id": job_id,
            "status": "running",
            "progress_pct": 2,
            "scanned_count": 0,
            "total_targets": 0,
            "current_target": "Memulai pemindaian...",
            "found_bytes": 0,
            "found_formatted": "0 B",
            "found_files": 0,
            "result": None,
            "error": "",
            "started_at": time.time(),
        })
        snap = dict(_scan_job_state)

    def _worker():
        def _on_progress(done: int, total: int, label: str, bytes_so_far: int, files_so_far: int):
            pct = int(round((done / total) * 100)) if total > 0 else 5
            with _scan_lock:
                if _scan_job_state["job_id"] != job_id:
                    return
                _scan_job_state["scanned_count"] = done
                _scan_job_state["total_targets"] = total
                _scan_job_state["progress_pct"] = max(2, min(99 if done < total else 100, pct))
                _scan_job_state["current_target"] = label
                _scan_job_state["found_bytes"] = bytes_so_far
                _scan_job_state["found_formatted"] = JunkScanner.format_size(bytes_so_far)
                _scan_job_state["found_files"] = files_so_far

        try:
            res = scanner.scan_all(
                include_large_files=inc_large,
                min_large_mb=min_large,
                progress_callback=_on_progress,
                drive=drive,
                include_hidden=include_hidden,
            )
            with _scan_lock:
                if _scan_job_state["job_id"] == job_id:
                    _scan_job_state["status"] = "completed"
                    _scan_job_state["progress_pct"] = 100
                    _scan_job_state["current_target"] = "Selesai"
                    _scan_job_state["found_bytes"] = res.get("total_junk_bytes", 0)
                    _scan_job_state["found_formatted"] = res.get("total_junk_formatted", "0 B")
                    _scan_job_state["found_files"] = res.get("total_junk_files", 0)
                    _scan_job_state["result"] = res
        except Exception as exc:
            with _scan_lock:
                if _scan_job_state["job_id"] == job_id:
                    _scan_job_state["status"] = "error"
                    _scan_job_state["error"] = str(exc)

    threading.Thread(target=_worker, daemon=True).start()
    return snap

class CleanerHTTPHandler(BaseHTTPRequestHandler):
    def send_json(self, data, status_code=200, is_head=False):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS, HEAD")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        if not is_head:
            self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS, HEAD")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_HEAD(self):
        self._handle_get(is_head=True)

    def do_GET(self):
        self._handle_get(is_head=False)

    def _handle_get(self, is_head=False):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        # API: Available Fixed Drives
        if path == "/api/drives":
            self.send_json({"status": "success", "drives": get_available_drives()}, is_head=is_head)
            return

        # API: Disk Status (supports ?drive=C: / D: etc.)
        if path == "/api/disk":
            drive_q = query.get("drive", ["C:"])[0]
            disk = get_disk_info(drive_q)
            rb = get_recycle_bin_info(drive_q)
            self.send_json({
                "status": "success",
                "disk": disk,
                "recycle_bin": rb,
                "drives": get_available_drives(),
                "is_admin": is_admin()
            }, is_head=is_head)
            return

        # API: Recycle Bin Info
        if path == "/api/recycle-bin":
            drive_q = query.get("drive", ["C:"])[0]
            rb = get_recycle_bin_info(drive_q)
            self.send_json({"status": "success", "recycle_bin": rb}, is_head=is_head)
            return

        # API: Async Scan Status Polling
        if path == "/api/scan/status":
            self.send_json({"status": "success", **_get_scan_status_snapshot()}, is_head=is_head)
            return

        # API: Full Scan
        if path == "/api/scan":
            inc_large = query.get("include_large", ["true"])[0].lower() == "true"
            try:
                min_large = int(query.get("min_large", ["100"])[0])
            except ValueError:
                min_large = 100
            drive_q = query.get("drive", ["ALL"])[0]
            inc_hidden = query.get("include_hidden", ["true"])[0].lower() == "true"

            result = scanner.scan_all(
                include_large_files=inc_large,
                min_large_mb=min_large,
                drive=drive_q,
                include_hidden=inc_hidden,
            )
            self.send_json(result, is_head=is_head)
            return

        # API: Large files scan only
        if path == "/api/scan-large":
            try:
                min_large = int(query.get("min_large", ["100"])[0])
            except ValueError:
                min_large = 100
            filter_type = query.get("filter_type", ["all"])[0]
            safety_filter = query.get("safety", ["all"])[0]
            usage_filter = query.get("usage", ["all"])[0]
            kwargs = {
                "min_size_mb": min_large,
                "filter_type": filter_type,
                "safety_filter": safety_filter,
                "usage_filter": usage_filter,
            }
            if "drive" in query:
                kwargs["drive"] = query["drive"][0]
            if "include_hidden" in query:
                kwargs["include_hidden"] = query["include_hidden"][0].lower() == "true"
            res = scanner.scan_large_files(**kwargs)
            self.send_json({"status": "success", "result": res}, is_head=is_head)
            return

        # API: Installed Software & Usage Telemetry Analysis
        if path == "/api/software":
            res = scanner.software_analyzer.scan_installed_software()
            self.send_json(res, is_head=is_head)
            return

        # API: Startup Bloat & Telemetry Analysis
        if path == "/api/startup":
            res = scanner.startup_analyzer.scan_startup_items()
            self.send_json(res, is_head=is_head)
            return

        # API: Duplicate File Finder (3-stage SHA-256)
        if path == "/api/scan-duplicates":
            try:
                min_mb = float(query.get("min_mb", ["1"])[0])
            except ValueError:
                min_mb = 1.0
            kwargs = {"min_size_mb": min_mb}
            if "drive" in query:
                kwargs["drive"] = query["drive"][0]
            if "include_hidden" in query:
                kwargs["include_hidden"] = query["include_hidden"][0].lower() == "true"
            res = DuplicateScanner(user_profile=scanner.user_profile).scan_duplicates(**kwargs)
            self.send_json(res, is_head=is_head)
            return

        # API: Project Dependencies (node_modules & .venv across drives)
        if path == "/api/scan-dependencies":
            if "drive" in query:
                res = DependencyScanner.scan_dependencies(drive=query["drive"][0])
            else:
                res = DependencyScanner.scan_dependencies()
            self.send_json(res, is_head=is_head)
            return

        # API: Storage Tree Analyzer (supports multi-drive ?drive=D:)
        if path == "/api/storage-analyzer":
            drive_q = query.get("drive", ["C:"])[0]
            res = StorageAnalyzer.analyze_drive(drive_q) if drive_q else StorageAnalyzer.analyze_c_drive()
            self.send_json(res, is_head=is_head)
            return

        # API: Cleaning History Export (CSV or JSON)
        if path == "/api/history/export":
            fmt = str(query.get("format", ["json"])[0]).lower()
            hist = history_manager.get_history(limit=200)
            entries = hist.get("entries", [])
            if fmt == "csv":
                buf = io.StringIO()
                cols = [
                    "date", "action", "drive", "delete_mode", "deleted_count",
                    "skipped_count", "freed_bytes", "freed_formatted",
                    "free_before_gb", "free_after_gb", "detail",
                ]
                writer = csv.DictWriter(buf, fieldnames=cols)
                writer.writeheader()
                for row in entries:
                    writer.writerow({k: row.get(k, "") for k in cols})
                raw_bytes = buf.getvalue().encode("utf-8-sig")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="diskpurge-history.csv"')
                self.send_header("Content-Length", str(len(raw_bytes)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(raw_bytes)
                return

            raw_bytes = json.dumps(hist, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="diskpurge-history.json"')
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            if not is_head:
                self.wfile.write(raw_bytes)
            return

        # API: Cleaning History Log
        if path == "/api/history":
            try:
                limit = int(query.get("limit", ["100"])[0])
            except ValueError:
                limit = 100
            self.send_json(history_manager.get_history(limit=limit), is_head=is_head)
            return

        # API: Whitelist Exclusions List
        if path == "/api/whitelist":
            self.send_json(whitelist_manager.get_all(), is_head=is_head)
            return

        # API: Interactive Drill-Down Folder Inspector
        if path == "/api/storage-analyzer/inspect":
            target_path = query.get("path", [""])[0]
            if not target_path:
                self.send_json({"status": "error", "message": "Parameter path harus diisi."}, status_code=400, is_head=is_head)
                return
            res = StorageAnalyzer.inspect_folder(target_path)
            status_code = 200 if res.get("status") == "success" else 400
            self.send_json(res, status_code=status_code, is_head=is_head)
            return

        # API: System Tools Status
        if path == "/api/system-tools/status":
            res = WindowsSystemOptimizer.get_summary()
            self.send_json({"status": "success", "summary": res}, is_head=is_head)
            return

        # API: WinSxS DISM Component Store Analysis
        if path == "/api/system-tools/winsxs-analyze":
            res = WindowsSystemOptimizer.analyze_winsxs()
            self.send_json(res, is_head=is_head)
            return

        # API: DriverStore Duplicate Drivers Scan
        if path == "/api/system-tools/drivers":
            res = WindowsSystemOptimizer.scan_duplicate_drivers()
            self.send_json(res, is_head=is_head)
            return

        # API: Volume Shadow Copy Storage Inspector
        if path == "/api/system-tools/shadow-copies":
            res = WindowsSystemOptimizer.scan_shadow_copies()
            self.send_json(res, is_head=is_head)
            return

        # API: WSL2 & Docker Desktop VHDX Inspector
        if path == "/api/system-tools/vhdx":
            res = WindowsSystemOptimizer.scan_vhdx_stores()
            self.send_json(res, is_head=is_head)
            return

        # API: Health Check
        if path == "/api/ping":
            self.send_json({"status": "pong", "version": "3.6.0", "is_admin": is_admin()}, is_head=is_head)
            return

        if path == "/favicon.ico" and not (STATIC_DIR / "favicon.ico").is_file():
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        # Static files serving
        if path == "/" or path == "":
            file_name = "index.html"
        else:
            file_name = path.lstrip("/")

        target_file = STATIC_DIR / file_name

        try:
            resolved_target = target_file.resolve()
            resolved_static = STATIC_DIR.resolve()
            is_inside_static = resolved_target.is_relative_to(resolved_static)
        except Exception:
            is_inside_static = False

        if target_file.is_file() and is_inside_static:
            content_type = "text/plain"
            if file_name.endswith(".html"):
                content_type = "text/html; charset=utf-8"
            elif file_name.endswith(".css"):
                content_type = "text/css; charset=utf-8"
            elif file_name.endswith(".js"):
                content_type = "application/javascript; charset=utf-8"
            elif file_name.endswith(".svg"):
                content_type = "image/svg+xml"
            elif file_name.endswith(".png"):
                content_type = "image/png"
            elif file_name.endswith(".ico"):
                content_type = "image/x-icon"

            with open(target_file, "rb") as f:
                content = f.read()

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.end_headers()
            if not is_head:
                self.wfile.write(content)
        else:
            self.send_error(404, "File Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Read JSON body
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else b"{}"
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            payload = {}

        # API: Start Async Background Scan (with real-time progress tracking)
        if path == "/api/scan/start":
            inc_large = bool(payload.get("include_large", False))
            try:
                min_large = int(payload.get("min_large", 100) or 100)
            except (TypeError, ValueError):
                min_large = 100
            kwargs = {"inc_large": inc_large, "min_large": min_large}
            if "drive" in payload:
                kwargs["drive"] = str(payload["drive"] or "ALL")
            if "include_hidden" in payload:
                kwargs["include_hidden"] = bool(payload["include_hidden"])
            snap = _start_async_scan(**kwargs)
            self.send_json({"status": "started", **snap})
            return

        # API: Empty Recycle Bin (supports multi-drive & records cleaning history)
        if path == "/api/empty-recycle-bin":
            drive_p = str(payload.get("drive", "C:") or "C:")
            rb_before = get_recycle_bin_info(drive_p)
            disk_before = get_disk_info(drive_p)
            success = empty_recycle_bin(drive_p)
            rb = get_recycle_bin_info(drive_p)
            disk = get_disk_info(drive_p)
            if success and rb_before.get("size_bytes", 0) > 0:
                history_manager.record_event(
                    action="empty_recycle_bin",
                    freed_bytes=rb_before.get("size_bytes", 0),
                    deleted_count=rb_before.get("items", 0),
                    skipped_count=0,
                    delete_mode="permanent",
                    drive=disk.get("drive", drive_p),
                    detail=f"Kosongkan Recycle Bin {disk.get('drive', 'C:')}",
                    free_before_gb=disk_before.get("free_gb", 0.0),
                    free_after_gb=disk.get("free_gb", 0.0),
                )
            self.send_json({
                "status": "success" if success else "failed",
                "message": "Tempat sampah (Recycle Bin) telah dikosongkan." if success else "Gagal mengosongkan recycle bin.",
                "recycle_bin": rb,
                "disk": disk
            })
            return

        # API: Delete Selected Items (supports permanent delete or safe Recycle Bin move + min_age_days + history)
        if path == "/api/delete-items":
            paths = payload.get("paths", [])
            dry_run = bool(payload.get("dry_run", False))
            move_to_recycle = bool(payload.get("move_to_recycle", False)) or (payload.get("delete_mode") == "recycle")
            try:
                min_age_days = int(payload.get("min_age_days", 0) or 0)
            except (TypeError, ValueError):
                min_age_days = 0
            if not paths:
                self.send_json({"status": "error", "message": "Daftar file kosong."}, status_code=400)
                return

            first_drive = "C:"
            if isinstance(paths[0], str) and len(paths[0]) >= 2 and paths[0][1] == ":":
                first_drive = f"{paths[0][0].upper()}:"
            disk_before = get_disk_info(first_drive) if not dry_run else {}
            del_kwargs = {"dry_run": dry_run, "move_to_recycle": move_to_recycle}
            if min_age_days > 0:
                del_kwargs["min_age_days"] = min_age_days
            res = scanner.delete_items(paths, **del_kwargs)
            if not dry_run and res.get("status") == "success" and res.get("deleted_count", 0) > 0:
                disk_after = res.get("new_disk_info") if first_drive == "C:" else get_disk_info(first_drive)
                history_manager.record_event(
                    action="clean_items",
                    freed_bytes=res.get("freed_bytes", 0),
                    deleted_count=res.get("deleted_count", 0),
                    skipped_count=res.get("skipped_count", 0),
                    delete_mode=("recycle" if move_to_recycle else "permanent"),
                    drive=first_drive,
                    detail=f"Hapus {res.get('deleted_count', 0)} item terpilih",
                    free_before_gb=disk_before.get("free_gb", 0.0),
                    free_after_gb=(disk_after or {}).get("free_gb", 0.0),
                )
            self.send_json(res)
            return

        # API: Delete entire Category (supports min_age_days & move_to_recycle + history)
        if path == "/api/delete-category":
            category_id = payload.get("category_id", "")
            dry_run = bool(payload.get("dry_run", False))
            move_to_recycle = bool(payload.get("move_to_recycle", False)) or (payload.get("delete_mode") == "recycle")
            try:
                min_age_days = int(payload.get("min_age_days", 0) or 0)
            except (TypeError, ValueError):
                min_age_days = 0
            if not category_id:
                self.send_json({"status": "error", "message": "Category ID harus ditentukan."}, status_code=400)
                return

            disk_before = get_disk_info("C:") if not dry_run else {}
            res = scanner.delete_category(
                category_id,
                dry_run=dry_run,
                min_age_days=min_age_days,
                move_to_recycle=move_to_recycle,
            )
            if not dry_run and res.get("status") == "success" and res.get("deleted_count", 0) > 0:
                disk_after = res.get("new_disk_info") or {}
                age_txt = f" (>{min_age_days}hr)" if min_age_days > 0 else ""
                history_manager.record_event(
                    action="clean_category",
                    freed_bytes=res.get("freed_bytes", 0),
                    deleted_count=res.get("deleted_count", 0),
                    skipped_count=res.get("skipped_count", 0),
                    delete_mode=("recycle" if move_to_recycle else "permanent"),
                    drive="C:",
                    detail=f"Bersihkan kategori {category_id}{age_txt}",
                    free_before_gb=disk_before.get("free_gb", 0.0),
                    free_after_gb=disk_after.get("free_gb", 0.0),
                )
            self.send_json(res)
            return

        # API: Clear Cleaning History Log
        if path == "/api/history/clear":
            self.send_json(history_manager.clear_history())
            return

        # API: Whitelist Exclusions Management
        if path == "/api/whitelist":
            target_path = str(payload.get("path", "") or "").strip()
            reason = str(payload.get("reason", "") or "").strip()
            res = whitelist_manager.add_path(target_path, reason=reason)
            self.send_json(res, status_code=(200 if res.get("status") == "success" else 400))
            return

        if path == "/api/whitelist/remove":
            target_path = str(payload.get("path", "") or "").strip()
            res = whitelist_manager.remove_path(target_path)
            self.send_json(res, status_code=(200 if res.get("status") == "success" else 400))
            return

        if path == "/api/whitelist/clear":
            self.send_json(whitelist_manager.clear_all())
            return

        # API: Open Windows Apps & Features Settings for safe official software uninstall
        if path == "/api/software/open-apps-settings":
            opened = SoftwareAnalyzer.open_windows_apps_settings()
            self.send_json({"status": "success" if opened else "failed", "opened": opened})
            return

        # API: Startup Apps - Toggle HKCU StartupApproved state or open Windows Startup settings
        if path == "/api/startup/toggle":
            entry_name = str(payload.get("name", "") or "").strip()
            kind = str(payload.get("kind", "") or "").strip()
            enable = bool(payload.get("enable", False))
            res = scanner.startup_analyzer.toggle_hkcu_startup(entry_name, kind, enable)
            status_code = 200 if res.get("status") == "success" else 400
            self.send_json(res, status_code=status_code)
            return

        if path == "/api/startup/open-settings":
            opened = StartupAnalyzer.open_windows_startup_settings()
            self.send_json({"status": "success" if opened else "failed", "opened": opened})
            return

        # API: Open In Explorer
        if path == "/api/open-folder":
            item_path = payload.get("path", "")
            if not item_path:
                self.send_json({"status": "error", "message": "Path tidak boleh kosong."}, status_code=400)
                return

            opened = scanner.open_in_explorer(item_path)
            self.send_json({"status": "success" if opened else "failed", "opened": opened, "path": item_path})
            return

        # API: System Tools - Configure Hibernation
        if path == "/api/system-tools/hibernation":
            mode = payload.get("mode", "off")
            res = WindowsSystemOptimizer.set_hibernation(mode)
            self.send_json(res)
            return

        # API: System Tools - DISM WinSxS Cleanup
        if path == "/api/system-tools/dism":
            restore_health = bool(payload.get("restore_health", False))
            disk_before = get_disk_info("C:")
            res = WindowsSystemOptimizer.run_dism_cleanup(restore_health=restore_health)
            if res.get("status") == "success":
                disk_after = res.get("new_disk_info") or get_disk_info("C:")
                delta = max(0, int((disk_after.get("free_bytes", 0) or 0) - (disk_before.get("free_bytes", 0) or 0)))
                if delta > 0:
                    history_manager.record_event(
                        action="dism_cleanup",
                        freed_bytes=delta,
                        deleted_count=1,
                        delete_mode="permanent",
                        drive="C:",
                        detail="Pembersihan WinSxS Component Store (DISM)",
                        free_before_gb=disk_before.get("free_gb", 0.0),
                        free_after_gb=disk_after.get("free_gb", 0.0),
                    )
            self.send_json(res)
            return

        # API: System Tools - Clean Duplicate Inactive DriverStore Packages (pnputil)
        if path == "/api/system-tools/drivers/clean":
            pubs = payload.get("published_names")
            disk_before = get_disk_info("C:")
            res = WindowsSystemOptimizer.clean_duplicate_drivers(published_names=pubs)
            if res.get("status") == "success" and res.get("deleted_count", 0) > 0:
                disk_after = res.get("new_disk_info") or get_disk_info("C:")
                history_manager.record_event(
                    action="clean_drivers",
                    freed_bytes=res.get("freed_bytes", 0),
                    deleted_count=res.get("deleted_count", 0),
                    skipped_count=res.get("skipped_count", 0),
                    delete_mode="permanent",
                    drive="C:",
                    detail=f"Hapus {res.get('deleted_count', 0)} driver duplikat lama (pnputil)",
                    free_before_gb=disk_before.get("free_gb", 0.0),
                    free_after_gb=disk_after.get("free_gb", 0.0),
                )
            self.send_json(res)
            return

        # API: System Tools - Launch Cleanmgr
        if path == "/api/system-tools/cleanmgr":
            drv = str(payload.get("drive", "C:") or "C:")
            opened = WindowsSystemOptimizer.launch_cleanmgr(drv)
            self.send_json({"status": "success" if opened else "failed", "opened": opened})
            return

        # API: System Tools - Clean Oldest Volume Shadow Copy
        if path == "/api/system-tools/shadow-copies/clean":
            drv = str(payload.get("drive", "C:") or "C:").strip().upper()[:2]
            disk_before = get_disk_info(drv)
            res = WindowsSystemOptimizer.clean_oldest_shadow_copy(drive=drv)
            if res.get("status") == "success":
                disk_after = res.get("new_disk_info") or get_disk_info(drv)
                delta = max(0, int((disk_after.get("free_bytes", 0) or 0) - (disk_before.get("free_bytes", 0) or 0)))
                if delta > 0:
                    history_manager.record_event(
                        action="clean_shadow_copy",
                        freed_bytes=delta,
                        deleted_count=1,
                        delete_mode="permanent",
                        drive=drv,
                        detail=f"Hapus 1 Shadow Copy terlama di {drv}",
                        free_before_gb=disk_before.get("free_gb", 0.0),
                        free_after_gb=disk_after.get("free_gb", 0.0),
                    )
            self.send_json(res)
            return

        # API: System Tools - Compact WSL2 / Docker VHDX
        if path == "/api/system-tools/vhdx/compact":
            vhdx_path = str(payload.get("path", "") or "").strip()
            drv = f"{vhdx_path[0].upper()}:" if len(vhdx_path) >= 2 and vhdx_path[1] == ":" else "C:"
            disk_before = get_disk_info(drv)
            res = WindowsSystemOptimizer.compact_vhdx(vhdx_path)
            if res.get("status") == "success" and res.get("freed_bytes", 0) > 0:
                disk_after = res.get("new_disk_info") or get_disk_info(drv)
                history_manager.record_event(
                    action="compact_vhdx",
                    freed_bytes=res.get("freed_bytes", 0),
                    deleted_count=1,
                    delete_mode="permanent",
                    drive=drv,
                    detail=f"Kompresi disk virtual {os.path.basename(vhdx_path)}",
                    free_before_gb=disk_before.get("free_gb", 0.0),
                    free_after_gb=disk_after.get("free_gb", 0.0),
                )
            self.send_json(res)
            return

        # API: System Tools - Elevate to Admin (hands off port cleanly to elevated instance)
        if path == "/api/system-tools/elevate":
            elevated = restart_as_admin(port=_active_port, no_browser=True)
            self.send_json({
                "status": "success" if elevated else "failed",
                "elevated": elevated,
                "reloading": bool(elevated and _active_server is not None),
            })
            if elevated and _active_server is not None:
                srv = _active_server
                def _shutdown_old():
                    time.sleep(0.35)
                    try:
                        srv.shutdown()
                    except Exception:
                        pass
                threading.Thread(target=_shutdown_old, daemon=True).start()
            return

        self.send_error(404, "Endpoint Not Found")

    def log_message(self, format, *args):
        try:
            sys.stdout.write(f"[{self.log_date_time_string()}] {format % args}\n")
            sys.stdout.flush()
        except Exception:
            pass

def find_available_port(start_port=5231, max_tries=20):
    for port in range(start_port, start_port + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return start_port

def run_server(port=None, auto_open_browser=True):
    global _active_server, _active_port
    if port is None:
        port = find_available_port(5231)

    ThreadingHTTPServer.allow_reuse_address = True
    server_address = ("127.0.0.1", port)
    httpd = ThreadingHTTPServer(server_address, CleanerHTTPHandler)
    _active_server = httpd
    _active_port = port
    url = f"http://127.0.0.1:{port}"

    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    admin_str = "ADMINISTRATOR" if is_admin() else "STANDARD USER"
    print(f"DiskPurge Server ({admin_str}) aktif di: {url}")
    print(f"Direktori static: {STATIC_DIR}")
    print("Tekan Ctrl + C untuk menghentikan server.")

    if auto_open_browser:
        def _open():
            time.sleep(0.9)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nMematikan server...")
    finally:
        httpd.server_close()
        _active_server = None

if __name__ == "__main__":
    no_elevate = "--no-elevate" in sys.argv
    auto_open = "--no-browser" not in sys.argv
    port_arg = None
    for arg in sys.argv[1:]:
        if arg.isdigit():
            port_arg = int(arg)
            break

    if not no_elevate and auto_open and not is_admin():
        if restart_as_admin(port=port_arg, no_browser=False, extra_args=sys.argv[1:]):
            sys.exit(0)

    run_server(port=port_arg, auto_open_browser=auto_open)
