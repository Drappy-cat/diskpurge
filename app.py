"""
Disk C: Cleaner & Junk Scanner - Web Application Server
Lightweight, fast, and 100% self-contained using Python's standard library.
"""

import os
import sys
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

from core.cleaner import (
    JunkScanner,
    SoftwareAnalyzer,
    StartupAnalyzer,
    DuplicateScanner,
    get_disk_c_info,
    get_recycle_bin_info,
    empty_recycle_bin,
    is_admin,
    restart_as_admin,
    WindowsSystemOptimizer,
    StorageAnalyzer,
    DependencyScanner,
)

scanner = JunkScanner()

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

        # API: Disk Status
        if path == "/api/disk":
            disk = get_disk_c_info()
            rb = get_recycle_bin_info()
            self.send_json({"status": "success", "disk": disk, "recycle_bin": rb, "is_admin": is_admin()}, is_head=is_head)
            return

        # API: Recycle Bin Info
        if path == "/api/recycle-bin":
            rb = get_recycle_bin_info()
            self.send_json({"status": "success", "recycle_bin": rb}, is_head=is_head)
            return

        # API: Full Scan
        if path == "/api/scan":
            inc_large = query.get("include_large", ["true"])[0].lower() == "true"
            try:
                min_large = int(query.get("min_large", ["100"])[0])
            except ValueError:
                min_large = 100

            result = scanner.scan_all(include_large_files=inc_large, min_large_mb=min_large)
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
            res = scanner.scan_large_files(
                min_size_mb=min_large,
                filter_type=filter_type,
                safety_filter=safety_filter,
                usage_filter=usage_filter,
            )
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
            res = DuplicateScanner(user_profile=scanner.user_profile).scan_duplicates(min_size_mb=min_mb)
            self.send_json(res, is_head=is_head)
            return

        # API: Project Dependencies (node_modules & .venv)
        if path == "/api/scan-dependencies":
            res = DependencyScanner.scan_dependencies()
            self.send_json(res, is_head=is_head)
            return

        # API: Storage Tree Analyzer
        if path == "/api/storage-analyzer":
            res = StorageAnalyzer.analyze_c_drive()
            self.send_json(res, is_head=is_head)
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

        # API: Health Check
        if path == "/api/ping":
            self.send_json({"status": "pong", "version": "3.5.0", "is_admin": is_admin()}, is_head=is_head)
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

        # API: Empty Recycle Bin
        if path == "/api/empty-recycle-bin":
            success = empty_recycle_bin("C:\\")
            rb = get_recycle_bin_info()
            disk = get_disk_c_info()
            self.send_json({
                "status": "success" if success else "failed",
                "message": "Tempat sampah (Recycle Bin) telah dikosongkan." if success else "Gagal mengosongkan recycle bin.",
                "recycle_bin": rb,
                "disk": disk
            })
            return

        # API: Delete Selected Items (supports permanent delete or safe Recycle Bin move)
        if path == "/api/delete-items":
            paths = payload.get("paths", [])
            dry_run = bool(payload.get("dry_run", False))
            move_to_recycle = bool(payload.get("move_to_recycle", False)) or (payload.get("delete_mode") == "recycle")
            if not paths:
                self.send_json({"status": "error", "message": "Daftar file kosong."}, status_code=400)
                return

            res = scanner.delete_items(paths, dry_run=dry_run, move_to_recycle=move_to_recycle)
            self.send_json(res)
            return

        # API: Delete entire Category (supports min_age_days & move_to_recycle)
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

            res = scanner.delete_category(
                category_id,
                dry_run=dry_run,
                min_age_days=min_age_days,
                move_to_recycle=move_to_recycle,
            )
            self.send_json(res)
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
            res = WindowsSystemOptimizer.run_dism_cleanup()
            self.send_json(res)
            return

        # API: System Tools - Launch Cleanmgr
        if path == "/api/system-tools/cleanmgr":
            opened = WindowsSystemOptimizer.launch_cleanmgr()
            self.send_json({"status": "success" if opened else "failed", "opened": opened})
            return

        # API: System Tools - Elevate to Admin
        if path == "/api/system-tools/elevate":
            elevated = restart_as_admin()
            self.send_json({"status": "success" if elevated else "failed", "elevated": elevated})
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
    if port is None:
        port = find_available_port(5231)

    ThreadingHTTPServer.allow_reuse_address = True
    server_address = ("127.0.0.1", port)
    httpd = ThreadingHTTPServer(server_address, CleanerHTTPHandler)
    url = f"http://127.0.0.1:{port}"

    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    admin_str = "[ADMINISTRATOR]" if is_admin() else "[STANDARD USER]"
    print("=" * 60)
    print(f"  [+] DISKPURGE C: - ADVANCED WINDOWS DISK OPTIMIZER {admin_str}")
    print("=" * 60)
    print(f"  Aplikasi aktif di : {url}")
    print(f"  Direktori Static   : {STATIC_DIR}")
    print("  Tekan Ctrl + C untuk mematikan aplikasi.")
    print("=" * 60)

    if auto_open_browser:
        def _open():
            time.sleep(1.0)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Mematikan server...")
        httpd.server_close()
        print("[INFO] Server telah dinonaktifkan.")

if __name__ == "__main__":
    auto_open = "--no-browser" not in sys.argv
    port_arg = None
    for arg in sys.argv[1:]:
        if arg.isdigit():
            port_arg = int(arg)
            break
    run_server(port=port_arg, auto_open_browser=auto_open)
