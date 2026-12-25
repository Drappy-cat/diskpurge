import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import app
from core.history import HistoryManager


class _DummySocket:
    def __init__(self, raw_req: bytes):
        self.rfile = io.BytesIO(raw_req)
        self.wfile = io.BytesIO()


def _invoke_handler(method: str, path: str, body=None):
    headers = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    data = b""
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers += f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
    headers += "\r\n"

    sock = _DummySocket(headers.encode("utf-8") + data)
    handler = app.CleanerHTTPHandler.__new__(app.CleanerHTTPHandler)
    handler.rfile = sock.rfile
    handler.wfile = sock.wfile
    handler.client_address = ("127.0.0.1", 12345)
    handler.server = None
    handler.close_connection = True
    handler.raw_requestline = handler.rfile.readline()
    handler.parse_request()

    with patch.object(handler, "log_message", lambda *args, **kwargs: None):
        if method == "GET":
            handler.do_GET()
        elif method == "POST":
            handler.do_POST()

    raw_resp = sock.wfile.getvalue().decode("utf-8", errors="replace")
    head, _, resp_body = raw_resp.partition("\r\n\r\n")
    status_code = int(head.splitlines()[0].split()[1])
    return status_code, resp_body


class TestHTTPAPI(unittest.TestCase):
    def test_ping_and_disk_endpoints(self):
        code, body = _invoke_handler("GET", "/api/ping")
        self.assertEqual(code, 200)
        payload = json.loads(body)
        self.assertEqual(payload["status"], "pong")
        self.assertEqual(payload["version"], "3.6.0")

        code, body = _invoke_handler("GET", "/api/disk")
        self.assertEqual(code, 200)
        disk_payload = json.loads(body)
        self.assertEqual(disk_payload["status"], "success")
        self.assertIn("free_gb", disk_payload["disk"])

    def test_static_serving_and_path_traversal_blocked(self):
        code, body = _invoke_handler("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("DiskPurge", body)

        code, _ = _invoke_handler("GET", "/../app.py")
        self.assertEqual(code, 404)

    def test_delete_items_validation_and_system_protection(self):
        code, body = _invoke_handler("POST", "/api/delete-items", {"paths": []})
        self.assertEqual(code, 400)

        code, body = _invoke_handler(
            "POST",
            "/api/delete-items",
            {"paths": [r"C:\Windows\System32"], "dry_run": False},
        )
        self.assertEqual(code, 200)
        res = json.loads(body)
        self.assertEqual(res["deleted_count"], 0)
        self.assertEqual(res["skipped_count"], 1)
        self.assertTrue(res["errors"])

    def test_delete_category_unknown_and_min_age_forwarding(self):
        code, body = _invoke_handler("POST", "/api/delete-category", {})
        self.assertEqual(code, 400)

        with patch.object(app.scanner, "delete_category", return_value={"status": "success", "min_age_days": 30}) as mocked:
            code, body = _invoke_handler(
                "POST",
                "/api/delete-category",
                {"category_id": "npm_cache", "dry_run": True, "min_age_days": 30},
            )
        self.assertEqual(code, 200)
        mocked.assert_called_once_with("npm_cache", dry_run=True, min_age_days=30, move_to_recycle=False)

    def test_delete_items_forwards_move_to_recycle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_hist = HistoryManager(history_file=os.path.join(tmpdir, "hist.json"))
            mock_ret = {
                "status": "success",
                "delete_mode": "recycle",
                "deleted_count": 1,
                "skipped_count": 0,
                "freed_bytes": 4096,
            }
            with patch("app.history_manager", tmp_hist), patch.object(
                app.scanner, "delete_items", return_value=mock_ret
            ) as mocked:
                code, body = _invoke_handler(
                    "POST",
                    "/api/delete-items",
                    {"paths": [r"C:\Temp\demo.tmp"], "dry_run": False, "move_to_recycle": True},
                )
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["delete_mode"], "recycle")
            mocked.assert_called_once_with([r"C:\Temp\demo.tmp"], dry_run=False, move_to_recycle=True)
            hist = tmp_hist.get_history()
            self.assertEqual(hist["total_entries"], 1)
            self.assertEqual(hist["entries"][0]["delete_mode"], "recycle")

    def test_scan_duplicates_endpoint(self):
        with patch("app.DuplicateScanner.scan_duplicates", return_value={"status": "success", "total_groups": 1}) as mocked:
            code, body = _invoke_handler("GET", "/api/scan-duplicates?min_mb=5")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["total_groups"], 1)
        mocked.assert_called_once_with(min_size_mb=5.0)

    def test_storage_inspect_endpoint_validation_and_success(self):
        code, _ = _invoke_handler("GET", "/api/storage-analyzer/inspect")
        self.assertEqual(code, 400)

        with patch("app.StorageAnalyzer.inspect_folder", return_value={"status": "success", "items": []}) as mocked:
            code, body = _invoke_handler("GET", r"/api/storage-analyzer/inspect?path=C:\ProgramData")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["status"], "success")
        mocked.assert_called_once_with(r"C:\ProgramData")

    def test_scan_large_forwards_safety_and_usage_filters(self):
        with patch.object(app.scanner, "scan_large_files", return_value={"items": [], "total_files": 0}) as mocked:
            code, _ = _invoke_handler(
                "GET",
                "/api/scan-large?min_large=250&filter_type=installer&safety=safe&usage=dormant",
            )
        self.assertEqual(code, 200)
        mocked.assert_called_once_with(
            min_size_mb=250,
            filter_type="installer",
            safety_filter="safe",
            usage_filter="dormant",
        )

    def test_startup_endpoints_and_toggle_forwarding(self):
        with patch.object(app.scanner.startup_analyzer, "scan_startup_items", return_value={"status": "success", "items": []}) as m_scan:
            code, body = _invoke_handler("GET", "/api/startup")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["status"], "success")
        m_scan.assert_called_once()

        with patch.object(app.scanner.startup_analyzer, "toggle_hkcu_startup", return_value={"status": "success", "enabled": False}) as m_tog:
            code, body = _invoke_handler("POST", "/api/startup/toggle", {"name": "Steam", "kind": "Run", "enable": False})
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(body)["enabled"])
        m_tog.assert_called_once_with("Steam", "Run", False)

    def test_shadow_copy_and_vhdx_api_endpoints(self):
        with patch("app.WindowsSystemOptimizer.scan_shadow_copies", return_value={"status": "success", "shadows_count": 2, "storages": []}):
            code, body = _invoke_handler("GET", "/api/system-tools/shadow-copies")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["shadows_count"], 2)

        with patch("app.WindowsSystemOptimizer.clean_oldest_shadow_copy", return_value={"status": "success", "drive": "C:"}) as m_shd:
            code, _ = _invoke_handler("POST", "/api/system-tools/shadow-copies/clean", {"drive": "C:"})
        self.assertEqual(code, 200)
        m_shd.assert_called_once_with(drive="C:")

        with patch("app.WindowsSystemOptimizer.scan_vhdx_stores", return_value={"status": "success", "total_items": 1, "items": []}):
            code, body = _invoke_handler("GET", "/api/system-tools/vhdx")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["total_items"], 1)

        with patch("app.WindowsSystemOptimizer.compact_vhdx", return_value={"status": "success", "freed_bytes": 1024}) as m_cmp, \
             patch("app.history_manager.record_event") as m_hist:
            code, _ = _invoke_handler("POST", "/api/system-tools/vhdx/compact", {"path": r"C:\Users\u\AppData\Local\Docker\ext4.vhdx"})
        self.assertEqual(code, 200)
        m_cmp.assert_called_once_with(r"C:\Users\u\AppData\Local\Docker\ext4.vhdx")
        m_hist.assert_called_once()

    def test_history_export_csv_and_json_endpoints(self):
        import os
        import tempfile
        from core.history import HistoryManager

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_hist = HistoryManager(history_file=os.path.join(tmpdir, "hist.json"))
            tmp_hist.record_event("clean_items", 2048, deleted_count=2, detail="Tes \"CSV\", Aman")
            with patch("app.history_manager", tmp_hist):
                code, csv_body = _invoke_handler("GET", "/api/history/export?format=csv")
                self.assertEqual(code, 200)
                self.assertIn("date,action,drive", csv_body)
                self.assertIn("clean_items", csv_body)

                code, json_body = _invoke_handler("GET", "/api/history/export?format=json")
                self.assertEqual(code, 200)
                parsed = json.loads(json_body)
                self.assertEqual(parsed["total_entries"], 1)

    def test_whitelist_endpoints_and_delete_min_age_forwarding(self):
        import os
        import tempfile
        from core.exclusions import WhitelistManager

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_wl = WhitelistManager(whitelist_file=os.path.join(tmpdir, "wl.json"))
            with patch("app.whitelist_manager", tmp_wl):
                code, body = _invoke_handler("POST", "/api/whitelist", {"path": r"D:\Keep\Shader", "reason": "Game"})
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["total"], 1)

                code, body = _invoke_handler("GET", "/api/whitelist")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["total"], 1)

                code, body = _invoke_handler("POST", "/api/whitelist/remove", {"path": r"D:\Keep\Shader"})
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["total"], 0)

        with patch("app.history_manager") as _, patch.object(
            app.scanner, "delete_items", return_value={"status": "success", "deleted_count": 0, "skipped_count": 1, "freed_bytes": 0}
        ) as m_del:
            code, _ = _invoke_handler("POST", "/api/delete-items", {
                "paths": [r"C:\Temp\recent.tmp"],
                "dry_run": False,
                "min_age_days": 14,
            })
        self.assertEqual(code, 200)
        m_del.assert_called_once_with([r"C:\Temp\recent.tmp"], dry_run=False, move_to_recycle=False, min_age_days=14)

    def test_multi_drive_and_system_optimizer_endpoints(self):
        with patch("app._start_async_scan", return_value={"status": "running", "job_id": 9, "progress_pct": 1}) as m_start:
            code, body = _invoke_handler("POST", "/api/scan/start", {
                "include_large": False,
                "drive": "D:",
                "include_hidden": False,
            })
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["job_id"], 9)
        m_start.assert_called_once_with(inc_large=False, min_large=100, drive="D:", include_hidden=False)

        with patch("app.DependencyScanner.scan_dependencies", return_value={"status": "success", "items": [], "total_bytes": 0}) as m_dep:
            code, body = _invoke_handler("GET", "/api/scan-dependencies?drive=D:")
        self.assertEqual(code, 200)
        m_dep.assert_called_once_with(drive="D:")

        with patch("app.WindowsSystemOptimizer.analyze_winsxs", return_value={"status": "requires_admin", "message": "Butuh admin"}):
            code, body = _invoke_handler("GET", "/api/system-tools/winsxs-analyze")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["status"], "requires_admin")

        with patch("app.WindowsSystemOptimizer.scan_duplicate_drivers", return_value={
            "status": "success", "removable_count": 1, "items": [{"published_name": "oem2.inf"}]
        }):
            code, body = _invoke_handler("GET", "/api/system-tools/drivers")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["removable_count"], 1)

        with patch("app.WindowsSystemOptimizer.clean_duplicate_drivers", return_value={
            "status": "success", "deleted_count": 1, "skipped_count": 0, "freed_bytes": 1024
        }) as m_clean, patch("app.history_manager.record_event") as m_hist:
            code, body = _invoke_handler("POST", "/api/system-tools/drivers/clean", {"published_names": ["oem2.inf"]})
        self.assertEqual(code, 200)
        m_clean.assert_called_once_with(published_names=["oem2.inf"])
        m_hist.assert_called_once()

    def test_drives_history_and_async_scan_endpoints(self):
        code, body = _invoke_handler("GET", "/api/drives")
        self.assertEqual(code, 200)
        drives_res = json.loads(body)
        self.assertEqual(drives_res["status"], "success")
        self.assertTrue(any(d["drive"] == "C:" for d in drives_res["drives"]))

        with patch("app.StorageAnalyzer.analyze_drive", return_value={"status": "success", "drive": "D:"}) as m_drv:
            code, body = _invoke_handler("GET", "/api/storage-analyzer?drive=D:")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["drive"], "D:")
        m_drv.assert_called_once_with("D:")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_hist = HistoryManager(history_file=os.path.join(tmpdir, "hist.json"))
            tmp_hist.record_event("clean_items", 2048, deleted_count=2, drive="C:")
            with patch("app.history_manager", tmp_hist):
                code, body = _invoke_handler("GET", "/api/history")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["total_entries"], 1)

                code, _ = _invoke_handler("POST", "/api/history/clear", {})
                self.assertEqual(code, 200)
                self.assertEqual(tmp_hist.get_history()["total_entries"], 0)

        with patch("app._start_async_scan", return_value={"status": "running", "job_id": 7, "progress_pct": 2}) as m_start:
            code, body = _invoke_handler("POST", "/api/scan/start", {"include_large": False})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["job_id"], 7)
        m_start.assert_called_once_with(inc_large=False, min_large=100)

        code, body = _invoke_handler("GET", "/api/scan/status")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["status"], "idle")


if __name__ == "__main__":
    unittest.main()
