import io
import json
import unittest
from unittest.mock import patch

import app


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
        self.assertEqual(payload["version"], "3.5.0")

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
        with patch.object(app.scanner, "delete_items", return_value={"status": "success", "delete_mode": "recycle"}) as mocked:
            code, body = _invoke_handler(
                "POST",
                "/api/delete-items",
                {"paths": [r"C:\Temp\demo.tmp"], "dry_run": False, "move_to_recycle": True},
            )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["delete_mode"], "recycle")
        mocked.assert_called_once_with([r"C:\Temp\demo.tmp"], dry_run=False, move_to_recycle=True)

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


if __name__ == "__main__":
    unittest.main()
