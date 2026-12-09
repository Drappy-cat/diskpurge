import os
import tempfile
import time
import unittest
from unittest.mock import patch

from core.analyzer import UsageTelemetryEngine
from core.cleaner import JunkScanner, StorageAnalyzer, get_disk_info, get_available_drives


class TestJunkScannerSafetyAndCleaning(unittest.TestCase):
    def setUp(self):
        with patch.object(UsageTelemetryEngine, "refresh", return_value=None):
            self.scanner = JunkScanner()
        self.scanner.telemetry._cache_ts = time.time() + 9999

    def test_protected_system_paths_strictly_blocked(self):
        blocked = [
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Windows\System32\kernel32.dll",
            r"C:\Windows\SysWOW64",
            r"C:\Windows\WinSxS",
            r"C:\Windows\Installer",
            r"C:\Program Files",
            r"C:\Program Files\Git",
            r"C:\Program Files (x86)",
            r"C:\Users",
            r"C:",
            self.scanner.local_appdata,
            self.scanner.appdata,
            self.scanner.user_profile,
        ]
        for path in blocked:
            allowed, reason = self.scanner._is_path_allowed_for_deletion(os.path.normpath(path).lower())
            self.assertFalse(allowed, f"Path should be blocked: {path}")
            self.assertTrue(reason)

    def test_explicit_safe_windows_cache_subtrees_allowed(self):
        allowed_paths = [
            r"C:\Windows\Temp\old_setup.tmp",
            r"C:\Windows\SoftwareDistribution\Download\update.cab",
            r"C:\Windows\Logs\CBS\CBS.persist.log",
            r"C:\Windows\Minidump\010126.dmp",
            r"C:\Program Files (x86)\Steam\steamapps\shadercache\12345",
        ]
        for path in allowed_paths:
            allowed, _ = self.scanner._is_path_allowed_for_deletion(os.path.normpath(path).lower())
            self.assertTrue(allowed, f"Safe cache subtree should be allowed: {path}")

    def test_delete_items_dry_run_and_real_temp_cleanup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f1 = os.path.join(tmpdir, "cache1.tmp")
            f2 = os.path.join(tmpdir, "cache2.log")
            with open(f1, "wb") as fp:
                fp.write(b"a" * 2048)
            with open(f2, "wb") as fp:
                fp.write(b"b" * 1024)

            # Dry run keeps files intact
            dry = self.scanner.delete_items([f1, f2, r"C:\Windows\System32"], dry_run=True)
            self.assertEqual(dry["deleted_count"], 2)
            self.assertEqual(dry["skipped_count"], 1)
            self.assertEqual(dry["freed_bytes"], 3072)
            self.assertTrue(os.path.exists(f1))
            self.assertTrue(os.path.exists(f2))

            # Actual run removes safe temp files but skips protected System32
            real = self.scanner.delete_items([f1, f2, r"C:\Windows\System32"], dry_run=False)
            self.assertEqual(real["deleted_count"], 2)
            self.assertEqual(real["skipped_count"], 1)
            self.assertFalse(os.path.exists(f1))
            self.assertFalse(os.path.exists(f2))

    def test_fast_scan_category_keeps_top_largest_and_tracks_dormant(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            now = time.time()
            # Create 5 files of sizes 100..500 bytes, keep top 2
            for i in range(1, 6):
                p = os.path.join(tmpdir, f"item_{i}.tmp")
                with open(p, "wb") as fp:
                    fp.write(b"x" * (i * 100))
                # Make files 1..3 old (>45 days) and files 4..5 recent
                ts = now - (45 * 86400) if i <= 3 else now - 86400
                os.utime(p, (ts, ts))

            target_info = {
                "name": "Temp Test",
                "category": "temp",
                "safety": "very_safe",
                "description": "Test",
                "paths": [tmpdir],
                "max_depth": 2,
            }
            res = self.scanner.fast_scan_category("test_temp", target_info, max_items=2)
            self.assertEqual(res["total_files"], 5)
            self.assertEqual(res["total_bytes"], 1500)
            self.assertEqual(res["dormant_files"], 3)
            self.assertEqual(res["dormant_bytes"], 600)
            self.assertTrue(res["truncated"])
            # Top 2 largest must be item_5 (500B) and item_4 (400B)
            self.assertEqual([it["size_bytes"] for it in res["items"]], [500, 400])

    def test_delete_category_respects_min_age_days_and_file_filter(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            now = time.time()
            old_thumb = os.path.join(tmpdir, "thumbcache_32.db")
            new_thumb = os.path.join(tmpdir, "thumbcache_96.db")
            unrelated = os.path.join(tmpdir, "important_explorer.dat")

            for p, age in ((old_thumb, 45), (new_thumb, 2), (unrelated, 60)):
                with open(p, "wb") as fp:
                    fp.write(b"z" * 512)
                ts = now - age * 86400
                os.utime(p, (ts, ts))

            fake_targets = {
                "thumb_test": {
                    "name": "Thumbs",
                    "category": "temp",
                    "safety": "very_safe",
                    "paths": [tmpdir],
                    "file_filter": lambda n: n.startswith("thumbcache_"),
                    "max_depth": 2,
                }
            }

            with patch.object(self.scanner, "get_scan_targets", return_value=fake_targets):
                res = self.scanner.delete_category("thumb_test", dry_run=False, min_age_days=30)

            self.assertEqual(res["deleted_count"], 1)
            self.assertEqual(res["freed_bytes"], 512)
            self.assertFalse(os.path.exists(old_thumb))
            self.assertTrue(os.path.exists(new_thumb))
            self.assertTrue(os.path.exists(unrelated))

    def test_format_size(self):
        self.assertEqual(JunkScanner.format_size(500), "500 B")
        self.assertEqual(JunkScanner.format_size(2048), "2.0 KB")
        self.assertEqual(JunkScanner.format_size(5 * 1024 * 1024), "5.0 MB")
        self.assertEqual(JunkScanner.format_size(2 * 1024 * 1024 * 1024), "2.00 GB")

    def test_delete_items_move_to_recycle_uses_shell_and_blocks_system_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f1 = os.path.join(tmpdir, "doc_old.zip")
            with open(f1, "wb") as fp:
                fp.write(b"r" * 4096)

            with patch("core.cleaner.send_to_recycle_bin", return_value=(True, "")) as mock_recycle:
                res = self.scanner.delete_items([f1, r"C:\Windows\System32"], dry_run=False, move_to_recycle=True)

            mock_recycle.assert_called_once_with(f1)
            self.assertEqual(res["delete_mode"], "recycle")
            self.assertEqual(res["deleted_count"], 1)
            self.assertEqual(res["skipped_count"], 1)
            self.assertEqual(res["freed_bytes"], 4096)
            self.assertIn("new_recycle_bin", res)

    def test_discover_browser_cache_paths_finds_multi_profiles(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for prof in ("Default", "Profile 1", "Profile 2", "Crashpad"):
                os.makedirs(os.path.join(tmpdir, prof))

            found = JunkScanner._discover_browser_cache_paths(tmpdir, include_service_worker=False)
            joined = "|".join(found)
            self.assertIn("Default", joined)
            self.assertIn("Profile 1", joined)
            self.assertIn("Profile 2", joined)
            self.assertNotIn("Crashpad", joined)

    def test_storage_analyzer_inspect_folder_and_subfolder_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sub_a = os.path.join(tmpdir, "cache")
            sub_b = os.path.join(tmpdir, "Documents")
            os.makedirs(sub_a)
            os.makedirs(sub_b)
            with open(os.path.join(sub_a, "blob.bin"), "wb") as fp:
                fp.write(b"a" * 3000)
            with open(os.path.join(sub_b, "note.txt"), "wb") as fp:
                fp.write(b"b" * 1000)
            with open(os.path.join(tmpdir, "root.vhdx"), "wb") as fp:
                fp.write(b"c" * 500)

            inspected = StorageAnalyzer.inspect_folder(tmpdir)
            self.assertEqual(inspected["status"], "success")
            self.assertEqual(inspected["total_bytes"], 4500)
            self.assertTrue(len(inspected["breadcrumbs"]) >= 2)
            by_name = {it["name"]: it for it in inspected["items"]}
            self.assertEqual(by_name["cache"]["safety"], "safe")
            self.assertEqual(by_name["Documents"]["safety"], "risky")
            self.assertEqual(by_name["root.vhdx"]["safety"], "caution")
            self.assertIn("Docker/WSL2", by_name["root.vhdx"]["description"])

            # Verify fast_scan_category produces subfolder_summary
            cat = self.scanner.fast_scan_category(
                "multi_test",
                {"name": "Multi", "category": "dev", "safety": "safe", "paths": [tmpdir], "max_depth": 3},
            )
            self.assertTrue(cat["subfolder_summary"])
            self.assertEqual(cat["subfolder_summary"][0]["size_bytes"], 3000)

    def test_multi_drive_info_and_drive_root_protection(self):
        drives = get_available_drives()
        self.assertTrue(any(d["drive"] == "C:" for d in drives))
        c_info = get_disk_info("c")
        self.assertEqual(c_info["drive"], "C:")
        self.assertGreater(c_info["total_gb"], 0)

        allowed, reason = self.scanner._is_path_allowed_for_deletion("d:\\")
        self.assertFalse(allowed)
        self.assertIn("root drive", reason.lower())

    def test_scan_all_invokes_progress_callback(self):
        events = []

        def _cb(done, total, label, found_bytes, found_files):
            events.append((done, total, label))

        with patch.object(self.scanner, "get_scan_targets", return_value={
            "demo": {"name": "Demo Target", "category": "temp", "safety": "very_safe", "paths": []}
        }):
            res = self.scanner.scan_all(include_large_files=False, progress_callback=_cb)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(len(events), 2)
        self.assertEqual(events[-1][0], 1)
        self.assertEqual(events[-1][1], 1)


if __name__ == "__main__":
    unittest.main()
