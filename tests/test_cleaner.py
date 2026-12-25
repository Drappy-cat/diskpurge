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
        }), patch.object(self.scanner, "scan_hidden_multi_drive_junk", return_value={}), \
             patch("core.cleaner.get_available_drives", return_value=[{"drive": "C:", "root": "C:\\", "total_gb": 100.0, "free_gb": 50.0}]), \
             patch("core.cleaner.get_recycle_bin_info", return_value={"items": 0, "size_bytes": 0, "size_formatted": "0 B"}):
            res = self.scanner.scan_all(include_large_files=False, progress_callback=_cb)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(len(events), 3)
        self.assertEqual(events[-1][0], 3)
        self.assertEqual(events[-1][1], 3)

    def test_hidden_entry_and_admin_required_path_detection(self):
        import os
        import stat
        from core.cleaner import is_hidden_entry, is_admin_required_path

        self.assertTrue(is_hidden_entry(".cache"))
        self.assertTrue(is_hidden_entry("$WINDOWS.~BT"))
        self.assertFalse(is_hidden_entry("readme.txt"))
        fake_st = os.stat_result((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        with patch.object(os, "stat_result", return_value=fake_st):
            class _FakeStat:
                st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
            self.assertTrue(is_hidden_entry("normal.txt", _FakeStat()))

        self.assertTrue(is_admin_required_path(r"C:\Windows\Logs\CBS\cbs.log"))
        self.assertTrue(is_admin_required_path(r"D:\$WINDOWS.~BT"))
        self.assertFalse(is_admin_required_path(r"D:\Temp\foo.tmp"))

    def test_scan_hidden_multi_drive_junk_detects_leftovers_and_caches(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            found_dir = os.path.join(tmpdir, "FOUND.000")
            os.makedirs(found_dir, exist_ok=True)
            with open(os.path.join(found_dir, "FILE0000.CHK"), "wb") as f:
                f.write(b"x" * 2048)

            cache_dir = os.path.join(tmpdir, "__pycache__")
            os.makedirs(cache_dir, exist_ok=True)
            with open(os.path.join(cache_dir, "mod.pyc"), "wb") as f:
                f.write(b"y" * 1024)

            with open(os.path.join(tmpdir, "Thumbs.db"), "wb") as f:
                f.write(b"z" * 512)

            res = self.scanner.scan_hidden_multi_drive_junk(
                drives=[{"drive": "D:", "root": tmpdir}],
                include_hidden=True,
            )

        self.assertIn("hidden_drive_leftovers", res)
        self.assertIn("hidden_multi_drive_junk", res)
        self.assertTrue(res["hidden_drive_leftovers"]["is_hidden"])
        self.assertEqual(res["hidden_drive_leftovers"]["drive"], "D:")
        self.assertGreaterEqual(res["hidden_drive_leftovers"]["total_bytes"], 2048)
        self.assertEqual(res["hidden_multi_drive_junk"]["drive"], "D:")
        self.assertGreaterEqual(res["hidden_multi_drive_junk"]["total_bytes"], 1536)

    def test_windows_optimizer_winsxs_guard_and_duplicate_drivers(self):
        from core.cleaner import WindowsSystemOptimizer

        with patch("core.cleaner.is_admin", return_value=False):
            winsxs = WindowsSystemOptimizer.analyze_winsxs()
            clean_res = WindowsSystemOptimizer.clean_duplicate_drivers(["oem2.inf"])
        self.assertEqual(winsxs["status"], "requires_admin")
        self.assertEqual(clean_res["status"], "error")

        enum_output = "\n".join([
            "Published Name:     oem1.inf",
            "Original Name:      display.inf",
            "Provider Name:      Vendor",
            "Class Name:         Display adapters",
            "Driver Version:     10/01/2025 32.0.1",
            "",
            "Published Name:     oem2.inf",
            "Original Name:      display.inf",
            "Provider Name:      Vendor",
            "Class Name:         Display adapters",
            "Driver Version:     01/01/2024 31.0.1",
            "",
        ])
        called_cmds = []

        def _fake_run(cmd, *args, **kwargs):
            called_cmds.append(list(cmd))
            class _Res:
                returncode = 0
                stdout = enum_output if "/enum-drivers" in cmd else "Driver package deleted successfully."
                stderr = ""
            return _Res()

        with patch.object(WindowsSystemOptimizer, "_get_bound_oem_infs", return_value={"oem1.inf"}), \
             patch("core.cleaner.os.path.isdir", return_value=False), \
             patch("core.cleaner.is_admin", return_value=True), \
             patch("core.cleaner.subprocess.run", side_effect=_fake_run):
            scan_res = WindowsSystemOptimizer.scan_duplicate_drivers()
            del_res = WindowsSystemOptimizer.clean_duplicate_drivers(["oem2.inf"])

        self.assertEqual(scan_res["status"], "success")
        self.assertEqual(scan_res["removable_count"], 1)
        self.assertEqual(scan_res["items"][0]["published_name"], "oem2.inf")
        self.assertEqual(scan_res["items"][0]["active_counterparts"], ["oem1.inf"])
        self.assertEqual(del_res["status"], "success")
        self.assertEqual(del_res["deleted_count"], 1)
        delete_cmds = [c for c in called_cmds if "/delete-driver" in c]
        self.assertEqual(delete_cmds, [["pnputil", "/delete-driver", "oem2.inf"]])
        self.assertFalse(any("/force" in c for c in delete_cmds))

    def test_whitelist_protects_items_and_min_age_days_in_delete_items(self):
        import os
        import tempfile
        import time
        from core.cleaner import JunkScanner
        from core.exclusions import WhitelistManager

        with tempfile.TemporaryDirectory() as tmpdir:
            wl = WhitelistManager(whitelist_file=os.path.join(tmpdir, "wl.json"))
            local_scanner = JunkScanner(whitelist=wl)

            keep_file = os.path.join(tmpdir, "keep.tmp")
            new_file = os.path.join(tmpdir, "new.tmp")
            old_file = os.path.join(tmpdir, "old.tmp")
            for p in (keep_file, new_file, old_file):
                with open(p, "wb") as f:
                    f.write(b"a" * 512)

            old_ts = time.time() - (20 * 86400)
            os.utime(old_file, (old_ts, old_ts))
            wl.add_path(keep_file, reason="Test keep")

            cat = local_scanner.fast_scan_category("tmp_test", {
                "name": "Temp Test",
                "category": "temp",
                "safety": "very_safe",
                "paths": [tmpdir],
                "file_filter": lambda fn: fn.endswith(".tmp"),
            })
            scanned_paths = {it["path"] for it in cat["items"]}
            self.assertNotIn(keep_file, scanned_paths)
            self.assertIn(new_file, scanned_paths)
            self.assertIn(old_file, scanned_paths)

            del_res = local_scanner.delete_items(
                [keep_file, new_file, old_file],
                dry_run=False,
                min_age_days=10,
            )
            self.assertEqual(del_res["deleted_count"], 1)
            self.assertEqual(del_res["skipped_count"], 2)
            self.assertTrue(os.path.exists(keep_file))
            self.assertTrue(os.path.exists(new_file))
            self.assertFalse(os.path.exists(old_file))

    def test_scan_targets_include_pkg_ai_and_adobe_caches_with_safe_tiers(self):
        targets = self.scanner.get_scan_targets()
        self.assertIn("pkg_manager_cache", targets)
        self.assertEqual(targets["pkg_manager_cache"]["safety"], "safe")
        self.assertIn("ai_ml_cache", targets)
        self.assertEqual(targets["ai_ml_cache"]["safety"], "caution")
        self.assertIn("adobe_media_cache", targets)
        self.assertEqual(targets["adobe_media_cache"]["safety"], "safe")

    def test_shadow_copy_and_vhdx_guards_and_parsing(self):
        import os
        import tempfile
        from core.cleaner import WindowsSystemOptimizer

        with patch("core.cleaner.is_admin", return_value=False):
            shd_non_admin = WindowsSystemOptimizer.scan_shadow_copies()
            del_non_admin = WindowsSystemOptimizer.clean_oldest_shadow_copy("C:")
            cmp_non_admin = WindowsSystemOptimizer.compact_vhdx(r"C:\Users\u\ext4.vhdx")
        self.assertEqual(shd_non_admin["status"], "requires_admin")
        self.assertEqual(del_non_admin["status"], "error")
        self.assertEqual(cmp_non_admin["status"], "error")

        storage_out = "\n".join([
            "For volume: (C:)\\\\?\\Volume{abc}\\",
            "  Used Shadow Copy Storage space: 4.50 GB (2%)",
            "  Allocated Shadow Copy Storage space: 5.00 GB (2%)",
            "  Maximum Shadow Copy Storage space: 10.00 GB (5%)",
        ])
        shadows_out = "Shadow Copy ID: {111}\nShadow Copy ID: {222}\n"
        called = []

        def _fake_vss(cmd, *args, **kwargs):
            called.append(list(cmd))
            class _R:
                returncode = 0
                stderr = ""
                stdout = storage_out if "shadowstorage" in cmd else (shadows_out if "shadows" in cmd else "ok")
            return _R()

        with patch("core.cleaner.is_admin", return_value=True), \
             patch("core.cleaner.subprocess.run", side_effect=_fake_vss):
            scan_s = WindowsSystemOptimizer.scan_shadow_copies()
            clean_s = WindowsSystemOptimizer.clean_oldest_shadow_copy("C:")
        self.assertEqual(scan_s["status"], "success")
        self.assertEqual(scan_s["shadows_count"], 2)
        self.assertEqual(scan_s["storages"][0]["volume"], "C:")
        self.assertEqual(clean_s["status"], "success")
        del_cmds = [c for c in called if "delete" in c]
        self.assertEqual(del_cmds, [["vssadmin", "delete", "shadows", "/for=C:", "/oldest", "/quiet"]])

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_vhdx = os.path.join(tmpdir, "random_vm.vhdx")
            with open(bad_vhdx, "wb") as f:
                f.write(b"\x00" * 64)
            with patch("core.cleaner.is_admin", return_value=True):
                bad_res = WindowsSystemOptimizer.compact_vhdx(bad_vhdx)
            self.assertEqual(bad_res["status"], "error")

            ext4 = os.path.join(tmpdir, "ext4.vhdx")
            with open(ext4, "wb") as f:
                f.write(b"\x00" * 128)
            with patch.dict(os.environ, {"LOCALAPPDATA": tmpdir, "USERPROFILE": tmpdir}), \
                 patch("core.cleaner.is_admin", return_value=True), \
                 patch("core.cleaner.subprocess.run") as m_dp:
                m_dp.return_value.returncode = 0
                m_dp.return_value.stdout = "DiskPart successfully compacted the virtual disk file."
                m_dp.return_value.stderr = ""
                ok_res = WindowsSystemOptimizer.compact_vhdx(ext4)
            self.assertEqual(ok_res["status"], "success")
            self.assertTrue(any("diskpart" in str(c[0][0]) for c in m_dp.call_args_list))


if __name__ == "__main__":
    unittest.main()
