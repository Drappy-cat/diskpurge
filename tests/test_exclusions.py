import os
import tempfile
import unittest

from core.exclusions import WhitelistManager


class TestWhitelistManager(unittest.TestCase):
    def test_add_prefix_match_remove_and_clear(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wl_file = os.path.join(tmpdir, "whitelist.json")
            mgr = WhitelistManager(whitelist_file=wl_file)

            add_dir = os.path.join(tmpdir, "KeepCache")
            res1 = mgr.add_path(add_dir + "\\", reason="Aktif")
            self.assertEqual(res1["status"], "success")
            self.assertFalse(res1["already_exists"])

            dup_res = mgr.add_path(add_dir.lower())
            self.assertTrue(dup_res["already_exists"])

            self.assertTrue(mgr.is_excluded(add_dir))
            self.assertTrue(mgr.is_excluded(os.path.join(add_dir, "nested", "shader.bin")))
            self.assertFalse(mgr.is_excluded(os.path.join(tmpdir, "KeepCacheOther", "a.bin")))

            rem = mgr.remove_path(add_dir)
            self.assertEqual(rem["removed"], 1)
            self.assertFalse(mgr.is_excluded(add_dir))

            mgr.add_path(os.path.join(tmpdir, "Another"))
            clr = mgr.clear_all()
            self.assertEqual(clr["total"], 0)
            self.assertEqual(mgr.get_all()["total"], 0)


if __name__ == "__main__":
    unittest.main()
