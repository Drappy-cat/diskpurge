import os
import tempfile
import unittest

from core.duplicates import DuplicateScanner


class TestDuplicateScanner(unittest.TestCase):
    def test_include_hidden_controls_dotdir_duplicates(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            vis_dir = os.path.join(tmpdir, "docs")
            hid_dir = os.path.join(tmpdir, ".hidden_cache")
            os.makedirs(vis_dir, exist_ok=True)
            os.makedirs(hid_dir, exist_ok=True)
            payload = (b"DUPLICATE_BLOCK_" * 128)
            with open(os.path.join(vis_dir, "orig.bin"), "wb") as f:
                f.write(payload)
            with open(os.path.join(hid_dir, "copy.bin"), "wb") as f:
                f.write(payload)

            scanner = DuplicateScanner(user_profile=tmpdir)
            res_inc = scanner.scan_duplicates(min_size_mb=0.0005, folders=[("Test", tmpdir)], include_hidden=True)
            self.assertEqual(len(res_inc["groups"]), 1)
            self.assertTrue(any(it.get("is_hidden") for it in res_inc["groups"][0]["files"]))

            res_exc = scanner.scan_duplicates(min_size_mb=0.0005, folders=[("Test", tmpdir)], include_hidden=False)
            self.assertEqual(res_exc["groups"], [])

    def test_detects_exact_duplicates_and_ignores_middle_byte_difference(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dl_dir = os.path.join(tmpdir, "Downloads")
            doc_dir = os.path.join(tmpdir, "Documents")
            os.makedirs(dl_dir)
            os.makedirs(doc_dir)

            # 250 KB payload (> 2 * PARTIAL_CHUNK so middle differs meaningfully)
            payload_a = (b"A" * 80000) + (b"MIDDLE_1" * 10000) + (b"Z" * 90000)
            payload_b = (b"A" * 80000) + (b"MIDDLE_2" * 10000) + (b"Z" * 90000)
            self.assertEqual(len(payload_a), len(payload_b))

            orig = os.path.join(doc_dir, "report.pdf")
            dup1 = os.path.join(dl_dir, "report (1).pdf")
            dup2 = os.path.join(dl_dir, "report - Copy.pdf")
            same_size_diff_mid = os.path.join(dl_dir, "other.pdf")
            tiny = os.path.join(dl_dir, "tiny.txt")

            for path, data in (
                (orig, payload_a),
                (dup1, payload_a),
                (dup2, payload_a),
                (same_size_diff_mid, payload_b),
                (tiny, b"small" * 5),
            ):
                with open(path, "wb") as fp:
                    fp.write(data)

            scanner = DuplicateScanner(user_profile=tmpdir)
            res = scanner.scan_duplicates(
                min_size_mb=0.1,
                folders=[("Downloads", dl_dir), ("Documents", doc_dir)],
            )

            self.assertEqual(res["total_groups"], 1)
            self.assertEqual(res["total_duplicate_files"], 2)
            self.assertEqual(res["reclaimable_bytes"], len(payload_a) * 2)

            grp = res["groups"][0]
            self.assertEqual(grp["count"], 3)
            originals = [f for f in grp["files"] if f["is_keep_recommended"]]
            copies = [f for f in grp["files"] if not f["is_keep_recommended"]]
            self.assertEqual(len(originals), 1)
            self.assertEqual(originals[0]["path"], orig)
            self.assertEqual(originals[0]["safety"], "risky")
            self.assertEqual(len(copies), 2)
            self.assertTrue(all(c["safety"] == "safe" for c in copies))


if __name__ == "__main__":
    unittest.main()
