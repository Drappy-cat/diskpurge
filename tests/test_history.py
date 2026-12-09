import os
import tempfile
import unittest

from core.history import HistoryManager


class TestHistoryManager(unittest.TestCase):
    def test_record_persist_and_clear_history(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_path = os.path.join(tmpdir, "nested", "history.json")
            mgr = HistoryManager(history_file=hist_path, max_entries=3)

            empty = mgr.get_history()
            self.assertEqual(empty["total_entries"], 0)
            self.assertEqual(empty["lifetime_freed_bytes"], 0)

            mgr.record_event("clean_items", 1024 * 1024, deleted_count=5, delete_mode="recycle", drive="C:", detail="Test 1")
            mgr.record_event("clean_category", 2 * 1024 * 1024, deleted_count=10, delete_mode="permanent", drive="C:", detail="Test 2")
            mgr.record_event("empty_recycle_bin", 512 * 1024, deleted_count=2, delete_mode="permanent", drive="D:", detail="Test 3")
            mgr.record_event("clean_items", 4096, deleted_count=1, delete_mode="recycle", drive="C:", detail="Test 4")

            # Re-open from disk to prove persistence & max_entries=3 cap
            mgr2 = HistoryManager(history_file=hist_path, max_entries=3)
            data = mgr2.get_history()
            self.assertEqual(data["total_entries"], 3)
            self.assertEqual(data["entries"][0]["detail"], "Test 4")
            self.assertEqual(data["recycle_runs"], 1)
            self.assertEqual(data["permanent_runs"], 2)
            self.assertEqual(data["total_items_deleted"], 13)
            self.assertGreater(data["lifetime_freed_bytes"], 2_000_000)

            cleared = mgr2.clear_history()
            self.assertEqual(cleared["status"], "success")
            self.assertEqual(mgr2.get_history()["total_entries"], 0)


if __name__ == "__main__":
    unittest.main()
