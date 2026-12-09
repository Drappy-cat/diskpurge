"""
Persistent Cleaning History Log Manager for DiskPurge C:.
Records real (non-dry-run) cleanups, Recycle Bin empties, and lifetime freed space.
100% Python standard library, thread-safe JSON persistence capped at 200 entries.
"""

import json
import os
import threading
import time
from pathlib import Path
from typing import Dict, List, Any, Optional


def _format_size(bytes_val: int) -> str:
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    return f"{bytes_val / (1024 * 1024 * 1024):.2f} GB"


class HistoryManager:
    """Thread-safe persistent JSON logger for disk cleaning operations."""

    DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "cleaning_history.json"

    def __init__(self, history_file: Optional[str] = None, max_entries: int = 200):
        self.history_file = Path(history_file) if history_file else self.DEFAULT_PATH
        self.max_entries = max_entries
        self._lock = threading.Lock()

    def _load_unlocked(self) -> List[Dict[str, Any]]:
        if not self.history_file.is_file():
            return []
        try:
            with open(self.history_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                return [e for e in data if isinstance(e, dict)]
        except Exception:
            pass
        return []

    def _save_unlocked(self, entries: List[Dict[str, Any]]) -> None:
        self.history_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.history_file.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(entries[:self.max_entries], fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, self.history_file)

    def record_event(
        self,
        action: str,
        freed_bytes: int,
        deleted_count: int = 0,
        skipped_count: int = 0,
        delete_mode: str = "permanent",
        drive: str = "C:",
        detail: str = "",
        free_before_gb: float = 0.0,
        free_after_gb: float = 0.0,
    ) -> Dict[str, Any]:
        """Append a verified cleanup operation to the persistent history log."""
        now = time.time()
        entry = {
            "id": f"clean_{int(now * 1000)}",
            "timestamp": now,
            "date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "action": action,
            "drive": (drive or "C:").rstrip("\\").upper(),
            "delete_mode": delete_mode,
            "deleted_count": int(deleted_count or 0),
            "skipped_count": int(skipped_count or 0),
            "freed_bytes": int(max(0, freed_bytes or 0)),
            "freed_formatted": _format_size(int(max(0, freed_bytes or 0))),
            "free_before_gb": round(float(free_before_gb or 0.0), 2),
            "free_after_gb": round(float(free_after_gb or 0.0), 2),
            "detail": detail or action,
        }

        with self._lock:
            entries = self._load_unlocked()
            entries.insert(0, entry)
            entries = entries[:self.max_entries]
            self._save_unlocked(entries)
        return entry

    def get_history(self, limit: int = 100) -> Dict[str, Any]:
        """Return recent cleaning events plus lifetime savings statistics."""
        with self._lock:
            entries = self._load_unlocked()

        lifetime_freed = sum(int(e.get("freed_bytes", 0) or 0) for e in entries)
        total_items = sum(int(e.get("deleted_count", 0) or 0) for e in entries)
        recycle_runs = sum(1 for e in entries if e.get("delete_mode") == "recycle")
        perm_runs = len(entries) - recycle_runs

        return {
            "status": "success",
            "total_entries": len(entries),
            "lifetime_freed_bytes": lifetime_freed,
            "lifetime_freed_formatted": _format_size(lifetime_freed),
            "total_clean_runs": len(entries),
            "total_items_deleted": total_items,
            "recycle_runs": recycle_runs,
            "permanent_runs": perm_runs,
            "entries": entries[:max(1, min(limit, self.max_entries))],
        }

    def clear_history(self) -> Dict[str, Any]:
        """Clear all stored cleaning history records."""
        with self._lock:
            self._save_unlocked([])
        return {
            "status": "success",
            "message": "Riwayat pembersihan berhasil dikosongkan.",
            "total_entries": 0,
        }
