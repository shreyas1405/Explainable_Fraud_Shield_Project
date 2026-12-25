"""SQLite storage for alerts, so they survive a restart. Everything is redacted before it is written."""
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from .observability import redact


class AlertStore:
    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, type TEXT NOT NULL, timestamp TEXT, "
            "user_id TEXT, is_fraud INTEGER NOT NULL, result TEXT NOT NULL)")

    def add(self, kind: str, timestamp: Optional[str], user_id: Optional[str], result: Dict[str, Any]) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO alerts (type, timestamp, user_id, is_fraud, result) VALUES (?, ?, ?, ?, ?)",
                (kind, timestamp, redact(user_id), bool(result["is_fraud"]), json.dumps(redact(result))))

    def recent(self, limit: int = -1) -> List[Dict[str, Any]]:
        """The newest alerts, oldest first; -1 means all."""
        rows = self._db.execute(
            "SELECT type, timestamp, user_id, result FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"type": t, "timestamp": ts, "user_id": u, "result": json.loads(r)} for t, ts, u, r in reversed(rows)]

    def counts(self) -> Dict[str, int]:
        by_type = dict(self._db.execute("SELECT type, COUNT(*) FROM alerts GROUP BY type"))
        fraud = self._db.execute("SELECT COUNT(*) FROM alerts WHERE is_fraud").fetchone()[0]
        return {"total_alerts": sum(by_type.values()),
                **{f"{k}_alerts": by_type.get(k, 0) for k in ("upi", "voice", "text", "apk", "unified")},
                "fraud_detected": fraud}
