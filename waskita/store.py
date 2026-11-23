"""Penyimpanan SQLite untuk riwayat insiden dan label analis."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL,
    status TEXT NOT NULL,
    priority TEXT,
    top_class TEXT,
    opened_at REAL,
    updated_at REAL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, updated_at);
"""


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def save(self, rows: list[dict]) -> None:
        if not rows:
            return
        self.db.executemany(
            "INSERT OR REPLACE INTO incidents (id, ip, status, priority, top_class, opened_at, updated_at, data)"
            " VALUES (:id, :ip, :status, :priority, :top, :opened_at, :updated_at, :data)",
            [{**r, "data": json.dumps(r, ensure_ascii=False)} for r in rows],
        )
        self.db.commit()

    def load(self) -> list[dict]:
        cur = self.db.execute("SELECT data FROM incidents ORDER BY id")
        return [json.loads(row[0]) for row in cur]

    def max_id(self) -> int:
        row = self.db.execute("SELECT MAX(id) FROM incidents").fetchone()
        return row[0] or 0
