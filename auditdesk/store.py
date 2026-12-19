"""Task texts, results and the run log. Only hashes of these go on-chain."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .config import DATA_DIR

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL, brain TEXT NOT NULL,
    treasury TEXT NOT NULL, eng_id INTEGER, pack TEXT, started TEXT NOT NULL, finished TEXT
);
CREATE TABLE IF NOT EXISTS log (
    id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, at TEXT NOT NULL, agent TEXT NOT NULL,
    kind TEXT NOT NULL, text TEXT NOT NULL, tx TEXT, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    hash TEXT PRIMARY KEY, run_id INTEGER NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path = DATA_DIR / "auditdesk.db") -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def _write(self, sql: str, args: tuple[Any, ...]) -> int:
        with self._lock, self._db:
            return int(self._db.execute(sql, args).lastrowid or 0)

    def _read(self, sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, args)]

    def start_run(self, target: str, brain: str, treasury: str) -> int:
        return self._write(
            "INSERT INTO runs (target, status, brain, treasury, started) VALUES (?,?,?,?,?)",
            (target, "running", brain, treasury, now()),
        )

    def set_engagement(self, run_id: int, eng_id: int) -> None:
        self._write("UPDATE runs SET eng_id = ? WHERE id = ?", (eng_id, run_id))

    def finish_run(self, run_id: int, status: str, pack: str | None = None) -> None:
        self._write(
            "UPDATE runs SET status = ?, pack = ?, finished = ? WHERE id = ?",
            (status, pack, now(), run_id),
        )

    def mark_interrupted(self) -> None:
        """Runs left over from a process that was killed.

        A recent one may still be going in another terminal, so it is left alone.
        """
        cutoff = (datetime.now(UTC) - timedelta(hours=1)).isoformat(timespec="seconds")
        self._write(
            "UPDATE runs SET status = 'interrupted' WHERE status = 'running' AND started < ?",
            (cutoff,),
        )

    def log(
        self, run_id: int, agent: str, kind: str, text: str, tx: str | None, data: dict[str, Any]
    ) -> int:
        return self._write(
            "INSERT INTO log (run_id, at, agent, kind, text, tx, data) VALUES (?,?,?,?,?,?,?)",
            (run_id, now(), agent, kind, text, tx, json.dumps(data)),
        )

    def save_document(self, run_id: int, kind: str, digest: str, body: str) -> None:
        self._write(
            "INSERT OR IGNORE INTO documents VALUES (?,?,?,?)", (digest, run_id, kind, body)
        )

    def document(self, digest: str) -> str | None:
        rows = self._read("SELECT body FROM documents WHERE hash = ?", (digest,))
        return rows[0]["body"] if rows else None

    def runs(self, limit: int = 30) -> list[dict[str, Any]]:
        return self._read("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))

    def run(self, run_id: int) -> dict[str, Any] | None:
        rows = self._read("SELECT * FROM runs WHERE id = ?", (run_id,))
        return rows[0] if rows else None

    def entries(self, run_id: int, after: int = 0) -> list[dict[str, Any]]:
        rows = self._read(
            "SELECT * FROM log WHERE run_id = ? AND id > ? ORDER BY id", (run_id, after)
        )
        for row in rows:
            row["data"] = json.loads(row["data"])
        return rows
