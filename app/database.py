from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from app.config import Settings


def _sqlite_path(database_url: str) -> Path:
    if not database_url.startswith("sqlite:///"):
        raise ValueError("Only sqlite:/// URLs are supported by the built-in storage layer")
    return Path(database_url.removeprefix("sqlite:///"))


class GatewayDatabase:
    def __init__(self, settings: Settings):
        self.database_url = settings.database_url
        self.path = _sqlite_path(settings.database_url) if settings.database_url != "sqlite:///:memory:" else None
        self._memory_conn: sqlite3.Connection | None = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        else:
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            yield self._memory_conn
            self._memory_conn.commit()
            return

        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    client_id TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL,
                    completion_tokens INTEGER NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    request_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT,
                    latency_ms REAL,
                    details_json TEXT NOT NULL
                )
                """
            )

    def record_usage(
        self,
        client_id: str,
        prompt_tokens: int,
        completion_tokens: int,
        status: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO usage_events (ts, client_id, prompt_tokens, completion_tokens, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (time.time(), client_id, prompt_tokens, completion_tokens, status),
            )

    def record_audit(
        self,
        request_id: str,
        client_id: str,
        stage: str,
        action: str,
        reason: str | None,
        latency_ms: float | None,
        details: dict[str, Any],
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events
                    (ts, request_id, client_id, stage, action, reason, latency_ms, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    request_id,
                    client_id,
                    stage,
                    action,
                    reason,
                    latency_ms,
                    json.dumps(details, sort_keys=True),
                ),
            )

    def metrics(self) -> dict[str, Any]:
        with self.connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN action = 'flag' THEN 1 ELSE 0 END) AS flagged,
                    AVG(latency_ms) AS avg_latency_ms
                FROM audit_events
                """
            ).fetchone()
            by_client = conn.execute(
                """
                SELECT client_id, COUNT(*) AS events
                FROM audit_events
                GROUP BY client_id
                ORDER BY events DESC
                LIMIT 10
                """
            ).fetchall()
            by_reason = conn.execute(
                """
                SELECT COALESCE(reason, action) AS reason, COUNT(*) AS events
                FROM audit_events
                GROUP BY COALESCE(reason, action)
                ORDER BY events DESC
                LIMIT 10
                """
            ).fetchall()
            recent = conn.execute(
                """
                SELECT ts, client_id, stage, action, reason, latency_ms
                FROM audit_events
                ORDER BY ts DESC
                LIMIT 25
                """
            ).fetchall()

        return {
            "totals": dict(totals) if totals else {},
            "top_clients": [dict(row) for row in by_client],
            "top_reasons": [dict(row) for row in by_reason],
            "recent_events": [dict(row) for row in recent],
        }
