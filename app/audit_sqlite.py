"""
SQLite Audit Store with WAL mode for concurrent reads.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from app.audit import compress_data, decompress_data, redact_sensitive_data
from app.config import settings


class AuditStore:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or settings.AUDIT_DB_PATH
        self._init_db()

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tool_runs (
                    audit_id TEXT PRIMARY KEY,
                    ts_start TEXT NOT NULL,
                    ts_end TEXT,
                    duration_ms INTEGER,
                    tool_name TEXT NOT NULL,
                    args_json TEXT,
                    result_json_gz BLOB,
                    result_sha256 TEXT,
                    result_truncated INTEGER DEFAULT 0,
                    error TEXT,
                    summary_json TEXT
                );

                CREATE TABLE IF NOT EXISTS indexer_calls (
                    id TEXT PRIMARY KEY,
                    audit_id TEXT NOT NULL,
                    ts_start TEXT NOT NULL,
                    duration_ms INTEGER,
                    indices TEXT,
                    dsl_json_gz BLOB,
                    response_json_gz BLOB,
                    sha256_dsl TEXT,
                    sha256_response TEXT,
                    truncated_dsl INTEGER DEFAULT 0,
                    truncated_response INTEGER DEFAULT 0,
                    error TEXT,
                    FOREIGN KEY (audit_id) REFERENCES tool_runs(audit_id)
                );

                CREATE INDEX IF NOT EXISTS idx_tool_runs_ts ON tool_runs(ts_start);
                CREATE INDEX IF NOT EXISTS idx_tool_runs_tool ON tool_runs(tool_name);
                CREATE INDEX IF NOT EXISTS idx_indexer_calls_audit ON indexer_calls(audit_id);
                """
            )

    @contextmanager
    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def start_tool_run(self, audit_id: str, tool_name: str, args: Dict[str, Any]) -> None:
        redacted_args = redact_sensitive_data(args)
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO tool_runs (audit_id, ts_start, tool_name, args_json)
                VALUES (?, ?, ?, ?)
                """,
                (audit_id, datetime.utcnow().isoformat(), tool_name, json.dumps(redacted_args)),
            )

    def complete_tool_run(
        self,
        audit_id: str,
        result: Any,
        error: Optional[str] = None,
        summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        ts_end = datetime.utcnow()
        result_gz, result_hash, truncated = compress_data(result)

        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT ts_start FROM tool_runs WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()

            duration_ms = None
            if row:
                ts_start = datetime.fromisoformat(row["ts_start"])
                duration_ms = int((ts_end - ts_start).total_seconds() * 1000)

            conn.execute(
                """
                UPDATE tool_runs
                SET ts_end = ?, duration_ms = ?, result_json_gz = ?,
                    result_sha256 = ?, result_truncated = ?, error = ?, summary_json = ?
                WHERE audit_id = ?
                """,
                (
                    ts_end.isoformat(),
                    duration_ms,
                    result_gz,
                    result_hash,
                    1 if truncated else 0,
                    error,
                    json.dumps(summary) if summary else None,
                    audit_id,
                ),
            )

    def record_indexer_call(
        self,
        audit_id: str,
        indices: str,
        dsl: Dict[str, Any],
        response: Dict[str, Any],
        duration_ms: int,
        error: Optional[str] = None,
    ) -> None:
        import uuid

        dsl_gz, dsl_hash, dsl_truncated = compress_data(dsl)
        resp_gz, resp_hash, resp_truncated = compress_data(response)

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO indexer_calls (
                    id, audit_id, ts_start, duration_ms, indices,
                    dsl_json_gz, response_json_gz, sha256_dsl, sha256_response,
                    truncated_dsl, truncated_response, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    audit_id,
                    datetime.utcnow().isoformat(),
                    duration_ms,
                    indices,
                    dsl_gz,
                    resp_gz,
                    dsl_hash,
                    resp_hash,
                    1 if dsl_truncated else 0,
                    1 if resp_truncated else 0,
                    error,
                ),
            )

    def get_tool_run(self, audit_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM tool_runs WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
            if not row:
                return None

            result = dict(row)
            if result.get("result_json_gz"):
                result["result"] = decompress_data(result["result_json_gz"])
                del result["result_json_gz"]
            if result.get("args_json"):
                result["args"] = json.loads(result["args_json"])
                del result["args_json"]
            return result

    def list_tool_runs(
        self,
        since_hours: int = 24,
        tool_name: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        since = (datetime.utcnow() - timedelta(hours=since_hours)).isoformat()
        query = (
            "SELECT audit_id, ts_start, ts_end, duration_ms, tool_name, error, summary_json "
            "FROM tool_runs WHERE ts_start >= ?"
        )
        params: List[Any] = [since]

        if tool_name:
            query += " AND tool_name = ?"
            params.append(tool_name)

        query += " ORDER BY ts_start DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def cleanup_old_records(self) -> int:
        cutoff = (datetime.utcnow() - timedelta(days=settings.AUDIT_RETENTION_DAYS)).isoformat()
        with self._get_connection() as conn:
            conn.execute(
                """
                DELETE FROM indexer_calls
                WHERE audit_id IN (SELECT audit_id FROM tool_runs WHERE ts_start < ?)
                """,
                (cutoff,),
            )
            cursor = conn.execute(
                "DELETE FROM tool_runs WHERE ts_start < ?",
                (cutoff,),
            )
            return cursor.rowcount


audit_store = AuditStore() if settings.AUDIT_ENABLED else None
