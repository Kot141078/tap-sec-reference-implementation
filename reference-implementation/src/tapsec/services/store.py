from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ..errors import IPCReplayError, StoreIntegrityError


COMMON_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS service_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ipc_clients (
    client_id TEXT PRIMARY KEY,
    last_sequence INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ipc_responses (
    request_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    request_sequence INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    response_signature TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ipc_response_client_seq
ON ipc_responses(client_id, request_sequence);

CREATE TRIGGER IF NOT EXISTS ipc_response_no_update
BEFORE UPDATE ON ipc_responses
BEGIN SELECT RAISE(ABORT, 'ipc responses are immutable'); END;

CREATE TRIGGER IF NOT EXISTS ipc_response_no_delete
BEFORE DELETE ON ipc_responses
BEGIN SELECT RAISE(ABORT, 'ipc responses are append-only'); END;
"""


class SQLiteServiceStore:
    """One durable SQLite domain for one M2 service process."""

    def __init__(self, path: Path | str, *, schema: str = "", timeout: float = 10.0, synchronous: str = "FULL"):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_mode = stat.S_IMODE(self.path.parent.stat().st_mode)
        if parent_mode & 0o077:
            os.chmod(self.path.parent, 0o700)
        self.timeout = timeout
        self.synchronous = synchronous.upper()
        if self.synchronous not in {"FULL", "NORMAL"}:
            raise ValueError("synchronous must be FULL or NORMAL")
        self.schema = COMMON_SCHEMA + "\n" + schema
        self._server_sequence_lock = threading.Lock()
        self.initialize()

    @staticmethod
    def utcnow() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def encode(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def decode(value: str) -> Any:
        return json.loads(value)

    def connect(self, *, readonly: bool = False) -> sqlite3.Connection:
        try:
            if readonly:
                uri = f"file:{self.path.as_posix()}?mode=ro"
                conn = sqlite3.connect(
                    uri,
                    uri=True,
                    isolation_level=None,
                    timeout=self.timeout,
                    check_same_thread=False,
                )
            else:
                conn = sqlite3.connect(
                    self.path,
                    isolation_level=None,
                    timeout=self.timeout,
                    check_same_thread=False,
                )
        except sqlite3.DatabaseError as exc:
            raise StoreIntegrityError(f"cannot open service store {self.path}: {exc}") from exc
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(f"PRAGMA synchronous = {self.synchronous}")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute(f"PRAGMA busy_timeout = {int(self.timeout * 1000)}")
        return conn

    def initialize(self) -> None:
        conn = self.connect()
        try:
            conn.executescript(self.schema)
            conn.execute(
                "INSERT OR IGNORE INTO service_meta(key,value_json,updated_at) VALUES('server_sequence','0',?)",
                (self.utcnow(),),
            )
            conn.execute("PRAGMA wal_checkpoint(FULL)")
        except sqlite3.DatabaseError as exc:
            raise StoreIntegrityError(f"cannot initialize service store {self.path}: {exc}") from exc
        finally:
            conn.close()
        try:
            os.chmod(self.path, 0o600)
        except FileNotFoundError:  # pragma: no cover
            pass

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.DatabaseError:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect(readonly=True)
        try:
            yield conn
        finally:
            conn.close()

    def cached_response(self, request_id: str) -> dict[str, Any] | None:
        with self.reader() as conn:
            row = conn.execute(
                "SELECT request_hash,response_json,response_signature FROM ipc_responses WHERE request_id=?",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "request_hash": str(row["request_hash"]),
            "response": self.decode(str(row["response_json"])),
            "response_signature": str(row["response_signature"]),
        }

    def assert_fresh_sequence(self, client_id: str, sequence: int) -> None:
        with self.reader() as conn:
            row = conn.execute(
                "SELECT last_sequence FROM ipc_clients WHERE client_id=?", (client_id,)
            ).fetchone()
        last = int(row["last_sequence"]) if row else 0
        if sequence <= last:
            raise IPCReplayError(
                f"stale IPC sequence for {client_id}: received={sequence} last={last}"
            )

    def record_response(
        self,
        *,
        request_id: str,
        client_id: str,
        request_sequence: int,
        request_hash: str,
        response: dict[str, Any],
        response_signature: str,
    ) -> None:
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT request_hash FROM ipc_responses WHERE request_id=?", (request_id,)
            ).fetchone()
            if existing is not None:
                if str(existing["request_hash"]) != request_hash:
                    raise IPCReplayError("request ID was reused for different authenticated input")
                return
            row = conn.execute(
                "SELECT last_sequence FROM ipc_clients WHERE client_id=?", (client_id,)
            ).fetchone()
            last = int(row["last_sequence"]) if row else 0
            if request_sequence <= last:
                raise IPCReplayError(
                    f"sequence raced or rolled back for {client_id}: {request_sequence} <= {last}"
                )
            conn.execute(
                """
                INSERT INTO ipc_clients(client_id,last_sequence,updated_at)
                VALUES(?,?,?)
                ON CONFLICT(client_id) DO UPDATE SET
                    last_sequence=excluded.last_sequence,
                    updated_at=excluded.updated_at
                """,
                (client_id, request_sequence, self.utcnow()),
            )
            conn.execute(
                """
                INSERT INTO ipc_responses(
                    request_id,client_id,request_sequence,request_hash,
                    response_json,response_signature,created_at
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    request_id,
                    client_id,
                    request_sequence,
                    request_hash,
                    self.encode(response),
                    response_signature,
                    self.utcnow(),
                ),
            )

    def next_server_sequence(self) -> int:
        with self._server_sequence_lock, self.transaction() as conn:
            row = conn.execute(
                "SELECT value_json FROM service_meta WHERE key='server_sequence'"
            ).fetchone()
            current = int(self.decode(str(row["value_json"]))) if row else 0
            value = current + 1
            conn.execute(
                """
                INSERT INTO service_meta(key,value_json,updated_at)
                VALUES('server_sequence',?,?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json=excluded.value_json,
                    updated_at=excluded.updated_at
                """,
                (self.encode(value), self.utcnow()),
            )
        return value

    def set_meta(self, key: str, value: Any) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO service_meta(key,value_json,updated_at)
                VALUES(?,?,?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json=excluded.value_json,
                    updated_at=excluded.updated_at
                """,
                (key, self.encode(value), self.utcnow()),
            )

    def get_meta(self, key: str, default: Any = None) -> Any:
        with self.reader() as conn:
            row = conn.execute("SELECT value_json FROM service_meta WHERE key=?", (key,)).fetchone()
        return default if row is None else self.decode(str(row["value_json"]))

    def summary(self) -> dict[str, Any]:
        with self.reader() as conn:
            clients = int(conn.execute("SELECT COUNT(*) FROM ipc_clients").fetchone()[0])
            responses = int(conn.execute("SELECT COUNT(*) FROM ipc_responses").fetchone()[0])
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        return {
            "path": str(self.path),
            "clients": clients,
            "cached_responses": responses,
            "integrity_check": integrity,
            "file_mode": oct(stat.S_IMODE(self.path.stat().st_mode)),
            "synchronous": self.synchronous,
        }
