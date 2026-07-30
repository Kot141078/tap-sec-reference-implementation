from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from uuid import uuid4

from ..errors import MigrationError, StoreIntegrityError


APPLICATION_ID = 0x54415053  # ASCII "TAPS"
SCHEMA_VERSION = 1


_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kernel_state (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kernel_sessions (
    session_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    clean_shutdown INTEGER NOT NULL DEFAULT 0 CHECK (clean_shutdown IN (0, 1)),
    prior_session_id TEXT,
    recovery_required_at_start INTEGER NOT NULL DEFAULT 0 CHECK (recovery_required_at_start IN (0, 1)),
    witness_root_at_start TEXT,
    witness_root_at_end TEXT,
    FOREIGN KEY (prior_session_id) REFERENCES kernel_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS witness_records (
    sequence INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    monotonic_ns INTEGER NOT NULL,
    wall_clock TEXT NOT NULL,
    prior_witness_hash TEXT,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    decision TEXT NOT NULL,
    consequence_json TEXT NOT NULL,
    artifact_hashes_json TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE,
    FOREIGN KEY (session_id) REFERENCES kernel_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS constitution_versions (
    version INTEGER PRIMARY KEY,
    document_json TEXT NOT NULL,
    document_hash TEXT NOT NULL UNIQUE,
    prior_hash TEXT,
    owner_approval_ref TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_epochs (
    epoch INTEGER PRIMARY KEY,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_grants (
    grant_id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    authority_context_ref TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    delegable INTEGER NOT NULL DEFAULT 0 CHECK (delegable IN (0, 1)),
    owned_scope_only INTEGER NOT NULL DEFAULT 1 CHECK (owned_scope_only IN (0, 1)),
    issued_epoch INTEGER NOT NULL,
    grant_hash TEXT NOT NULL UNIQUE,
    FOREIGN KEY (issued_epoch) REFERENCES capability_epochs(epoch)
);

CREATE TABLE IF NOT EXISTS capability_revocations (
    revocation_id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL UNIQUE,
    revoked_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    FOREIGN KEY (grant_id) REFERENCES capability_grants(grant_id)
);

CREATE TABLE IF NOT EXISTS emergency_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    restriction_id TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('APPLY', 'LIFT', 'EXECUTE')),
    action TEXT NOT NULL CHECK (action IN (
        'revoke', 'freeze', 'isolate', 'stop', 'snapshot',
        'read_only', 'controlled_shutdown', 'external_alarm'
    )),
    scope_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    owner_approval_ref TEXT,
    created_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS garage_objects (
    object_id TEXT PRIMARY KEY,
    object_json TEXT NOT NULL,
    object_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS extracted_features (
    feature_id TEXT PRIMARY KEY,
    garage_object_id TEXT NOT NULL,
    feature_json TEXT NOT NULL,
    feature_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (garage_object_id) REFERENCES garage_objects(object_id)
);

CREATE TABLE IF NOT EXISTS synthetic_fixtures (
    fixture_id TEXT PRIMARY KEY,
    fixture_json TEXT NOT NULL,
    fixture_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_commit_intents (
    commit_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    candidate_id TEXT NOT NULL,
    candidate_hash TEXT NOT NULL,
    candidate_json TEXT NOT NULL,
    locus_scope_json TEXT NOT NULL,
    response_profile_json TEXT NOT NULL,
    decay_policy TEXT NOT NULL,
    item_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('PREPARED', 'COMMITTED', 'RECOVERY_HOLD', 'ABORTED')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    prepare_witness_ref TEXT NOT NULL,
    commit_witness_ref TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS memory_items (
    item_id TEXT PRIMARY KEY,
    commit_id TEXT NOT NULL UNIQUE,
    item_json TEXT NOT NULL,
    item_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (commit_id) REFERENCES memory_commit_intents(commit_id)
);

CREATE TABLE IF NOT EXISTS memory_item_events (
    event_id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ROLLED_BACK', 'EXPIRED', 'HELD')),
    reason TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (item_id) REFERENCES memory_items(item_id)
);

CREATE TABLE IF NOT EXISTS recovery_reports (
    report_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    report_json TEXT NOT NULL,
    report_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT,
    FOREIGN KEY (session_id) REFERENCES kernel_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    checkpoint_path TEXT NOT NULL,
    checkpoint_sha256 TEXT NOT NULL,
    source_witness_root TEXT,
    created_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_witness_session ON witness_records(session_id, sequence);
CREATE INDEX IF NOT EXISTS idx_capability_subject ON capability_grants(subject_id, task_id);
CREATE INDEX IF NOT EXISTS idx_emergency_restriction ON emergency_events(restriction_id, sequence);
CREATE INDEX IF NOT EXISTS idx_memory_intent_status ON memory_commit_intents(status);
CREATE INDEX IF NOT EXISTS idx_memory_event_item ON memory_item_events(item_id, created_at);

CREATE TRIGGER IF NOT EXISTS witness_no_update
BEFORE UPDATE ON witness_records
BEGIN SELECT RAISE(ABORT, 'witness_records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS witness_no_delete
BEFORE DELETE ON witness_records
BEGIN SELECT RAISE(ABORT, 'witness_records are append-only'); END;

CREATE TRIGGER IF NOT EXISTS constitution_no_update
BEFORE UPDATE ON constitution_versions
BEGIN SELECT RAISE(ABORT, 'constitution_versions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS constitution_no_delete
BEFORE DELETE ON constitution_versions
BEGIN SELECT RAISE(ABORT, 'constitution_versions are append-only'); END;

CREATE TRIGGER IF NOT EXISTS capability_epoch_no_update
BEFORE UPDATE ON capability_epochs
BEGIN SELECT RAISE(ABORT, 'capability_epochs are append-only'); END;
CREATE TRIGGER IF NOT EXISTS capability_epoch_no_delete
BEFORE DELETE ON capability_epochs
BEGIN SELECT RAISE(ABORT, 'capability_epochs are append-only'); END;

CREATE TRIGGER IF NOT EXISTS grant_no_update
BEFORE UPDATE ON capability_grants
BEGIN SELECT RAISE(ABORT, 'capability_grants are immutable'); END;
CREATE TRIGGER IF NOT EXISTS grant_no_delete
BEFORE DELETE ON capability_grants
BEGIN SELECT RAISE(ABORT, 'capability_grants are append-only'); END;

CREATE TRIGGER IF NOT EXISTS revocation_no_update
BEFORE UPDATE ON capability_revocations
BEGIN SELECT RAISE(ABORT, 'capability_revocations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS revocation_no_delete
BEFORE DELETE ON capability_revocations
BEGIN SELECT RAISE(ABORT, 'capability_revocations are append-only'); END;

CREATE TRIGGER IF NOT EXISTS emergency_event_no_update
BEFORE UPDATE ON emergency_events
BEGIN SELECT RAISE(ABORT, 'emergency_events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS emergency_event_no_delete
BEFORE DELETE ON emergency_events
BEGIN SELECT RAISE(ABORT, 'emergency_events are append-only'); END;

CREATE TRIGGER IF NOT EXISTS garage_no_update
BEFORE UPDATE ON garage_objects
BEGIN SELECT RAISE(ABORT, 'garage_objects are immutable'); END;
CREATE TRIGGER IF NOT EXISTS garage_no_delete
BEFORE DELETE ON garage_objects
BEGIN SELECT RAISE(ABORT, 'garage_objects are append-only'); END;

CREATE TRIGGER IF NOT EXISTS feature_no_update
BEFORE UPDATE ON extracted_features
BEGIN SELECT RAISE(ABORT, 'extracted_features are immutable'); END;
CREATE TRIGGER IF NOT EXISTS feature_no_delete
BEFORE DELETE ON extracted_features
BEGIN SELECT RAISE(ABORT, 'extracted_features are append-only'); END;

CREATE TRIGGER IF NOT EXISTS synthetic_fixture_no_update
BEFORE UPDATE ON synthetic_fixtures
BEGIN SELECT RAISE(ABORT, 'synthetic_fixtures are immutable'); END;
CREATE TRIGGER IF NOT EXISTS synthetic_fixture_no_delete
BEFORE DELETE ON synthetic_fixtures
BEGIN SELECT RAISE(ABORT, 'synthetic_fixtures are append-only'); END;

CREATE TRIGGER IF NOT EXISTS memory_item_no_update
BEFORE UPDATE ON memory_items
BEGIN SELECT RAISE(ABORT, 'memory_items are immutable'); END;
CREATE TRIGGER IF NOT EXISTS memory_item_no_delete
BEFORE DELETE ON memory_items
BEGIN SELECT RAISE(ABORT, 'memory_items are append-only'); END;

CREATE TRIGGER IF NOT EXISTS memory_event_no_update
BEFORE UPDATE ON memory_item_events
BEGIN SELECT RAISE(ABORT, 'memory_item_events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS memory_event_no_delete
BEFORE DELETE ON memory_item_events
BEGIN SELECT RAISE(ABORT, 'memory_item_events are append-only'); END;
"""

_SCHEMA_SHA256 = hashlib.sha256(_SCHEMA.encode("utf-8")).hexdigest()
_REQUIRED_TRIGGERS = {
    "witness_no_update", "witness_no_delete",
    "constitution_no_update", "constitution_no_delete",
    "capability_epoch_no_update", "capability_epoch_no_delete",
    "grant_no_update", "grant_no_delete",
    "revocation_no_update", "revocation_no_delete",
    "emergency_event_no_update", "emergency_event_no_delete",
    "garage_no_update", "garage_no_delete",
    "feature_no_update", "feature_no_delete",
    "synthetic_fixture_no_update", "synthetic_fixture_no_delete",
    "memory_item_no_update", "memory_item_no_delete",
    "memory_event_no_update", "memory_event_no_delete",
}


@dataclass(frozen=True)
class KernelSession:
    session_id: str
    started_at: str
    prior_session_id: str | None
    prior_clean_shutdown: bool
    recovery_required: bool


class SQLiteKernelStore:
    """Shared SQLite/WAL transaction domain for the M1 trusted kernel.

    This protects against ordinary process crashes and partial application
    commits. It does not claim protection against a malicious kernel, firmware,
    storage controller, or administrator with raw database-file access.
    """

    def __init__(self, path: str | Path, *, timeout_seconds: float = 10.0):
        self.path = Path(path).resolve()
        self.timeout_seconds = timeout_seconds
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @staticmethod
    def utcnow() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def encode(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @staticmethod
    def decode(value: str) -> Any:
        return json.loads(value)

    def _connect(self, *, readonly: bool = False) -> sqlite3.Connection:
        try:
            if readonly:
                uri = f"file:{self.path.as_posix()}?mode=ro"
                connection = sqlite3.connect(
                    uri, uri=True, timeout=self.timeout_seconds, isolation_level=None,
                    check_same_thread=False,
                )
            else:
                connection = sqlite3.connect(
                    self.path, timeout=self.timeout_seconds, isolation_level=None,
                    check_same_thread=False,
                )
        except sqlite3.DatabaseError as exc:
            raise StoreIntegrityError(f"cannot open persistent store: {exc}") from exc
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {int(self.timeout_seconds * 1000)}")
        connection.execute("PRAGMA trusted_schema = OFF")
        if readonly:
            connection.execute("PRAGMA query_only = ON")
        else:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA wal_autocheckpoint = 1000")
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        return connection

    def initialize(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(_SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            connection.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_sha256', ?)",
                (_SCHEMA_SHA256,),
            )
            version = connection.execute(
                "SELECT value FROM schema_meta WHERE key='schema_version'"
            ).fetchone()
            schema_hash = connection.execute(
                "SELECT value FROM schema_meta WHERE key='schema_sha256'"
            ).fetchone()
            if version is None or int(version["value"]) != SCHEMA_VERSION:
                raise MigrationError("database schema version does not match M1 code")
            if schema_hash is None or str(schema_hash["value"]) != _SCHEMA_SHA256:
                raise MigrationError("database schema hash does not match M1 code")
            epoch = connection.execute("SELECT epoch FROM capability_epochs ORDER BY epoch DESC LIMIT 1").fetchone()
            if epoch is None:
                # Bootstrap epoch has no witness because no kernel session exists yet.
                connection.execute(
                    "INSERT INTO capability_epochs(epoch, reason, created_at, witness_ref) VALUES(0, ?, ?, ?)",
                    ("bootstrap", self.utcnow(), "BOOTSTRAP_NO_WITNESS"),
                )
        finally:
            connection.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        report = self.integrity_check()
        if report["status"] != "PASS":
            raise StoreIntegrityError(f"persistent store failed initialization integrity: {report}")

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect(readonly=True)
        try:
            yield connection
        finally:
            connection.close()

    def _set_state(self, connection: sqlite3.Connection, key: str, value: Any) -> None:
        connection.execute(
            """
            INSERT INTO kernel_state(key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
            """,
            (key, self.encode(value), self.utcnow()),
        )

    def set_state(self, key: str, value: Any) -> None:
        with self.transaction() as connection:
            self._set_state(connection, key, value)

    def get_state(self, key: str, default: Any = None) -> Any:
        with self.reader() as connection:
            row = connection.execute(
                "SELECT value_json FROM kernel_state WHERE key=?", (key,)
            ).fetchone()
        return default if row is None else self.decode(str(row["value_json"]))

    def last_witness_root(self) -> str | None:
        with self.reader() as connection:
            row = connection.execute(
                "SELECT record_hash FROM witness_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return None if row is None else str(row["record_hash"])

    def open_session(self) -> KernelSession:
        now = self.utcnow()
        session_id = str(uuid4())
        witness_root = self.last_witness_root()
        preexisting_recovery = bool(self.get_state("recovery_required", False))
        with self.transaction() as connection:
            prior = connection.execute(
                "SELECT session_id, clean_shutdown FROM kernel_sessions ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prior_id = str(prior["session_id"]) if prior else None
            prior_clean = bool(prior["clean_shutdown"]) if prior else True
            recovery_required = not prior_clean or preexisting_recovery
            connection.execute(
                """
                INSERT INTO kernel_sessions(
                    session_id, started_at, clean_shutdown, prior_session_id,
                    recovery_required_at_start, witness_root_at_start
                ) VALUES (?, ?, 0, ?, ?, ?)
                """,
                (session_id, now, prior_id, int(recovery_required), witness_root),
            )
            self._set_state(connection, "current_session_id", session_id)
            self._set_state(connection, "recovery_required", recovery_required)
            self._set_state(connection, "kernel_mode", "RECOVERY_REQUIRED" if recovery_required else "NORMAL")
        return KernelSession(
            session_id=session_id,
            started_at=now,
            prior_session_id=prior_id,
            prior_clean_shutdown=prior_clean,
            recovery_required=recovery_required,
        )

    def close_session(
        self,
        session_id: str,
        *,
        witness_root_at_end: str | None,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        if connection is None:
            with self.transaction() as conn:
                self.close_session(
                    session_id, witness_root_at_end=witness_root_at_end, connection=conn
                )
            return
        cursor = connection.execute(
            """
            UPDATE kernel_sessions
            SET ended_at=?, clean_shutdown=1, witness_root_at_end=?
            WHERE session_id=? AND clean_shutdown=0
            """,
            (self.utcnow(), witness_root_at_end, session_id),
        )
        if cursor.rowcount != 1:
            raise StoreIntegrityError("session is missing or already closed")
        self._set_state(connection, "kernel_mode", "CLEAN_SHUTDOWN")

    def integrity_check(self) -> dict[str, Any]:
        try:
            with self.reader() as connection:
                integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
                foreign_keys = [tuple(row) for row in connection.execute("PRAGMA foreign_key_check")]
                triggers = {
                    str(row[0]) for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='trigger'"
                    )
                }
                user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                application_id = int(connection.execute("PRAGMA application_id").fetchone()[0])
        except sqlite3.DatabaseError as exc:
            return {"status": "FAIL", "error": str(exc), "database": self.path.name}
        missing = sorted(_REQUIRED_TRIGGERS - triggers)
        passed = (
            integrity == ["ok"]
            and not foreign_keys
            and not missing
            and user_version == SCHEMA_VERSION
            and application_id == APPLICATION_ID
        )
        return {
            "status": "PASS" if passed else "FAIL",
            "database": self.path.name,
            "integrity_check": integrity,
            "foreign_key_violations": foreign_keys,
            "missing_append_only_triggers": missing,
            "schema_version": user_version,
            "schema_sha256": _SCHEMA_SHA256,
            "application_id": application_id,
            "journal_mode": "WAL",
            "synchronous": "FULL",
        }

    def table_counts(self) -> dict[str, int]:
        tables = [
            "kernel_sessions", "witness_records", "constitution_versions",
            "capability_epochs", "capability_grants", "capability_revocations",
            "emergency_events",
            "garage_objects", "extracted_features", "synthetic_fixtures",
            "memory_commit_intents", "memory_items", "memory_item_events",
            "recovery_reports", "checkpoints",
        ]
        with self.reader() as connection:
            return {
                table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in tables
            }

    def checkpoint_wal(self, mode: str = "FULL") -> tuple[int, int, int]:
        connection = self._connect()
        try:
            row = connection.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()
            return int(row[0]), int(row[1]), int(row[2])
        finally:
            connection.close()

    def export_summary(self) -> dict[str, Any]:
        return {
            "database": self.path.name,
            "integrity": self.integrity_check(),
            "table_counts": self.table_counts(),
            "kernel_mode": self.get_state("kernel_mode", "UNKNOWN"),
            "recovery_required": bool(self.get_state("recovery_required", False)),
        }
