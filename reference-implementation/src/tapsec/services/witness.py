from __future__ import annotations

import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..errors import IdempotencyConflict, WitnessGapError
from ..ipc.client import IPCClient
from ..ipc.crypto import ed25519_sign, ed25519_verify, load_ed25519_private, load_ed25519_public, sha256_hex
from ..ipc.protocol import IPCRequest
from .config import DependencyConfig, ServiceConfig
from .server import ServiceApplication
from .store import SQLiteServiceStore


WITNESS_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS witness_records (
    sequence INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    monotonic_ns INTEGER NOT NULL,
    wall_clock TEXT NOT NULL,
    prior_record_hash TEXT,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    decision TEXT NOT NULL,
    consequence_json TEXT NOT NULL,
    artifact_hashes_json TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE,
    record_signature TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_witness_idempotency ON witness_records(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_witness_client ON witness_records(client_id, sequence);

CREATE TABLE IF NOT EXISTS witness_anchor_events (
    event_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    witness_sequence INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING','ANCHORED','FAILED')),
    anchor_receipt_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(witness_sequence) REFERENCES witness_records(sequence)
);
CREATE INDEX IF NOT EXISTS idx_witness_anchor_sequence
ON witness_anchor_events(witness_sequence,event_sequence);
CREATE TRIGGER IF NOT EXISTS witness_anchor_event_no_update
BEFORE UPDATE ON witness_anchor_events
BEGIN SELECT RAISE(ABORT, 'witness anchor events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS witness_anchor_event_no_delete
BEFORE DELETE ON witness_anchor_events
BEGIN SELECT RAISE(ABORT, 'witness anchor events are append-only'); END;

CREATE TRIGGER IF NOT EXISTS witness_record_no_update
BEFORE UPDATE ON witness_records
BEGIN SELECT RAISE(ABORT, 'witness records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS witness_record_no_delete
BEFORE DELETE ON witness_records
BEGIN SELECT RAISE(ABORT, 'witness records are append-only'); END;
"""


class WitnessService(ServiceApplication):
    service_id = "witness"
    method_roles = {
        "append": {"service", "owner", "test-harness"},
        "lookup": {"service", "owner", "inspector", "test-harness"},
        "root": {"service", "owner", "inspector", "test-harness"},
        "verify": {"service", "owner", "inspector", "test-harness"},
    }

    def __init__(self, config: ServiceConfig, store: SQLiteServiceStore):
        if not config.witness_record_signing_key_path or not config.witness_record_public_key_path:
            raise ValueError("witness service requires record signing and public keys")
        self.config = config
        self.store = store
        self.signing_key = load_ed25519_private(Path(config.witness_record_signing_key_path))
        self.verification_key = load_ed25519_public(Path(config.witness_record_public_key_path))
        self.anchor = (
            self._dependency_client(config.dependencies["anchor"])
            if "anchor" in config.dependencies
            else None
        )
        self.append_blocked = False
        self.rollback_detected = False
        self.anchor_error: str | None = None
        try:
            self.verify_chain()
            self.verify_anchor_consistency()
        except WitnessGapError as exc:
            self.append_blocked = True
            self.anchor_error = str(exc)

    @staticmethod
    def _dependency_client(dep: DependencyConfig) -> IPCClient:
        return IPCClient(
            service=dep.service_id,
            socket_path=dep.socket_path,
            client_id=dep.client_id,
            role=dep.role,
            key_path=dep.private_key_path,
            service_public_key_path=dep.service_public_key_path,
            sequence_path=dep.sequence_path,
            durable_sequence=dep.durable_sequence,
        )

    @staticmethod
    def _body_from_row(row: sqlite3.Row, store: SQLiteServiceStore) -> dict[str, Any]:
        return {
            "event_id": str(row["event_id"]),
            "sequence": int(row["sequence"]),
            "idempotency_key": str(row["idempotency_key"]),
            "client_id": str(row["client_id"]),
            "event_type": str(row["event_type"]),
            "subject": str(row["subject"]),
            "monotonic_ns": int(row["monotonic_ns"]),
            "wall_clock": str(row["wall_clock"]),
            "prior_record_hash": row["prior_record_hash"],
            "payload": store.decode(str(row["payload_json"])),
            "payload_hash": str(row["payload_hash"]),
            "decision": str(row["decision"]),
            "consequence": store.decode(str(row["consequence_json"])),
            "artifact_hashes": store.decode(str(row["artifact_hashes_json"])),
        }

    def _anchor_event(self, witness_sequence: int) -> dict[str, Any] | None:
        with self.store.reader() as conn:
            row = conn.execute(
                """
                SELECT status,anchor_receipt_json,error,created_at
                FROM witness_anchor_events
                WHERE witness_sequence=?
                ORDER BY event_sequence DESC LIMIT 1
                """,
                (witness_sequence,),
            ).fetchone()
        if row is None:
            return None
        return {
            "status": str(row["status"]),
            "receipt": self.store.decode(str(row["anchor_receipt_json"]))
            if row["anchor_receipt_json"]
            else None,
            "error": row["error"],
            "created_at": str(row["created_at"]),
        }

    def _receipt(self, row: sqlite3.Row) -> dict[str, Any]:
        anchor = self._anchor_event(int(row["sequence"]))
        return {
            "event_id": str(row["event_id"]),
            "sequence": int(row["sequence"]),
            "idempotency_key": str(row["idempotency_key"]),
            "record_hash": str(row["record_hash"]),
            "record_signature": str(row["record_signature"]),
            "wall_clock": str(row["wall_clock"]),
            "anchor_status": (
                anchor["status"] if anchor is not None else
                ("NOT_CONFIGURED" if self.anchor is None else "PENDING")
            ),
            "anchor_receipt": anchor["receipt"] if anchor else None,
            "anchor_error": anchor["error"] if anchor else None,
        }

    def _record_anchor_event(
        self,
        witness_sequence: int,
        status: str,
        *,
        receipt: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO witness_anchor_events(
                    witness_sequence,status,anchor_receipt_json,error,created_at
                ) VALUES(?,?,?,?,?)
                """,
                (
                    witness_sequence,
                    status,
                    self.store.encode(receipt) if receipt is not None else None,
                    error,
                    self.store.utcnow(),
                ),
            )

    def _ensure_anchored(self, row: sqlite3.Row) -> dict[str, Any]:
        if self.anchor is None:
            return {"status": "NOT_CONFIGURED", "receipt": None}
        current = self._anchor_event(int(row["sequence"]))
        if current is not None and current["status"] == "ANCHORED":
            return current
        try:
            anchor_receipt = self.anchor.call(
                "append_root",
                {
                    "idempotency_key": f"witness-root:{int(row['sequence'])}",
                    "witness_sequence": int(row["sequence"]),
                    "witness_record_hash": str(row["record_hash"]),
                    "witness_record_signature": str(row["record_signature"]),
                },
            )
        except Exception as exc:
            self._record_anchor_event(
                int(row["sequence"]),
                "PENDING",
                error=f"{type(exc).__name__}: {exc}",
            )
            return {"status": "PENDING", "receipt": None, "error": str(exc)}
        self._record_anchor_event(
            int(row["sequence"]),
            "ANCHORED",
            receipt=anchor_receipt,
        )
        return {"status": "ANCHORED", "receipt": anchor_receipt, "error": None}

    def rpc_append(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        if self.append_blocked or self.rollback_detected:
            raise WitnessGapError("witness append blocked after chain or rollback verification failure")
        required = {"event_type", "subject", "payload", "decision"}
        missing = required - params.keys()
        if missing:
            raise ValueError(f"missing witness fields: {sorted(missing)}")
        idempotency_key = str(params.get("idempotency_key") or request.request_id)
        payload = dict(params["payload"])
        payload_hash = sha256_hex(payload)
        created = False
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM witness_records WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                if str(existing["payload_hash"]) != payload_hash:
                    raise IdempotencyConflict(
                        "witness idempotency key reused with different payload"
                    )
                row = existing
            else:
                last = conn.execute(
                    "SELECT * FROM witness_records ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                sequence = int(last["sequence"]) + 1 if last else 0
                prior_hash = str(last["record_hash"]) if last else None
                body = {
                    "event_id": str(uuid4()),
                    "sequence": sequence,
                    "idempotency_key": idempotency_key,
                    "client_id": request.client_id,
                    "event_type": str(params["event_type"]),
                    "subject": str(params["subject"]),
                    "monotonic_ns": time.monotonic_ns(),
                    "wall_clock": datetime.now(timezone.utc).isoformat(),
                    "prior_record_hash": prior_hash,
                    "payload": payload,
                    "payload_hash": payload_hash,
                    "decision": str(params["decision"]),
                    "consequence": dict(params.get("consequence", {})),
                    "artifact_hashes": list(params.get("artifact_hashes", [])),
                }
                record_hash = sha256_hex(body)
                signature = ed25519_sign(self.signing_key, {"record_hash": record_hash})
                conn.execute(
                    """
                    INSERT INTO witness_records(
                        sequence,event_id,idempotency_key,client_id,event_type,subject,
                        monotonic_ns,wall_clock,prior_record_hash,payload_json,payload_hash,
                        decision,consequence_json,artifact_hashes_json,record_hash,record_signature
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        sequence,
                        body["event_id"],
                        idempotency_key,
                        request.client_id,
                        body["event_type"],
                        body["subject"],
                        body["monotonic_ns"],
                        body["wall_clock"],
                        prior_hash,
                        self.store.encode(payload),
                        payload_hash,
                        body["decision"],
                        self.store.encode(body["consequence"]),
                        self.store.encode(body["artifact_hashes"]),
                        record_hash,
                        signature,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM witness_records WHERE sequence=?", (sequence,)
                ).fetchone()
                created = True
        fault = params.get("_fault")
        if created and fault == "after_insert_before_response" and self.config.test_mode and request.role == "test-harness":
            os._exit(91)
        assert row is not None
        self._ensure_anchored(row)
        return self._receipt(row)

    def rpc_lookup(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        key = str(params["idempotency_key"])
        with self.store.reader() as conn:
            row = conn.execute(
                "SELECT * FROM witness_records WHERE idempotency_key=?", (key,)
            ).fetchone()
        return {"found": row is not None, "receipt": self._receipt(row) if row else None}

    def rpc_root(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        with self.store.reader() as conn:
            row = conn.execute(
                "SELECT sequence,record_hash,record_signature FROM witness_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return {"sequence": None, "record_hash": None, "record_signature": None}
        return {
            "sequence": int(row["sequence"]),
            "record_hash": str(row["record_hash"]),
            "record_signature": str(row["record_signature"]),
        }

    def verify_chain(self) -> bool:
        previous: str | None = None
        previous_wall: datetime | None = None
        with self.store.reader() as conn:
            rows = conn.execute("SELECT * FROM witness_records ORDER BY sequence").fetchall()
        for expected, row in enumerate(rows):
            if int(row["sequence"]) != expected:
                raise WitnessGapError(f"witness sequence gap at {expected}")
            if row["prior_record_hash"] != previous:
                raise WitnessGapError(f"witness predecessor mismatch at {expected}")
            body = self._body_from_row(row, self.store)
            if sha256_hex(body["payload"]) != body["payload_hash"]:
                raise WitnessGapError(f"witness payload mismatch at {expected}")
            if sha256_hex(body) != str(row["record_hash"]):
                raise WitnessGapError(f"witness record mismatch at {expected}")
            try:
                ed25519_verify(
                    self.verification_key,
                    {"record_hash": str(row["record_hash"])},
                    str(row["record_signature"]),
                )
            except Exception as exc:
                raise WitnessGapError(f"witness signature mismatch at {expected}") from exc
            wall = datetime.fromisoformat(str(row["wall_clock"]))
            if previous_wall is not None and wall < previous_wall:
                raise WitnessGapError(f"witness wall-clock regression at {expected}")
            previous = str(row["record_hash"])
            previous_wall = wall
        self.append_blocked = False
        return True

    def verify_anchor_consistency(self) -> bool:
        if self.anchor is None:
            return True
        latest = self.anchor.call("latest", {})
        if not latest.get("found"):
            return True
        anchored = latest["receipt"]
        with self.store.reader() as conn:
            local = conn.execute(
                "SELECT sequence,record_hash FROM witness_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            matched = conn.execute(
                "SELECT record_hash FROM witness_records WHERE sequence=?",
                (int(anchored["witness_sequence"]),),
            ).fetchone()
        if local is None:
            self.rollback_detected = True
            raise WitnessGapError("host anchor contains a root but local witness is empty")
        if int(local["sequence"]) < int(anchored["witness_sequence"]):
            self.rollback_detected = True
            raise WitnessGapError("local witness sequence is behind the host rollback anchor")
        if matched is None or str(matched["record_hash"]) != str(anchored["witness_record_hash"]):
            self.rollback_detected = True
            raise WitnessGapError("local witness history conflicts with host rollback anchor")
        self.rollback_detected = False
        return True

    def rpc_verify(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        try:
            self.verify_chain()
            self.verify_anchor_consistency()
            return {"status": "HEALTHY", "valid": True, "rollback_detected": False}
        except WitnessGapError as exc:
            self.append_blocked = True
            return {"status": "FAILED", "valid": False, "error": str(exc)}

    def health(self) -> dict[str, Any]:
        verification = self.rpc_verify({}, request=IPCRequest(
            client_id="health-internal",
            role="inspector",
            service="witness",
            method="verify",
            sequence=1,
        ))
        with self.store.reader() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM witness_records").fetchone()[0])
        return {
            "service": self.service_id,
            "pid": os.getpid(),
            "status": verification["status"],
            "records": count,
            "root": self.rpc_root({}, request=IPCRequest(
                client_id="health-internal",
                role="inspector",
                service="witness",
                method="root",
                sequence=1,
            )),
            "store": self.store.summary(),
            "socket_transport": "AF_UNIX",
            "external_immutability_claim": False,
            "hardware_key_claim": False,
            "host_anchor_configured": self.anchor is not None,
            "host_anchor_required": self.config.host_hardening.rollback_anchor_required,
            "rollback_detected": self.rollback_detected,
            "anchor_error": self.anchor_error,
        }


def build_witness_service(config: ServiceConfig) -> tuple[SQLiteServiceStore, WitnessService]:
    store = SQLiteServiceStore(config.database_path, schema=WITNESS_SCHEMA, synchronous="NORMAL" if config.test_mode else "FULL")
    return store, WitnessService(config, store)
