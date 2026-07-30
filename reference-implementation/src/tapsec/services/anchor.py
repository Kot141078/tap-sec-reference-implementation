from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..errors import IdempotencyConflict, WitnessGapError
from ..ipc.crypto import (
    ed25519_sign,
    ed25519_verify,
    load_ed25519_private,
    load_ed25519_public,
    sha256_hex,
)
from ..ipc.protocol import IPCRequest
from .config import ServiceConfig
from .server import ServiceApplication
from .store import SQLiteServiceStore


ANCHOR_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS anchor_records (
    sequence INTEGER PRIMARY KEY,
    anchor_id TEXT NOT NULL UNIQUE,
    idempotency_key TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    witness_sequence INTEGER NOT NULL,
    witness_record_hash TEXT NOT NULL,
    witness_record_signature TEXT NOT NULL,
    prior_anchor_hash TEXT,
    anchor_hash TEXT NOT NULL UNIQUE,
    anchor_signature TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_anchor_witness_sequence
ON anchor_records(witness_sequence);

CREATE TRIGGER IF NOT EXISTS anchor_record_no_update
BEFORE UPDATE ON anchor_records
BEGIN SELECT RAISE(ABORT, 'anchor records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS anchor_record_no_delete
BEFORE DELETE ON anchor_records
BEGIN SELECT RAISE(ABORT, 'anchor records are append-only'); END;
"""


class HostAnchorService(ServiceApplication):
    service_id = "anchor"
    method_roles = {
        "append_root": {"witness-service", "test-harness"},
        "latest": {"witness-service", "owner", "inspector", "test-harness"},
        "verify": {"witness-service", "owner", "inspector", "test-harness"},
    }

    def __init__(self, config: ServiceConfig, store: SQLiteServiceStore):
        self.config = config
        self.store = store
        self.signing_key = load_ed25519_private(Path(config.response_signing_key_path))
        self.verification_key = self.signing_key.public_key()
        witness_pub = config.metadata.get("witness_record_public_key_path")
        if not witness_pub:
            raise ValueError("host anchor requires witness record public key")
        self.witness_verification_key = load_ed25519_public(Path(witness_pub))
        self.append_blocked = False
        try:
            self.verify_chain()
        except WitnessGapError:
            self.append_blocked = True

    @staticmethod
    def _receipt(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "sequence": int(row["sequence"]),
            "witness_sequence": int(row["witness_sequence"]),
            "witness_record_hash": str(row["witness_record_hash"]),
            "anchor_hash": str(row["anchor_hash"]),
            "anchor_signature": str(row["anchor_signature"]),
            "created_at": str(row["created_at"]),
        }

    def rpc_append_root(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        if self.append_blocked:
            raise WitnessGapError("host anchor append blocked after chain verification failure")
        required = {"witness_sequence", "witness_record_hash", "witness_record_signature"}
        missing = required - params.keys()
        if missing:
            raise ValueError(f"missing host-anchor fields: {sorted(missing)}")
        witness_sequence = int(params["witness_sequence"])
        witness_hash = str(params["witness_record_hash"])
        witness_signature = str(params["witness_record_signature"])
        ed25519_verify(
            self.witness_verification_key,
            {"record_hash": witness_hash},
            witness_signature,
        )
        idempotency_key = str(params.get("idempotency_key") or f"witness:{witness_sequence}")
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM anchor_records WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                if (
                    int(existing["witness_sequence"]) != witness_sequence
                    or str(existing["witness_record_hash"]) != witness_hash
                ):
                    raise IdempotencyConflict(
                        "host-anchor idempotency key reused with a different witness root"
                    )
                return self._receipt(existing)
            by_sequence = conn.execute(
                "SELECT * FROM anchor_records WHERE witness_sequence=?",
                (witness_sequence,),
            ).fetchone()
            if by_sequence is not None:
                if str(by_sequence["witness_record_hash"]) != witness_hash:
                    raise WitnessGapError(
                        "same witness sequence presented with a different record hash"
                    )
                return self._receipt(by_sequence)
            last = conn.execute(
                "SELECT * FROM anchor_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(last["sequence"]) + 1 if last else 0
            prior_hash = str(last["anchor_hash"]) if last else None
            if last is not None and witness_sequence <= int(last["witness_sequence"]):
                raise WitnessGapError("host anchor rejects witness-root sequence regression")
            body = {
                "anchor_id": str(uuid4()),
                "sequence": sequence,
                "idempotency_key": idempotency_key,
                "client_id": request.client_id,
                "witness_sequence": witness_sequence,
                "witness_record_hash": witness_hash,
                "witness_record_signature": witness_signature,
                "prior_anchor_hash": prior_hash,
                "created_at": self.store.utcnow(),
            }
            anchor_hash = sha256_hex(body)
            anchor_signature = ed25519_sign(
                self.signing_key,
                {"anchor_hash": anchor_hash},
            )
            conn.execute(
                """
                INSERT INTO anchor_records(
                    sequence,anchor_id,idempotency_key,client_id,witness_sequence,
                    witness_record_hash,witness_record_signature,prior_anchor_hash,
                    anchor_hash,anchor_signature,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    sequence,
                    body["anchor_id"],
                    idempotency_key,
                    request.client_id,
                    witness_sequence,
                    witness_hash,
                    witness_signature,
                    prior_hash,
                    anchor_hash,
                    anchor_signature,
                    body["created_at"],
                ),
            )
            row = conn.execute(
                "SELECT * FROM anchor_records WHERE sequence=?", (sequence,)
            ).fetchone()
        assert row is not None
        return self._receipt(row)

    def rpc_latest(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        with self.store.reader() as conn:
            row = conn.execute(
                "SELECT * FROM anchor_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return {
            "found": row is not None,
            "receipt": self._receipt(row) if row is not None else None,
        }

    def verify_chain(self) -> bool:
        previous_anchor: str | None = None
        previous_witness_sequence = -1
        with self.store.reader() as conn:
            rows = conn.execute("SELECT * FROM anchor_records ORDER BY sequence").fetchall()
        for expected, row in enumerate(rows):
            if int(row["sequence"]) != expected:
                raise WitnessGapError(f"anchor sequence gap at {expected}")
            if row["prior_anchor_hash"] != previous_anchor:
                raise WitnessGapError(f"anchor predecessor mismatch at {expected}")
            witness_sequence = int(row["witness_sequence"])
            if witness_sequence <= previous_witness_sequence:
                raise WitnessGapError(f"anchored witness sequence regression at {expected}")
            try:
                ed25519_verify(
                    self.witness_verification_key,
                    {"record_hash": str(row["witness_record_hash"])},
                    str(row["witness_record_signature"]),
                )
            except Exception as exc:
                raise WitnessGapError(
                    f"anchored witness signature mismatch at {expected}"
                ) from exc
            body = {
                "anchor_id": str(row["anchor_id"]),
                "sequence": int(row["sequence"]),
                "idempotency_key": str(row["idempotency_key"]),
                "client_id": str(row["client_id"]),
                "witness_sequence": witness_sequence,
                "witness_record_hash": str(row["witness_record_hash"]),
                "witness_record_signature": str(row["witness_record_signature"]),
                "prior_anchor_hash": row["prior_anchor_hash"],
                "created_at": str(row["created_at"]),
            }
            if sha256_hex(body) != str(row["anchor_hash"]):
                raise WitnessGapError(f"anchor hash mismatch at {expected}")
            try:
                ed25519_verify(
                    self.verification_key,
                    {"anchor_hash": str(row["anchor_hash"])},
                    str(row["anchor_signature"]),
                )
            except Exception as exc:
                raise WitnessGapError(
                    f"anchor signature mismatch at {expected}"
                ) from exc
            previous_anchor = str(row["anchor_hash"])
            previous_witness_sequence = witness_sequence
        self.append_blocked = False
        return True

    def rpc_verify(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        try:
            self.verify_chain()
            return {"status": "HEALTHY", "valid": True}
        except WitnessGapError as exc:
            self.append_blocked = True
            return {"status": "FAILED", "valid": False, "error": str(exc)}

    def health(self) -> dict[str, Any]:
        verification = self.rpc_verify(
            {},
            request=IPCRequest(
                client_id="health-internal",
                role="inspector",
                service="anchor",
                method="verify",
                sequence=1,
            ),
        )
        latest = self.rpc_latest(
            {},
            request=IPCRequest(
                client_id="health-internal",
                role="inspector",
                service="anchor",
                method="latest",
                sequence=1,
            ),
        )
        with self.store.reader() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM anchor_records").fetchone()[0])
        return {
            "service": self.service_id,
            "pid": os.getpid(),
            "status": verification["status"],
            "records": count,
            "latest": latest,
            "store": self.store.summary(),
            "external_a3a4_claim": False,
            "host_local_distinct_uid_claim": True,
        }


def build_anchor_service(config: ServiceConfig) -> tuple[SQLiteServiceStore, HostAnchorService]:
    store = SQLiteServiceStore(
        config.database_path,
        schema=ANCHOR_SCHEMA,
        synchronous="NORMAL" if config.test_mode else "FULL",
    )
    return store, HostAnchorService(config, store)
