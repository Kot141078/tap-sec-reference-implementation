from __future__ import annotations

import os
from typing import Any, Callable
from uuid import uuid4

from ..errors import IPCUnavailable, ServiceRecoveryRequired
from ..ipc.client import IPCClient
from ..ipc.crypto import sha256_hex
from ..ipc.protocol import IPCRequest
from ..m4.coordinator import require_coordinator_token
from .config import DependencyConfig, ServiceConfig
from .server import ServiceApplication
from .store import SQLiteServiceStore
from .witness_gate import require_anchored_witness


M4_COORDINATOR_INTEGRATION = {
    "service_id": "memory",
    "coordinator": "memory admission and rollback require coordinator commit tokens in M4 v0.3 deployment adapters",
    "direct_mutation_bypass_allowed": False,
}


MEMORY_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS memory_intents (
    intent_id TEXT PRIMARY KEY,
    mutation_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'PREPARED','WITNESSED','COMMITTED','ABORTED','WITNESS_HOLD','RECOVERY_HOLD'
    )),
    witness_idempotency_key TEXT NOT NULL UNIQUE,
    witness_receipt_json TEXT,
    owner_resolution_ref TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS garage_objects (
    object_id TEXT PRIMARY KEY,
    content_hash TEXT NOT NULL,
    provenance_status TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    object_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS extracted_features (
    feature_id TEXT PRIMARY KEY,
    garage_object_id TEXT NOT NULL,
    feature_class TEXT NOT NULL,
    feature_json TEXT NOT NULL,
    feature_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(garage_object_id) REFERENCES garage_objects(object_id),
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS synthetic_fixtures (
    fixture_id TEXT PRIMARY KEY,
    source_feature_refs_json TEXT NOT NULL,
    passed INTEGER NOT NULL CHECK(passed IN (0,1)),
    owned_systems_only INTEGER NOT NULL CHECK(owned_systems_only IN (0,1)),
    fixture_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS memory_candidates (
    candidate_id TEXT PRIMARY KEY,
    feature_refs_json TEXT NOT NULL,
    fixture_refs_json TEXT NOT NULL,
    provenance TEXT NOT NULL,
    rollback_ref TEXT NOT NULL,
    requested_scope_json TEXT NOT NULL,
    quorum_votes_json TEXT NOT NULL,
    witness_complete INTEGER NOT NULL CHECK(witness_complete IN (0,1)),
    candidate_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS memory_items (
    item_id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL UNIQUE,
    locus_scope_json TEXT NOT NULL,
    response_profile_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','ROLLED_BACK','HELD')),
    item_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(candidate_id) REFERENCES memory_candidates(candidate_id),
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS memory_item_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','ROLLED_BACK','HELD')),
    reason TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(item_id) REFERENCES memory_items(item_id),
    FOREIGN KEY(intent_id) REFERENCES memory_intents(intent_id)
);

CREATE TRIGGER IF NOT EXISTS m2_garage_no_update BEFORE UPDATE ON garage_objects BEGIN SELECT RAISE(ABORT,'garage immutable'); END;
CREATE TRIGGER IF NOT EXISTS m2_garage_no_delete BEFORE DELETE ON garage_objects BEGIN SELECT RAISE(ABORT,'garage append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_feature_no_update BEFORE UPDATE ON extracted_features BEGIN SELECT RAISE(ABORT,'feature immutable'); END;
CREATE TRIGGER IF NOT EXISTS m2_feature_no_delete BEFORE DELETE ON extracted_features BEGIN SELECT RAISE(ABORT,'feature append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_fixture_no_update BEFORE UPDATE ON synthetic_fixtures BEGIN SELECT RAISE(ABORT,'fixture immutable'); END;
CREATE TRIGGER IF NOT EXISTS m2_fixture_no_delete BEFORE DELETE ON synthetic_fixtures BEGIN SELECT RAISE(ABORT,'fixture append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_candidate_no_update BEFORE UPDATE ON memory_candidates BEGIN SELECT RAISE(ABORT,'candidate immutable'); END;
CREATE TRIGGER IF NOT EXISTS m2_candidate_no_delete BEFORE DELETE ON memory_candidates BEGIN SELECT RAISE(ABORT,'candidate append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_item_no_update BEFORE UPDATE ON memory_items BEGIN SELECT RAISE(ABORT,'memory item immutable'); END;
CREATE TRIGGER IF NOT EXISTS m2_item_no_delete BEFORE DELETE ON memory_items BEGIN SELECT RAISE(ABORT,'memory item append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_item_event_no_update BEFORE UPDATE ON memory_item_events BEGIN SELECT RAISE(ABORT,'memory events append-only'); END;
CREATE TRIGGER IF NOT EXISTS m2_item_event_no_delete BEFORE DELETE ON memory_item_events BEGIN SELECT RAISE(ABORT,'memory events append-only'); END;
"""


class MemoryService(ServiceApplication):
    service_id = "memory"
    method_roles = {
        "stage_garage": {"runtime", "owner", "test-harness"},
        "extract_feature": {"verifier", "owner", "test-harness"},
        "register_fixture": {"verifier", "owner", "test-harness"},
        "prepare_candidate": {"verifier", "owner", "test-harness"},
        "commit_candidate": {"owner", "test-harness"},
        "rollback_item": {"owner", "test-harness"},
        "list_items": {"owner", "inspector", "test-harness"},
        "list_intents": {"owner", "inspector", "test-harness"},
        "resolve_intent": {"owner", "test-harness"},
    }

    def __init__(self, config: ServiceConfig, store: SQLiteServiceStore):
        self.config = config
        self.store = store
        self.witness = self._dependency_client(config.dependencies["witness"])
        self._initialize()
        self._recover_pending()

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


    def _witness_call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return require_anchored_witness(
            self.witness.call(method, params),
            self.config,
            method=method,
        )

    def _initialize(self) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO service_meta(key,value_json,updated_at) VALUES('recovery_required','false',?)",
                (self.store.utcnow(),),
            )

    @staticmethod
    def _set_recovery(conn: Any, value: bool) -> None:
        conn.execute(
            """
            INSERT INTO service_meta(key,value_json,updated_at)
            VALUES('recovery_required',?,?)
            ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at
            """,
            ("true" if value else "false", SQLiteServiceStore.utcnow()),
        )

    @property
    def recovery_required(self) -> bool:
        return bool(self.store.get_meta("recovery_required", False))

    def _recover_pending(self) -> None:
        with self.store.transaction() as conn:
            count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM memory_intents WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD')"
                ).fetchone()[0]
            )
            if count:
                conn.execute(
                    "UPDATE memory_intents SET status='RECOVERY_HOLD',updated_at=? WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD')",
                    (self.store.utcnow(),),
                )
                self._set_recovery(conn, True)

    def _intent_result(self, row: Any) -> dict[str, Any]:
        return {
            "intent_id": str(row["intent_id"]),
            "kind": str(row["mutation_kind"]),
            "status": str(row["status"]),
            "error": row["error"],
            "witness_receipt": self.store.decode(str(row["witness_receipt_json"]))
            if row["witness_receipt_json"]
            else None,
        }

    def _mutate(
        self,
        *,
        request: IPCRequest,
        kind: str,
        payload: dict[str, Any],
        commit: Callable[[Any, dict[str, Any]], dict[str, Any]],
        fault: str | None = None,
    ) -> dict[str, Any]:
        if self.recovery_required:
            raise ServiceRecoveryRequired("memory service has unresolved admission intent")
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM memory_intents WHERE intent_id=?", (request.request_id,)
            ).fetchone()
            if existing is not None:
                return self._intent_result(existing)
            conn.execute(
                """
                INSERT INTO memory_intents(
                    intent_id,mutation_kind,payload_json,payload_hash,status,
                    witness_idempotency_key,created_at,updated_at
                ) VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    request.request_id,
                    kind,
                    self.store.encode(payload),
                    sha256_hex(payload),
                    "PREPARED",
                    f"memory:{kind}:{request.request_id}",
                    self.store.utcnow(),
                    self.store.utcnow(),
                ),
            )
        if fault == "after_intent_before_witness" and self.config.test_mode and request.role == "test-harness":
            os._exit(96)
        try:
            receipt = self._witness_call(
                "append",
                {
                    "idempotency_key": f"memory:{kind}:{request.request_id}",
                    "event_type": f"memory_{kind}",
                    "subject": request.client_id,
                    "payload": payload,
                    "decision": "ACCEPT",
                    "consequence": {},
                    "artifact_hashes": [sha256_hex(payload)],
                },
            )
        except IPCUnavailable as exc:
            with self.store.transaction() as conn:
                conn.execute(
                    "UPDATE memory_intents SET status='WITNESS_HOLD',error=?,updated_at=? WHERE intent_id=?",
                    (str(exc), self.store.utcnow(), request.request_id),
                )
                self._set_recovery(conn, True)
            return {"status": "WITNESS_HOLD", "committed": False}
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE memory_intents SET status='WITNESSED',witness_receipt_json=?,updated_at=? WHERE intent_id=?",
                (self.store.encode(receipt), self.store.utcnow(), request.request_id),
            )
        if fault == "after_witness_before_commit" and self.config.test_mode and request.role == "test-harness":
            os._exit(97)
        with self.store.transaction() as conn:
            result = commit(conn, receipt)
            conn.execute(
                "UPDATE memory_intents SET status='COMMITTED',updated_at=? WHERE intent_id=?",
                (self.store.utcnow(), request.request_id),
            )
        return {"status": "COMMITTED", "committed": True, "witness_receipt": receipt, **result}

    def rpc_stage_garage(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {
            "object_id": str(params.get("object_id") or f"garage-{uuid4()}"),
            "content_hash": str(params["content_hash"]),
            "provenance_status": str(params.get("provenance_status", "UNKNOWN")),
            "metadata": dict(params.get("metadata", {})),
        }
        if len(payload["content_hash"]) != 64:
            raise ValueError("garage object uses SHA-256 content hash, not raw payload")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            body = {**payload, "created_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO garage_objects(
                    object_id,content_hash,provenance_status,metadata_json,
                    object_hash,witness_ref,intent_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    payload["object_id"],
                    payload["content_hash"],
                    payload["provenance_status"],
                    self.store.encode(payload["metadata"]),
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                    body["created_at"],
                ),
            )
            return {"garage_object": payload}

        return self._mutate(request=request, kind="stage_garage", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_extract_feature(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {
            "feature_id": str(params.get("feature_id") or f"feature-{uuid4()}"),
            "garage_object_id": str(params["garage_object_id"]),
            "feature_class": str(params["feature_class"]),
            "feature": dict(params.get("feature", {})),
        }
        if payload["feature"].get("raw_payload_present") is True:
            raise ValueError("digestion output cannot preserve raw hostile payload")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            if conn.execute("SELECT 1 FROM garage_objects WHERE object_id=?", (payload["garage_object_id"],)).fetchone() is None:
                raise KeyError(payload["garage_object_id"])
            body = {**payload, "created_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO extracted_features(
                    feature_id,garage_object_id,feature_class,feature_json,
                    feature_hash,witness_ref,intent_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    payload["feature_id"],
                    payload["garage_object_id"],
                    payload["feature_class"],
                    self.store.encode(payload["feature"]),
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                    body["created_at"],
                ),
            )
            return {"feature": payload}

        return self._mutate(request=request, kind="extract_feature", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_register_fixture(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {
            "fixture_id": str(params.get("fixture_id") or f"fixture-{uuid4()}"),
            "source_feature_refs": sorted(set(params.get("source_feature_refs", []))),
            "passed": bool(params.get("passed", False)),
            "owned_systems_only": bool(params.get("owned_systems_only", False)),
        }
        if not payload["source_feature_refs"]:
            raise ValueError("synthetic fixture requires extracted feature provenance")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            for feature_id in payload["source_feature_refs"]:
                if conn.execute("SELECT 1 FROM extracted_features WHERE feature_id=?", (feature_id,)).fetchone() is None:
                    raise KeyError(feature_id)
            body = {**payload, "created_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO synthetic_fixtures(
                    fixture_id,source_feature_refs_json,passed,owned_systems_only,
                    fixture_hash,witness_ref,intent_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    payload["fixture_id"],
                    self.store.encode(payload["source_feature_refs"]),
                    int(payload["passed"]),
                    int(payload["owned_systems_only"]),
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                    body["created_at"],
                ),
            )
            return {"fixture": payload}

        return self._mutate(request=request, kind="register_fixture", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_prepare_candidate(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {
            "candidate_id": str(params.get("candidate_id") or f"candidate-{uuid4()}"),
            "feature_refs": sorted(set(params.get("feature_refs", []))),
            "fixture_refs": sorted(set(params.get("fixture_refs", []))),
            "provenance": str(params.get("provenance", "UNKNOWN")),
            "rollback_ref": str(params.get("rollback_ref", "")),
            "requested_scope": sorted(set(params.get("requested_scope", []))),
            "quorum_votes": sorted(set(params.get("quorum_votes", []))),
            "witness_complete": bool(params.get("witness_complete", False)),
        }
        if not payload["feature_refs"] or not payload["fixture_refs"]:
            raise ValueError("candidate requires feature and synthetic fixture refs")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            for feature_id in payload["feature_refs"]:
                if conn.execute("SELECT 1 FROM extracted_features WHERE feature_id=?", (feature_id,)).fetchone() is None:
                    raise KeyError(feature_id)
            for fixture_id in payload["fixture_refs"]:
                row = conn.execute("SELECT * FROM synthetic_fixtures WHERE fixture_id=?", (fixture_id,)).fetchone()
                if row is None or not int(row["passed"]) or not int(row["owned_systems_only"]):
                    raise ValueError(f"fixture {fixture_id} is not admissible")
            body = {**payload, "created_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO memory_candidates(
                    candidate_id,feature_refs_json,fixture_refs_json,provenance,
                    rollback_ref,requested_scope_json,quorum_votes_json,witness_complete,
                    candidate_hash,witness_ref,intent_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    payload["candidate_id"],
                    self.store.encode(payload["feature_refs"]),
                    self.store.encode(payload["fixture_refs"]),
                    payload["provenance"],
                    payload["rollback_ref"],
                    self.store.encode(payload["requested_scope"]),
                    self.store.encode(payload["quorum_votes"]),
                    int(payload["witness_complete"]),
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                    body["created_at"],
                ),
            )
            return {"candidate": payload}

        return self._mutate(request=request, kind="prepare_candidate", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_commit_candidate(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        candidate_id = str(params["candidate_id"])
        payload = {
            "candidate_id": candidate_id,
            "item_id": str(params.get("item_id") or f"immune-{uuid4()}"),
            "locus_scope": sorted(set(params.get("locus_scope", []))),
            "response_profile": sorted(set(params.get("response_profile", []))),
        }
        if not payload["locus_scope"]:
            raise ValueError("immune memory item requires bounded antigenic locus")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM memory_candidates WHERE candidate_id=?", (candidate_id,)).fetchone()
            if row is None:
                raise KeyError(candidate_id)
            votes = set(self.store.decode(str(row["quorum_votes_json"])))
            if str(row["provenance"]) != "ADMISSIBLE":
                raise ValueError("candidate provenance is not admissible")
            if not str(row["rollback_ref"]):
                raise ValueError("candidate has no rollback")
            if not int(row["witness_complete"]):
                raise ValueError("candidate witness incomplete")
            if not {"human", "independent-verifier"}.issubset(votes):
                raise ValueError("candidate lacks independent 2-of-3 floor")
            body = {**payload, "status": "ACTIVE", "created_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO memory_items(
                    item_id,candidate_id,locus_scope_json,response_profile_json,status,
                    item_hash,witness_ref,intent_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    payload["item_id"],
                    candidate_id,
                    self.store.encode(payload["locus_scope"]),
                    self.store.encode(payload["response_profile"]),
                    "ACTIVE",
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                    body["created_at"],
                ),
            )
            conn.execute(
                "INSERT INTO memory_item_events(item_id,status,reason,witness_ref,intent_id,created_at) VALUES(?,'ACTIVE','admitted',?,?,?)",
                (payload["item_id"], receipt["record_hash"], request.request_id, body["created_at"]),
            )
            return {"memory_item": body}

        return self._mutate(request=request, kind="commit_candidate", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_rollback_item(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {"item_id": str(params["item_id"]), "reason": str(params.get("reason", "rollback"))}

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            if conn.execute("SELECT 1 FROM memory_items WHERE item_id=?", (payload["item_id"],)).fetchone() is None:
                raise KeyError(payload["item_id"])
            conn.execute(
                "INSERT INTO memory_item_events(item_id,status,reason,witness_ref,intent_id,created_at) VALUES(?,'ROLLED_BACK',?,?,?,?)",
                (
                    payload["item_id"],
                    payload["reason"],
                    receipt["record_hash"],
                    request.request_id,
                    self.store.utcnow(),
                ),
            )
            return {"item_id": payload["item_id"], "status": "ROLLED_BACK"}

        return self._mutate(request=request, kind="rollback_item", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_list_items(self, params: dict[str, Any], *, request: IPCRequest) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute(
                """
                SELECT i.*,
                    COALESCE((SELECT status FROM memory_item_events e WHERE e.item_id=i.item_id ORDER BY sequence DESC LIMIT 1),i.status) AS effective_status
                FROM memory_items i ORDER BY i.created_at
                """
            ).fetchall()
        return [
            {
                "item_id": str(row["item_id"]),
                "candidate_id": str(row["candidate_id"]),
                "locus_scope": self.store.decode(str(row["locus_scope_json"])),
                "response_profile": self.store.decode(str(row["response_profile_json"])),
                "status": str(row["effective_status"]),
            }
            for row in rows
        ]

    def rpc_list_intents(self, params: dict[str, Any], *, request: IPCRequest) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute("SELECT * FROM memory_intents ORDER BY created_at").fetchall()
        return [self._intent_result(row) for row in rows]

    def rpc_resolve_intent(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        intent_id = str(params["intent_id"])
        owner_ref = str(params["owner_approval_ref"])
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM memory_intents WHERE intent_id=?", (intent_id,)).fetchone()
            if row is None or str(row["status"]) != "RECOVERY_HOLD":
                raise ValueError("only RECOVERY_HOLD memory intent can be aborted")
            conn.execute(
                "UPDATE memory_intents SET status='ABORTED',owner_resolution_ref=?,updated_at=? WHERE intent_id=?",
                (owner_ref, self.store.utcnow(), intent_id),
            )
            remaining = int(conn.execute("SELECT COUNT(*) FROM memory_intents WHERE status='RECOVERY_HOLD'").fetchone()[0])
            self._set_recovery(conn, remaining > 0)
        receipt = self._witness_call(
            "append",
            {
                "idempotency_key": f"memory-resolution:{intent_id}:ABORT",
                "event_type": "memory_recovery_resolution",
                "subject": request.client_id,
                "payload": {"intent_id": intent_id, "action": "ABORT", "owner_approval_ref": owner_ref},
                "decision": "ABORT",
            },
        )
        return {"intent_id": intent_id, "status": "ABORTED", "witness_receipt": receipt}

    def health(self) -> dict[str, Any]:
        with self.store.reader() as conn:
            garage = int(conn.execute("SELECT COUNT(*) FROM garage_objects").fetchone()[0])
            candidates = int(conn.execute("SELECT COUNT(*) FROM memory_candidates").fetchone()[0])
            items = int(conn.execute("SELECT COUNT(*) FROM memory_items").fetchone()[0])
            pending = int(
                conn.execute("SELECT COUNT(*) FROM memory_intents WHERE status NOT IN ('COMMITTED','ABORTED')").fetchone()[0]
            )
        return {
            "service": self.service_id,
            "pid": os.getpid(),
            "status": "RECOVERY_HOLD" if self.recovery_required else "HEALTHY",
            "garage_objects": garage,
            "candidates": candidates,
            "memory_items": items,
            "pending_intents": pending,
            "store": self.store.summary(),
        }


def build_memory_service(config: ServiceConfig) -> tuple[SQLiteServiceStore, MemoryService]:
    store = SQLiteServiceStore(config.database_path, schema=MEMORY_SCHEMA, synchronous="NORMAL" if config.test_mode else "FULL")
    return store, MemoryService(config, store)
