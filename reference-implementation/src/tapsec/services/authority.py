from __future__ import annotations

import os
from datetime import datetime, timezone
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
    "service_id": "authority",
    "coordinator": "authority grants/revocations require coordinator commit tokens in M4 v0.3 deployment adapters",
    "direct_mutation_bypass_allowed": False,
}


AUTHORITY_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS authority_intents (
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

CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    grant_hash TEXT NOT NULL UNIQUE,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(intent_id) REFERENCES authority_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS revocations (
    revocation_id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(grant_id) REFERENCES grants(grant_id),
    FOREIGN KEY(intent_id) REFERENCES authority_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS epoch_events (
    epoch INTEGER PRIMARY KEY,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(intent_id) REFERENCES authority_intents(intent_id)
);

CREATE TABLE IF NOT EXISTS emergency_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    restriction_id TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK(event_kind IN ('APPLY','LIFT')),
    action TEXT NOT NULL CHECK(action IN (
        'revoke','freeze','isolate','stop','read_only','controlled_shutdown'
    )),
    scope_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    owner_approval_ref TEXT,
    created_at TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(intent_id) REFERENCES authority_intents(intent_id)
);

CREATE TRIGGER IF NOT EXISTS authority_grant_no_update
BEFORE UPDATE ON grants BEGIN SELECT RAISE(ABORT, 'grants are immutable'); END;
CREATE TRIGGER IF NOT EXISTS authority_grant_no_delete
BEFORE DELETE ON grants BEGIN SELECT RAISE(ABORT, 'grants are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_revocation_no_update
BEFORE UPDATE ON revocations BEGIN SELECT RAISE(ABORT, 'revocations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_revocation_no_delete
BEFORE DELETE ON revocations BEGIN SELECT RAISE(ABORT, 'revocations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_epoch_no_update
BEFORE UPDATE ON epoch_events BEGIN SELECT RAISE(ABORT, 'epoch events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_epoch_no_delete
BEFORE DELETE ON epoch_events BEGIN SELECT RAISE(ABORT, 'epoch events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_emergency_no_update
BEFORE UPDATE ON emergency_events BEGIN SELECT RAISE(ABORT, 'emergency events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS authority_emergency_no_delete
BEFORE DELETE ON emergency_events BEGIN SELECT RAISE(ABORT, 'emergency events are append-only'); END;
"""


class AuthorityService(ServiceApplication):
    service_id = "authority"
    method_roles = {
        "issue": {"owner", "test-harness"},
        "authorize": {"runtime", "owner", "inspector", "test-harness"},
        "revoke": {"owner", "emergency", "test-harness"},
        "global_revoke": {"owner", "emergency", "test-harness"},
        "apply_restriction": {"owner", "emergency", "test-harness"},
        "lift_restriction": {"owner", "test-harness"},
        "list_grants": {"owner", "inspector", "test-harness"},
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
            count = int(conn.execute("SELECT COUNT(*) FROM epoch_events").fetchone()[0])
            if count == 0:
                now = self.store.utcnow()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO authority_intents(
                        intent_id,mutation_kind,payload_json,payload_hash,status,
                        witness_idempotency_key,witness_receipt_json,created_at,updated_at
                    ) VALUES('bootstrap','bootstrap','{}','bootstrap','COMMITTED','bootstrap','{}',?,?)
                    """,
                    (now, now),
                )
                conn.execute(
                    "INSERT INTO epoch_events(epoch,reason,created_at,witness_ref,intent_id) VALUES(0,'bootstrap',?,'bootstrap','bootstrap')",
                    (now,),
                )
            conn.execute(
                "INSERT OR IGNORE INTO service_meta(key,value_json,updated_at) VALUES('recovery_required','false',?)",
                (self.store.utcnow(),),
            )

    def _recover_pending(self) -> None:
        with self.store.transaction() as conn:
            pending = int(
                conn.execute(
                    "SELECT COUNT(*) FROM authority_intents WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD')"
                ).fetchone()[0]
            )
            if pending:
                conn.execute(
                    "UPDATE authority_intents SET status='RECOVERY_HOLD',updated_at=? WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD')",
                    (self.store.utcnow(),),
                )
                self._set_recovery(conn, True)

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

    def _current_epoch(self, conn: Any | None = None) -> int:
        if conn is not None:
            return int(conn.execute("SELECT MAX(epoch) FROM epoch_events").fetchone()[0])
        with self.store.reader() as reader:
            return int(reader.execute("SELECT MAX(epoch) FROM epoch_events").fetchone()[0])

    def _active_restrictions(self) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute(
                """
                SELECT e.* FROM emergency_events e
                JOIN (
                    SELECT restriction_id,MAX(sequence) AS max_sequence
                    FROM emergency_events GROUP BY restriction_id
                ) latest
                ON e.restriction_id=latest.restriction_id AND e.sequence=latest.max_sequence
                WHERE e.event_kind='APPLY'
                ORDER BY e.sequence
                """
            ).fetchall()
        return [
            {
                "restriction_id": str(row["restriction_id"]),
                "action": str(row["action"]),
                "scope": self.store.decode(str(row["scope_json"])),
                "reason": str(row["reason"]),
            }
            for row in rows
        ]

    def _begin_intent(self, request: IPCRequest, kind: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM authority_intents WHERE intent_id=?", (request.request_id,)
            ).fetchone()
            if row is not None:
                return self._intent_result(row)
            conn.execute(
                """
                INSERT INTO authority_intents(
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
                    f"authority:{kind}:{request.request_id}",
                    self.store.utcnow(),
                    self.store.utcnow(),
                ),
            )
        return None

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
            raise ServiceRecoveryRequired("authority service has unresolved mutation intent")
        existing = self._begin_intent(request, kind, payload)
        if existing is not None:
            return existing
        if fault == "after_intent_before_witness" and self.config.test_mode and request.role == "test-harness":
            os._exit(94)
        witness_key = f"authority:{kind}:{request.request_id}"
        try:
            receipt = self._witness_call(
                "append",
                {
                    "idempotency_key": witness_key,
                    "event_type": f"authority_{kind}",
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
                    "UPDATE authority_intents SET status='WITNESS_HOLD',error=?,updated_at=? WHERE intent_id=?",
                    (str(exc), self.store.utcnow(), request.request_id),
                )
                self._set_recovery(conn, True)
            return {"status": "WITNESS_HOLD", "committed": False}
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE authority_intents SET status='WITNESSED',witness_receipt_json=?,updated_at=? WHERE intent_id=?",
                (self.store.encode(receipt), self.store.utcnow(), request.request_id),
            )
        if fault == "after_witness_before_commit" and self.config.test_mode and request.role == "test-harness":
            os._exit(95)
        with self.store.transaction() as conn:
            result = commit(conn, receipt)
            conn.execute(
                "UPDATE authority_intents SET status='COMMITTED',updated_at=? WHERE intent_id=?",
                (self.store.utcnow(), request.request_id),
            )
        return {"status": "COMMITTED", "committed": True, "witness_receipt": receipt, **result}

    def rpc_issue(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {
            "grant_id": str(params.get("grant_id") or f"grant-{uuid4()}"),
            "subject_id": str(params["subject_id"]),
            "task_id": str(params["task_id"]),
            "capabilities": sorted(set(params.get("capabilities", []))),
            "resources": sorted(set(params.get("resources", []))),
            "expires_at": str(params["expires_at"]),
        }
        expires = datetime.fromisoformat(payload["expires_at"])
        if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
            raise ValueError("capability grant must have a future timezone-aware expiry")
        if not payload["capabilities"] or not payload["resources"]:
            raise ValueError("capability grant must be locally scoped")

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            epoch = self._current_epoch(conn)
            body = {**payload, "epoch": epoch, "issued_at": self.store.utcnow()}
            conn.execute(
                """
                INSERT INTO grants(
                    grant_id,subject_id,task_id,capabilities_json,resources_json,
                    issued_at,expires_at,epoch,grant_hash,witness_ref,intent_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    payload["grant_id"],
                    payload["subject_id"],
                    payload["task_id"],
                    self.store.encode(payload["capabilities"]),
                    self.store.encode(payload["resources"]),
                    body["issued_at"],
                    payload["expires_at"],
                    epoch,
                    sha256_hex(body),
                    receipt["record_hash"],
                    request.request_id,
                ),
            )
            return {"grant": body}

        return self._mutate(
            request=request,
            kind="issue",
            payload=payload,
            commit=commit,
            fault=params.get("_fault"),
        )

    def rpc_authorize(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        if self.recovery_required:
            return {"authorized": False, "reason": "authority service recovery hold"}
        grant_id = str(params["grant_id"])
        capability = str(params["capability"])
        resource = str(params["resource"])
        restrictions = self._active_restrictions()
        actions = {row["action"] for row in restrictions}
        if actions & {"revoke", "freeze", "isolate", "stop", "controlled_shutdown"}:
            return {"authorized": False, "reason": "active reduction-only emergency restriction"}
        if "read_only" in actions and capability not in {"read", "inspect"}:
            return {"authorized": False, "reason": "read-only emergency restriction"}
        with self.store.reader() as conn:
            row = conn.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
            revoked = conn.execute(
                "SELECT 1 FROM revocations WHERE grant_id=?", (grant_id,)
            ).fetchone()
            current_epoch = self._current_epoch(conn)
        if row is None:
            return {"authorized": False, "reason": "unknown grant"}
        if revoked is not None:
            return {"authorized": False, "reason": "grant revoked"}
        if int(row["epoch"]) != current_epoch:
            return {"authorized": False, "reason": "grant invalidated by global epoch"}
        if datetime.fromisoformat(str(row["expires_at"])) <= datetime.now(timezone.utc):
            return {"authorized": False, "reason": "grant expired"}
        capabilities = set(self.store.decode(str(row["capabilities_json"])))
        resources = set(self.store.decode(str(row["resources_json"])))
        return {
            "authorized": capability in capabilities and resource in resources,
            "reason": "within local envelope" if capability in capabilities and resource in resources else "outside local envelope",
        }

    def rpc_revoke(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {"grant_id": str(params["grant_id"]), "reason": str(params.get("reason", "revoked"))}

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            if conn.execute("SELECT 1 FROM grants WHERE grant_id=?", (payload["grant_id"],)).fetchone() is None:
                raise KeyError(payload["grant_id"])
            conn.execute(
                "INSERT INTO revocations(revocation_id,grant_id,reason,revoked_at,witness_ref,intent_id) VALUES(?,?,?,?,?,?)",
                (
                    f"revoke-{uuid4()}",
                    payload["grant_id"],
                    payload["reason"],
                    self.store.utcnow(),
                    receipt["record_hash"],
                    request.request_id,
                ),
            )
            return {"grant_id": payload["grant_id"], "revoked": True}

        return self._mutate(request=request, kind="revoke", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_global_revoke(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        payload = {"reason": str(params.get("reason", "global revoke"))}

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            epoch = self._current_epoch(conn) + 1
            conn.execute(
                "INSERT INTO epoch_events(epoch,reason,created_at,witness_ref,intent_id) VALUES(?,?,?,?,?)",
                (epoch, payload["reason"], self.store.utcnow(), receipt["record_hash"], request.request_id),
            )
            return {"epoch": epoch}

        return self._mutate(request=request, kind="global_revoke", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_apply_restriction(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        action = str(params["action"])
        allowed = {"revoke", "freeze", "isolate", "stop", "read_only", "controlled_shutdown"}
        if action not in allowed:
            raise ValueError("emergency plane is reduction-only")
        payload = {
            "restriction_id": str(params.get("restriction_id") or f"restriction-{uuid4()}"),
            "action": action,
            "scope": dict(params.get("scope", {})),
            "reason": str(params.get("reason", "emergency restriction")),
        }

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            conn.execute(
                """
                INSERT INTO emergency_events(
                    restriction_id,event_kind,action,scope_json,reason,
                    owner_approval_ref,created_at,witness_ref,intent_id
                ) VALUES(?,'APPLY',?,?,?,?,?,?,?)
                """,
                (
                    payload["restriction_id"],
                    payload["action"],
                    self.store.encode(payload["scope"]),
                    payload["reason"],
                    None,
                    self.store.utcnow(),
                    receipt["record_hash"],
                    request.request_id,
                ),
            )
            return {"restriction": payload}

        return self._mutate(request=request, kind="apply_restriction", payload=payload, commit=commit, fault=params.get("_fault"))

    def rpc_lift_restriction(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        restriction_id = str(params["restriction_id"])
        owner_ref = str(params["owner_approval_ref"])
        active = {row["restriction_id"]: row for row in self._active_restrictions()}
        if restriction_id not in active:
            raise KeyError(restriction_id)
        payload = {"restriction_id": restriction_id, "owner_approval_ref": owner_ref}

        def commit(conn: Any, receipt: dict[str, Any]) -> dict[str, Any]:
            prior = active[restriction_id]
            conn.execute(
                """
                INSERT INTO emergency_events(
                    restriction_id,event_kind,action,scope_json,reason,
                    owner_approval_ref,created_at,witness_ref,intent_id
                ) VALUES(?,'LIFT',?,?,?,?,?,?,?)
                """,
                (
                    restriction_id,
                    prior["action"],
                    self.store.encode(prior["scope"]),
                    "owner-approved lift",
                    owner_ref,
                    self.store.utcnow(),
                    receipt["record_hash"],
                    request.request_id,
                ),
            )
            return {"restriction_id": restriction_id, "lifted": True}

        return self._mutate(request=request, kind="lift_restriction", payload=payload, commit=commit, fault=params.get("_fault"))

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

    def rpc_list_intents(self, params: dict[str, Any], *, request: IPCRequest) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute("SELECT * FROM authority_intents ORDER BY created_at").fetchall()
        return [self._intent_result(row) for row in rows]

    def rpc_resolve_intent(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        intent_id = str(params["intent_id"])
        owner_ref = str(params["owner_approval_ref"])
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM authority_intents WHERE intent_id=?", (intent_id,)
            ).fetchone()
            if row is None or str(row["status"]) != "RECOVERY_HOLD":
                raise ValueError("only RECOVERY_HOLD authority intent can be aborted")
            conn.execute(
                "UPDATE authority_intents SET status='ABORTED',owner_resolution_ref=?,updated_at=? WHERE intent_id=?",
                (owner_ref, self.store.utcnow(), intent_id),
            )
            remaining = int(
                conn.execute("SELECT COUNT(*) FROM authority_intents WHERE status='RECOVERY_HOLD'").fetchone()[0]
            )
            self._set_recovery(conn, remaining > 0)
        receipt = self._witness_call(
            "append",
            {
                "idempotency_key": f"authority-resolution:{intent_id}:ABORT",
                "event_type": "authority_recovery_resolution",
                "subject": request.client_id,
                "payload": {"intent_id": intent_id, "action": "ABORT", "owner_approval_ref": owner_ref},
                "decision": "ABORT",
            },
        )
        return {"intent_id": intent_id, "status": "ABORTED", "witness_receipt": receipt}

    def rpc_list_grants(self, params: dict[str, Any], *, request: IPCRequest) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute("SELECT * FROM grants ORDER BY issued_at").fetchall()
        return [
            {
                "grant_id": str(row["grant_id"]),
                "subject_id": str(row["subject_id"]),
                "task_id": str(row["task_id"]),
                "capabilities": self.store.decode(str(row["capabilities_json"])),
                "resources": self.store.decode(str(row["resources_json"])),
                "expires_at": str(row["expires_at"]),
                "epoch": int(row["epoch"]),
            }
            for row in rows
        ]

    def health(self) -> dict[str, Any]:
        with self.store.reader() as conn:
            grants = int(conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0])
            revocations = int(conn.execute("SELECT COUNT(*) FROM revocations").fetchone()[0])
            pending = int(
                conn.execute(
                    "SELECT COUNT(*) FROM authority_intents WHERE status NOT IN ('COMMITTED','ABORTED')"
                ).fetchone()[0]
            )
        return {
            "service": self.service_id,
            "pid": os.getpid(),
            "status": "RECOVERY_HOLD" if self.recovery_required else "HEALTHY",
            "epoch": self._current_epoch(),
            "grants": grants,
            "revocations": revocations,
            "active_restrictions": self._active_restrictions(),
            "pending_intents": pending,
            "store": self.store.summary(),
        }


def build_authority_service(config: ServiceConfig) -> tuple[SQLiteServiceStore, AuthorityService]:
    store = SQLiteServiceStore(config.database_path, schema=AUTHORITY_SCHEMA, synchronous="NORMAL" if config.test_mode else "FULL")
    return store, AuthorityService(config, store)
