from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..errors import IPCUnavailable, ServiceRecoveryRequired
from ..ipc.client import IPCClient
from ..ipc.crypto import sha256_hex
from ..ipc.protocol import IPCRequest
from ..models import AuthorityContext, CState, Event, TransitionDecision
from ..state_machine import TransitionEngine
from ..m4.coordinator import require_coordinator_token
from .config import DependencyConfig, ServiceConfig
from .server import ServiceApplication
from .store import SQLiteServiceStore
from .witness_gate import require_anchored_witness


M4_COORDINATOR_INTEGRATION = {
    "service_id": "state",
    "coordinator": "critical state transitions require coordinator commit tokens in M4 v0.3 deployment adapters",
    "direct_mutation_bypass_allowed": False,
}


STATE_SCHEMA = r"""
CREATE TABLE IF NOT EXISTS current_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    version INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    state_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    witness_ref TEXT
);

CREATE TABLE IF NOT EXISTS transition_intents (
    intent_id TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    base_state_version INTEGER NOT NULL,
    base_state_hash TEXT NOT NULL,
    event_json TEXT NOT NULL,
    authority_json TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    intended_state_json TEXT NOT NULL,
    intended_state_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'PREPARED','WITNESSED','COMMITTED','ABORTED','WITNESS_HOLD',
        'CONFLICT_HOLD','RECOVERY_HOLD'
    )),
    witness_idempotency_key TEXT NOT NULL UNIQUE,
    witness_receipt_json TEXT,
    owner_resolution_ref TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state_transition_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    intent_id TEXT NOT NULL UNIQUE,
    prior_state_hash TEXT NOT NULL,
    next_state_hash TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    witness_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(intent_id) REFERENCES transition_intents(intent_id)
);

CREATE TRIGGER IF NOT EXISTS state_transition_event_no_update
BEFORE UPDATE ON state_transition_events
BEGIN SELECT RAISE(ABORT, 'state transition events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS state_transition_event_no_delete
BEFORE DELETE ON state_transition_events
BEGIN SELECT RAISE(ABORT, 'state transition events are append-only'); END;
"""


class StateService(ServiceApplication):
    service_id = "state"
    method_roles = {
        "get_state": {"runtime", "owner", "inspector", "test-harness"},
        "transition": {"runtime", "owner", "test-harness"},
        "list_intents": {"owner", "inspector", "test-harness"},
        "resolve_intent": {"owner", "test-harness"},
    }

    def __init__(self, config: ServiceConfig, store: SQLiteServiceStore):
        self.config = config
        self.store = store
        self.engine = TransitionEngine()
        self.witness = self._dependency_client(config.dependencies["witness"])
        self._initialize_state()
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

    def _initialize_state(self) -> None:
        initial = CState().model_dump(mode="json")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO current_state(
                    singleton,version,state_json,state_hash,updated_at,witness_ref
                ) VALUES(1,0,?,?,?,NULL)
                """,
                (self.store.encode(initial), sha256_hex(initial), self.store.utcnow()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO service_meta(key,value_json,updated_at) VALUES('recovery_required','false',?)",
                (self.store.utcnow(),),
            )

    def _recover_pending(self) -> None:
        with self.store.transaction() as conn:
            rows = conn.execute(
                """
                SELECT intent_id,status FROM transition_intents
                WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD','CONFLICT_HOLD')
                """
            ).fetchall()
            if rows:
                conn.execute(
                    """
                    UPDATE transition_intents SET status='RECOVERY_HOLD',updated_at=?
                    WHERE status IN ('PREPARED','WITNESSED','WITNESS_HOLD','CONFLICT_HOLD')
                    """,
                    (self.store.utcnow(),),
                )
                conn.execute(
                    """
                    INSERT INTO service_meta(key,value_json,updated_at)
                    VALUES('recovery_required','true',?)
                    ON CONFLICT(key) DO UPDATE SET value_json='true',updated_at=excluded.updated_at
                    """,
                    (self.store.utcnow(),),
                )

    def _current(self) -> tuple[int, CState, str, str | None]:
        with self.store.reader() as conn:
            row = conn.execute("SELECT * FROM current_state WHERE singleton=1").fetchone()
        assert row is not None
        return (
            int(row["version"]),
            CState.model_validate(self.store.decode(str(row["state_json"]))),
            str(row["state_hash"]),
            row["witness_ref"],
        )

    @property
    def recovery_required(self) -> bool:
        return bool(self.store.get_meta("recovery_required", False))

    def rpc_get_state(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        version, state, state_hash, witness_ref = self._current()
        return {
            "version": version,
            "state": state.model_dump(mode="json"),
            "state_hash": state_hash,
            "witness_ref": witness_ref,
            "recovery_required": self.recovery_required,
        }

    def rpc_transition(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        if self.recovery_required:
            raise ServiceRecoveryRequired("state service has unresolved transition intents")
        event = Event.model_validate(params["event"])
        authority = AuthorityContext.model_validate(params["authority"])
        version, state, base_hash, _ = self._current()
        decision = self.engine.evaluate(state, event, authority)
        intended = decision.next_state.model_dump(mode="json")
        intent_id = request.request_id
        witness_key = f"state-transition:{intent_id}"
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM transition_intents WHERE intent_id=?", (intent_id,)
            ).fetchone()
            if existing is not None:
                return self._intent_result(existing)
            conn.execute(
                """
                INSERT INTO transition_intents(
                    intent_id,request_hash,base_state_version,base_state_hash,event_json,authority_json,
                    decision_json,intended_state_json,intended_state_hash,status,
                    witness_idempotency_key,created_at,updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    intent_id,
                    request.request_hash,
                    version,
                    base_hash,
                    self.store.encode(event.model_dump(mode="json")),
                    self.store.encode(authority.model_dump(mode="json")),
                    self.store.encode(decision.model_dump(mode="json")),
                    self.store.encode(intended),
                    sha256_hex(intended),
                    "PREPARED",
                    witness_key,
                    self.store.utcnow(),
                    self.store.utcnow(),
                ),
            )
        fault = params.get("_fault")
        if fault == "after_intent_before_witness" and self.config.test_mode and request.role == "test-harness":
            os._exit(92)
        try:
            receipt = self._witness_call(
                "append",
                {
                    "idempotency_key": witness_key,
                    "event_type": "state_transition",
                    "subject": event.subject,
                    "payload": {
                        "intent_id": intent_id,
                        "base_state_version": version,
                        "base_state_hash": base_hash,
                        "event": event.model_dump(mode="json"),
                        "decision": decision.model_dump(mode="json"),
                    },
                    "decision": str(decision.outcome),
                    "consequence": {"intended_state_hash": sha256_hex(intended)},
                    "artifact_hashes": [request.request_hash],
                },
            )
        except IPCUnavailable as exc:
            with self.store.transaction() as conn:
                conn.execute(
                    "UPDATE transition_intents SET status='WITNESS_HOLD',error=?,updated_at=? WHERE intent_id=?",
                    (str(exc), self.store.utcnow(), intent_id),
                )
                self._set_recovery(conn, True)
            return {
                "status": "WITNESS_HOLD",
                "committed": False,
                "decision": decision.model_dump(mode="json"),
                "state": state.model_dump(mode="json"),
                "reason": "out-of-process witness unavailable; mutation not committed",
            }
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE transition_intents SET status='WITNESSED',witness_receipt_json=?,updated_at=? WHERE intent_id=?",
                (self.store.encode(receipt), self.store.utcnow(), intent_id),
            )
        if fault == "after_witness_before_commit" and self.config.test_mode and request.role == "test-harness":
            os._exit(93)
        delay_ms = int(params.get("_delay_after_witness_ms", 0))
        if delay_ms and self.config.test_mode and request.role == "test-harness":
            import time
            time.sleep(delay_ms / 1000.0)
        with self.store.transaction() as conn:
            current = conn.execute("SELECT * FROM current_state WHERE singleton=1").fetchone()
            assert current is not None
            if int(current["version"]) != version or str(current["state_hash"]) != base_hash:
                conn.execute(
                    "UPDATE transition_intents SET status='CONFLICT_HOLD',error=?,updated_at=? WHERE intent_id=?",
                    ("base state changed before witnessed commit", self.store.utcnow(), intent_id),
                )
                self._set_recovery(conn, True)
                return {
                    "status": "CONFLICT_HOLD",
                    "committed": False,
                    "decision": decision.model_dump(mode="json"),
                }
            next_hash = sha256_hex(intended)
            conn.execute(
                """
                UPDATE current_state SET
                    version=?,state_json=?,state_hash=?,updated_at=?,witness_ref=?
                WHERE singleton=1
                """,
                (
                    int(current["version"]) + 1,
                    self.store.encode(intended),
                    next_hash,
                    self.store.utcnow(),
                    receipt["record_hash"],
                ),
            )
            conn.execute(
                """
                INSERT INTO state_transition_events(
                    intent_id,prior_state_hash,next_state_hash,decision_json,witness_ref,created_at
                ) VALUES(?,?,?,?,?,?)
                """,
                (
                    intent_id,
                    base_hash,
                    next_hash,
                    self.store.encode(decision.model_dump(mode="json")),
                    receipt["record_hash"],
                    self.store.utcnow(),
                ),
            )
            conn.execute(
                "UPDATE transition_intents SET status='COMMITTED',updated_at=? WHERE intent_id=?",
                (self.store.utcnow(), intent_id),
            )
        return {
            "status": "COMMITTED",
            "committed": True,
            "version": version + 1,
            "decision": decision.model_dump(mode="json"),
            "witness_receipt": receipt,
        }

    @staticmethod
    def _set_recovery(conn: Any, value: bool) -> None:
        encoded = "true" if value else "false"
        conn.execute(
            """
            INSERT INTO service_meta(key,value_json,updated_at)
            VALUES('recovery_required',?,?)
            ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at
            """,
            (encoded, SQLiteServiceStore.utcnow()),
        )

    def _intent_result(self, row: Any) -> dict[str, Any]:
        return {
            "intent_id": str(row["intent_id"]),
            "status": str(row["status"]),
            "decision": self.store.decode(str(row["decision_json"])),
            "witness_receipt": self.store.decode(str(row["witness_receipt_json"]))
            if row["witness_receipt_json"]
            else None,
            "error": row["error"],
        }

    def rpc_list_intents(self, params: dict[str, Any], *, request: IPCRequest) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute(
                "SELECT * FROM transition_intents ORDER BY created_at,intent_id"
            ).fetchall()
        return [self._intent_result(row) for row in rows]

    def rpc_resolve_intent(self, params: dict[str, Any], *, request: IPCRequest) -> dict[str, Any]:
        intent_id = str(params["intent_id"])
        action = str(params.get("action", "ABORT")).upper()
        if action not in {"ABORT", "COMMIT"}:
            raise ValueError("recovery action must be ABORT or COMMIT")
        owner_ref = str(params["owner_approval_ref"])
        with self.store.reader() as conn:
            row = conn.execute(
                "SELECT * FROM transition_intents WHERE intent_id=?", (intent_id,)
            ).fetchone()
        if row is None:
            raise KeyError(intent_id)
        if str(row["status"]) != "RECOVERY_HOLD":
            raise ValueError("only RECOVERY_HOLD intent can be resolved")
        receipt = self._witness_call(
            "append",
            {
                "idempotency_key": f"state-resolution:{intent_id}:{action}",
                "event_type": "state_transition_recovery_resolution",
                "subject": request.client_id,
                "payload": {
                    "intent_id": intent_id,
                    "action": action,
                    "owner_approval_ref": owner_ref,
                },
                "decision": action,
                "consequence": {},
            },
        )
        with self.store.transaction() as conn:
            current = conn.execute("SELECT * FROM current_state WHERE singleton=1").fetchone()
            assert current is not None
            if action == "COMMIT":
                if int(current["version"]) != int(row["base_state_version"]) or str(current["state_hash"]) != str(row["base_state_hash"]):
                    raise ValueError("recovered intent base no longer matches current state")
                intended = self.store.decode(str(row["intended_state_json"]))
                next_hash = str(row["intended_state_hash"])
                conn.execute(
                    "UPDATE current_state SET version=version+1,state_json=?,state_hash=?,updated_at=?,witness_ref=? WHERE singleton=1",
                    (self.store.encode(intended), next_hash, self.store.utcnow(), receipt["record_hash"]),
                )
                conn.execute(
                    """
                    INSERT INTO state_transition_events(
                        intent_id,prior_state_hash,next_state_hash,decision_json,witness_ref,created_at
                    ) VALUES(?,?,?,?,?,?)
                    """,
                    (
                        intent_id,
                        row["base_state_hash"],
                        next_hash,
                        row["decision_json"],
                        receipt["record_hash"],
                        self.store.utcnow(),
                    ),
                )
                status = "COMMITTED"
            else:
                status = "ABORTED"
            conn.execute(
                "UPDATE transition_intents SET status=?,owner_resolution_ref=?,updated_at=? WHERE intent_id=?",
                (status, owner_ref, self.store.utcnow(), intent_id),
            )
            unresolved = int(
                conn.execute(
                    "SELECT COUNT(*) FROM transition_intents WHERE status='RECOVERY_HOLD'"
                ).fetchone()[0]
            )
            self._set_recovery(conn, unresolved > 0)
        return {"intent_id": intent_id, "status": status, "witness_receipt": receipt}

    def health(self) -> dict[str, Any]:
        version, state, state_hash, witness_ref = self._current()
        with self.store.reader() as conn:
            pending = int(
                conn.execute(
                    "SELECT COUNT(*) FROM transition_intents WHERE status NOT IN ('COMMITTED','ABORTED')"
                ).fetchone()[0]
            )
        try:
            witness_health = self._witness_call("verify", {})
        except Exception as exc:
            witness_health = {"status": "UNAVAILABLE", "error": str(exc)}
        return {
            "service": self.service_id,
            "pid": os.getpid(),
            "status": "RECOVERY_HOLD" if self.recovery_required else "HEALTHY",
            "version": version,
            "state": state.model_dump(mode="json"),
            "state_hash": state_hash,
            "witness_ref": witness_ref,
            "pending_intents": pending,
            "witness_dependency": witness_health,
            "store": self.store.summary(),
        }


def build_state_service(config: ServiceConfig) -> tuple[SQLiteServiceStore, StateService]:
    store = SQLiteServiceStore(config.database_path, schema=STATE_SCHEMA, synchronous="NORMAL" if config.test_mode else "FULL")
    return store, StateService(config, store)
