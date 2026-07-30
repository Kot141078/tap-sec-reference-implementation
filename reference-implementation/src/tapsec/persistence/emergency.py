from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable
from uuid import uuid4

from ..enums import EmergencyAction
from ..errors import AuthorizationDenied, RecoveryRequired, StoreIntegrityError
from ..hashing import sha256_json
from ..kernel.base import TrustedKernelComponent
from .faults import FailureInjector
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class PersistentEmergencyRestriction:
    event_id: str
    restriction_id: str
    event_kind: str
    action: str
    scope: dict[str, Any]
    reason: str
    owner_approval_ref: str | None
    created_at: str
    witness_ref: str
    event_hash: str
    sequence: int


class PersistentEmergencyControlPlane(TrustedKernelComponent):
    """Reduction-only emergency controls that survive process restart.

    The implementation provides local crash consistency and append-only audit
    semantics. It does not claim independence from the host OS or storage
    administrator and therefore does not satisfy A3/A4 witness assurance.
    """

    component_id = "TK-09"
    ALLOWED = {action.value for action in EmergencyAction}
    FORBIDDEN = {
        "grant",
        "expand_authority",
        "active_memory_commit",
        "merge_lineage",
        "declare_continuity",
        "create_permanent_exception",
        "external_retaliation",
    }
    GLOBAL_DENY = {
        EmergencyAction.REVOKE.value,
        EmergencyAction.FREEZE.value,
        EmergencyAction.STOP.value,
        EmergencyAction.CONTROLLED_SHUTDOWN.value,
    }
    PERSISTENT_ACTIONS = {
        EmergencyAction.REVOKE.value,
        EmergencyAction.FREEZE.value,
        EmergencyAction.ISOLATE.value,
        EmergencyAction.STOP.value,
        EmergencyAction.READ_ONLY.value,
        EmergencyAction.CONTROLLED_SHUTDOWN.value,
    }
    READ_ONLY_ALLOWED_CAPABILITIES = {
        "read", "inspect", "verify", "list", "status", "observe", "audit",
    }
    NETWORK_CAPABILITIES = {
        "network", "send", "publish", "transmit", "external_call", "connect",
    }
    NETWORK_RESOURCE_PREFIXES = (
        "network:", "http:", "https:", "external:", "api:external", "socket:",
    )

    def __init__(self, store: SQLiteKernelStore, witness: PersistentWitnessSequencer):
        self.store = store
        self.witness = witness
        self._actuators: dict[str, Callable[[dict[str, Any]], Any]] = {}

    @staticmethod
    def _row_to_restriction(row: sqlite3.Row) -> PersistentEmergencyRestriction:
        return PersistentEmergencyRestriction(
            event_id=str(row["event_id"]),
            restriction_id=str(row["restriction_id"]),
            event_kind=str(row["event_kind"]),
            action=str(row["action"]),
            scope=SQLiteKernelStore.decode(str(row["scope_json"])),
            reason=str(row["reason"]),
            owner_approval_ref=row["owner_approval_ref"],
            created_at=str(row["created_at"]),
            witness_ref=str(row["witness_ref"]),
            event_hash=str(row["event_hash"]),
            sequence=int(row["sequence"]),
        )

    @staticmethod
    def _event_body(
        *,
        event_id: str,
        restriction_id: str,
        event_kind: str,
        action: str,
        scope: dict[str, Any],
        reason: str,
        owner_approval_ref: str | None,
        created_at: str,
        witness_ref: str,
    ) -> dict[str, Any]:
        return {
            "event_id": event_id,
            "restriction_id": restriction_id,
            "event_kind": event_kind,
            "action": action,
            "scope": scope,
            "reason": reason,
            "owner_approval_ref": owner_approval_ref,
            "created_at": created_at,
            "witness_ref": witness_ref,
        }

    def register_actuator(
        self,
        action: EmergencyAction,
        handler: Callable[[dict[str, Any]], Any],
    ) -> None:
        self._actuators[action.value] = handler

    def execute(
        self,
        action: str,
        context: dict[str, Any] | None = None,
        *,
        failure: FailureInjector | None = None,
    ) -> PersistentEmergencyRestriction:
        context = dict(context or {})
        if action in self.FORBIDDEN or action not in self.ALLOWED:
            self.witness.append(
                event_type="emergency_action_rejected",
                subject="emergency-plane",
                payload={"action": action},
                decision="REJECT",
            )
            raise AuthorizationDenied(f"emergency control plane cannot execute {action!r}")

        reason = str(context.pop("reason", "emergency restriction")).strip()
        if not reason:
            raise AuthorizationDenied("emergency restriction reason is required")
        scope = context.pop("scope", {"kind": "kernel"})
        if not isinstance(scope, dict):
            raise AuthorizationDenied("emergency scope must be an object")
        if context:
            scope = {**scope, "context": context}

        failure = failure or FailureInjector()
        event_id = str(uuid4())
        event_kind = "APPLY" if action in self.PERSISTENT_ACTIONS else "EXECUTE"
        restriction_id = str(uuid4()) if event_kind == "APPLY" else event_id
        created_at = self.store.utcnow()
        with self.store.transaction() as connection:
            consequence: dict[str, Any] = {"persistent": True}
            next_epoch: int | None = None
            if action == EmergencyAction.REVOKE.value:
                row = connection.execute(
                    "SELECT MAX(epoch) AS epoch FROM capability_epochs"
                ).fetchone()
                next_epoch = int(row["epoch"]) + 1
                consequence["capability_epoch"] = next_epoch
            record = self.witness.append_in_transaction(
                connection,
                event_type=(
                    "emergency_restriction_applied"
                    if event_kind == "APPLY"
                    else "emergency_action_executed"
                ),
                subject="emergency-plane",
                payload={
                    "restriction_id": restriction_id,
                    "action": action,
                    "scope": scope,
                    "reason": reason,
                    "capability_epoch": next_epoch,
                },
                decision="REVOKE" if action == EmergencyAction.REVOKE.value else "HOLD",
                consequence=consequence,
            )
            failure.hit("emergency.apply.after_witness")
            if next_epoch is not None:
                connection.execute(
                    "INSERT INTO capability_epochs(epoch, reason, created_at, witness_ref) VALUES (?, ?, ?, ?)",
                    (next_epoch, reason, created_at, record.record_hash),
                )
                failure.hit("emergency.apply.after_epoch")
            body = self._event_body(
                event_id=event_id,
                restriction_id=restriction_id,
                event_kind=event_kind,
                action=action,
                scope=scope,
                reason=reason,
                owner_approval_ref=None,
                created_at=created_at,
                witness_ref=record.record_hash,
            )
            event_hash = sha256_json(body)
            connection.execute(
                """
                INSERT INTO emergency_events(
                    event_id, restriction_id, event_kind, action, scope_json,
                    reason, owner_approval_ref, created_at, witness_ref, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    event_id, restriction_id, event_kind, action,
                    SQLiteKernelStore.encode(scope), reason, created_at,
                    record.record_hash, event_hash,
                ),
            )
            failure.hit("emergency.apply.after_insert")
            if event_kind == "APPLY":
                self.store._set_state(connection, "kernel_mode", "EMERGENCY_RESTRICTED")

        result = self.get_event(event_id)
        if result is None:
            raise StoreIntegrityError("committed emergency restriction cannot be reloaded")
        handler = self._actuators.get(action)
        if handler is not None:
            # Actuator effects are intentionally outside the durable database
            # transaction. The durable restriction is committed first, so a
            # failed actuator cannot silently restore authority.
            handler({"restriction_id": restriction_id, "scope": scope, "reason": reason})
        return result

    def lift(
        self,
        restriction_id: str,
        *,
        owner_approval_ref: str,
        reason: str,
        failure: FailureInjector | None = None,
    ) -> PersistentEmergencyRestriction:
        if not owner_approval_ref.strip():
            raise AuthorizationDenied("owner-controlled approval is required to lift a restriction")
        if not reason.strip():
            raise AuthorizationDenied("restriction lift reason is required")
        if bool(self.store.get_state("recovery_required", False)):
            raise RecoveryRequired("emergency restrictions cannot be lifted during recovery")
        active = {item.restriction_id: item for item in self.active_restrictions()}
        applied = active.get(restriction_id)
        if applied is None:
            raise KeyError(restriction_id)

        failure = failure or FailureInjector()
        event_id = str(uuid4())
        created_at = self.store.utcnow()
        with self.store.transaction() as connection:
            # Re-check inside the serialized transaction to avoid a concurrent
            # double-lift race.
            latest = connection.execute(
                "SELECT * FROM emergency_events WHERE restriction_id=? ORDER BY sequence DESC LIMIT 1",
                (restriction_id,),
            ).fetchone()
            if latest is None or str(latest["event_kind"]) != "APPLY":
                raise AuthorizationDenied("restriction is no longer active")
            record = self.witness.append_in_transaction(
                connection,
                event_type="emergency_restriction_lifted",
                subject="emergency-plane",
                payload={
                    "restriction_id": restriction_id,
                    "action": applied.action,
                    "reason": reason,
                    "owner_approval_ref": owner_approval_ref,
                },
                decision="ACCEPT",
            )
            failure.hit("emergency.lift.after_witness")
            body = self._event_body(
                event_id=event_id,
                restriction_id=restriction_id,
                event_kind="LIFT",
                action=applied.action,
                scope=applied.scope,
                reason=reason,
                owner_approval_ref=owner_approval_ref,
                created_at=created_at,
                witness_ref=record.record_hash,
            )
            event_hash = sha256_json(body)
            connection.execute(
                """
                INSERT INTO emergency_events(
                    event_id, restriction_id, event_kind, action, scope_json,
                    reason, owner_approval_ref, created_at, witness_ref, event_hash
                ) VALUES (?, ?, 'LIFT', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id, restriction_id, applied.action,
                    SQLiteKernelStore.encode(applied.scope), reason,
                    owner_approval_ref, created_at, record.record_hash, event_hash,
                ),
            )
            failure.hit("emergency.lift.after_insert")
            remaining = connection.execute(
                """
                SELECT COUNT(*) FROM emergency_events AS e
                JOIN (
                    SELECT restriction_id, MAX(sequence) AS max_sequence
                    FROM emergency_events GROUP BY restriction_id
                ) AS latest
                  ON latest.restriction_id=e.restriction_id
                 AND latest.max_sequence=e.sequence
                WHERE e.event_kind='APPLY' AND e.restriction_id<>?
                """,
                (restriction_id,),
            ).fetchone()[0]
            if int(remaining) == 0:
                self.store._set_state(connection, "kernel_mode", "NORMAL")

        result = self.get_event(event_id)
        if result is None:
            raise StoreIntegrityError("committed emergency lift cannot be reloaded")
        return result

    def events(self) -> list[PersistentEmergencyRestriction]:
        with self.store.reader() as connection:
            rows = connection.execute(
                "SELECT * FROM emergency_events ORDER BY sequence"
            ).fetchall()
        return [self._row_to_restriction(row) for row in rows]

    def get_event(self, event_id: str) -> PersistentEmergencyRestriction | None:
        with self.store.reader() as connection:
            row = connection.execute(
                "SELECT * FROM emergency_events WHERE event_id=?", (event_id,)
            ).fetchone()
        return None if row is None else self._row_to_restriction(row)

    def active_restrictions(self) -> list[PersistentEmergencyRestriction]:
        with self.store.reader() as connection:
            rows = connection.execute(
                """
                SELECT e.* FROM emergency_events AS e
                JOIN (
                    SELECT restriction_id, MAX(sequence) AS max_sequence
                    FROM emergency_events GROUP BY restriction_id
                ) AS latest
                  ON latest.restriction_id=e.restriction_id
                 AND latest.max_sequence=e.sequence
                WHERE e.event_kind='APPLY'
                ORDER BY e.sequence
                """
            ).fetchall()
        return [self._row_to_restriction(row) for row in rows]

    def active_actions(self) -> set[str]:
        return {item.action for item in self.active_restrictions()}

    @classmethod
    def actions_block_request(
        cls,
        actions: set[str],
        capabilities: set[str],
        resources: set[str],
    ) -> bool:
        if actions & cls.GLOBAL_DENY:
            return True
        if EmergencyAction.READ_ONLY.value in actions:
            if any(capability not in cls.READ_ONLY_ALLOWED_CAPABILITIES for capability in capabilities):
                return True
        if EmergencyAction.ISOLATE.value in actions:
            if capabilities & cls.NETWORK_CAPABILITIES:
                return True
            if any(resource.startswith(cls.NETWORK_RESOURCE_PREFIXES) for resource in resources):
                return True
        return False

    def blocks(self, capability: str, resource: str) -> bool:
        return self.actions_block_request(
            self.active_actions(), {capability}, {resource}
        )

    def verify(self) -> bool:
        state: dict[str, PersistentEmergencyRestriction] = {}
        with self.store.reader() as connection:
            witness_refs = {
                str(row[0]) for row in connection.execute(
                    "SELECT record_hash FROM witness_records"
                )
            }
        for event in self.events():
            body = self._event_body(
                event_id=event.event_id,
                restriction_id=event.restriction_id,
                event_kind=event.event_kind,
                action=event.action,
                scope=event.scope,
                reason=event.reason,
                owner_approval_ref=event.owner_approval_ref,
                created_at=event.created_at,
                witness_ref=event.witness_ref,
            )
            if sha256_json(body) != event.event_hash:
                raise StoreIntegrityError(
                    f"emergency event hash mismatch: {event.event_id}"
                )
            if event.witness_ref not in witness_refs:
                raise StoreIntegrityError(
                    f"emergency event has unknown witness: {event.event_id}"
                )
            previous = state.get(event.restriction_id)
            if event.event_kind == "EXECUTE":
                if event.action in self.PERSISTENT_ACTIONS:
                    raise StoreIntegrityError(
                        f"persistent emergency action recorded as one-shot: {event.event_id}"
                    )
                continue
            if event.event_kind == "APPLY":
                if event.action not in self.PERSISTENT_ACTIONS:
                    raise StoreIntegrityError(
                        f"one-shot emergency action recorded as persistent: {event.event_id}"
                    )
                if previous is not None:
                    raise StoreIntegrityError(
                        f"emergency restriction applied more than once: {event.restriction_id}"
                    )
                state[event.restriction_id] = event
            else:
                if previous is None or previous.event_kind != "APPLY":
                    raise StoreIntegrityError(
                        f"emergency restriction lifted without active apply: {event.restriction_id}"
                    )
                if event.action != previous.action or event.scope != previous.scope:
                    raise StoreIntegrityError(
                        f"emergency lift does not match applied restriction: {event.restriction_id}"
                    )
                state[event.restriction_id] = event
        return True

    def health(self) -> dict[str, Any]:
        try:
            self.verify()
            status = "HEALTHY"
        except StoreIntegrityError:
            status = "FAILED"
        active = self.active_restrictions()
        return {
            "component": self.component_id,
            "status": status,
            "events": len(self.events()),
            "active_restrictions": len(active),
            "active_actions": sorted({item.action for item in active}),
            "restart_persistent": True,
            "external_independence_claim": False,
        }
