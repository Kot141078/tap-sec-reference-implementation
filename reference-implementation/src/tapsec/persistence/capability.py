from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from ..errors import AuthorizationDenied, StoreIntegrityError
from ..hashing import sha256_json
from ..kernel.base import TrustedKernelComponent
from ..models import AuthorityContext
from .emergency import PersistentEmergencyControlPlane
from .faults import FailureInjector
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class PersistentCapabilityGrant:
    grant_id: str
    subject_id: str
    task_id: str
    capabilities: tuple[str, ...]
    resources: tuple[str, ...]
    budget: dict[str, float]
    issued_at: str
    expires_at: str
    authority_context_ref: str
    witness_ref: str
    delegable: bool
    owned_scope_only: bool
    issued_epoch: int
    grant_hash: str
    revoked: bool = False
    revoked_at: str | None = None
    revocation_reason: str | None = None
    revocation_witness_ref: str | None = None
    epoch_revoked: bool = False


class PersistentCapabilityBroker(TrustedKernelComponent):
    """Persistent deny-by-default broker with individual and epoch revocation."""

    component_id = "TK-02"

    def __init__(self, store: SQLiteKernelStore, witness: PersistentWitnessSequencer):
        self.store = store
        self.witness = witness

    @staticmethod
    def _active_emergency_actions(
        connection: sqlite3.Connection,
    ) -> set[str]:
        rows = connection.execute(
            """
            SELECT e.action FROM emergency_events AS e
            JOIN (
                SELECT restriction_id, MAX(sequence) AS max_sequence
                FROM emergency_events GROUP BY restriction_id
            ) AS latest
              ON latest.restriction_id=e.restriction_id
             AND latest.max_sequence=e.sequence
            WHERE e.event_kind='APPLY'
            """
        ).fetchall()
        return {str(row["action"]) for row in rows}

    def _request_blocked_by_emergency(
        self,
        connection: sqlite3.Connection,
        capabilities: set[str],
        resources: set[str],
    ) -> bool:
        return PersistentEmergencyControlPlane.actions_block_request(
            self._active_emergency_actions(connection), capabilities, resources
        )

    @staticmethod
    def _select_sql() -> str:
        return """
            SELECT g.*,
                   r.revocation_id,
                   r.revoked_at,
                   r.reason AS revocation_reason,
                   r.witness_ref AS revocation_witness_ref,
                   (SELECT MAX(epoch) FROM capability_epochs) AS current_epoch
            FROM capability_grants AS g
            LEFT JOIN capability_revocations AS r ON r.grant_id = g.grant_id
        """

    @staticmethod
    def _row_to_grant(row: sqlite3.Row) -> PersistentCapabilityGrant:
        current_epoch = int(row["current_epoch"])
        issued_epoch = int(row["issued_epoch"])
        epoch_revoked = issued_epoch < current_epoch
        individually_revoked = row["revocation_id"] is not None
        return PersistentCapabilityGrant(
            grant_id=str(row["grant_id"]),
            subject_id=str(row["subject_id"]),
            task_id=str(row["task_id"]),
            capabilities=tuple(SQLiteKernelStore.decode(str(row["capabilities_json"]))),
            resources=tuple(SQLiteKernelStore.decode(str(row["resources_json"]))),
            budget=SQLiteKernelStore.decode(str(row["budget_json"])),
            issued_at=str(row["issued_at"]),
            expires_at=str(row["expires_at"]),
            authority_context_ref=str(row["authority_context_ref"]),
            witness_ref=str(row["witness_ref"]),
            delegable=bool(row["delegable"]),
            owned_scope_only=bool(row["owned_scope_only"]),
            issued_epoch=issued_epoch,
            grant_hash=str(row["grant_hash"]),
            revoked=individually_revoked or epoch_revoked,
            revoked_at=row["revoked_at"],
            revocation_reason=(
                str(row["revocation_reason"])
                if row["revocation_reason"] is not None
                else ("global capability epoch advanced" if epoch_revoked else None)
            ),
            revocation_witness_ref=row["revocation_witness_ref"],
            epoch_revoked=epoch_revoked,
        )

    def current_epoch(self, connection: sqlite3.Connection | None = None) -> int:
        if connection is not None:
            row = connection.execute("SELECT MAX(epoch) AS epoch FROM capability_epochs").fetchone()
            return int(row["epoch"])
        with self.store.reader() as conn:
            row = conn.execute("SELECT MAX(epoch) AS epoch FROM capability_epochs").fetchone()
        return int(row["epoch"])

    def issue(
        self,
        authority: AuthorityContext,
        *,
        capabilities: set[str],
        resources: set[str],
        expires_at: datetime,
        budget: dict[str, float] | None = None,
        delegable: bool = False,
        failure: FailureInjector | None = None,
    ) -> PersistentCapabilityGrant:
        now = datetime.now(timezone.utc)
        if bool(self.store.get_state("recovery_required", False)):
            raise AuthorizationDenied("new capability grants are blocked while recovery is required")
        if authority.self_authorized or not authority.active(now):
            raise AuthorizationDenied("inactive or self-authorized authority context")
        if not capabilities or not resources:
            raise AuthorizationDenied("grant must contain a bounded capability and resource set")
        if not capabilities.issubset(authority.scope):
            raise AuthorizationDenied("capability request exceeds authority scope")
        if not resources.issubset(authority.resources):
            raise AuthorizationDenied("resource request exceeds authority envelope")
        if expires_at <= now or (authority.expires_at and expires_at > authority.expires_at):
            raise AuthorizationDenied("grant expiry exceeds authority validity")
        failure = failure or FailureInjector()
        grant_id = str(uuid4())
        issued_at = now.isoformat()
        authority_ref = sha256_json(authority.model_dump(mode="json"))
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT value_json FROM kernel_state WHERE key='recovery_required'"
            ).fetchone()
            if row is not None and bool(SQLiteKernelStore.decode(str(row["value_json"]))):
                raise AuthorizationDenied(
                    "new capability grants are blocked while recovery is required"
                )
            if self._request_blocked_by_emergency(connection, capabilities, resources):
                raise AuthorizationDenied(
                    "new capability grant is blocked by a persistent emergency restriction"
                )
            epoch = self.current_epoch(connection)
            body = {
                "grant_id": grant_id,
                "subject_id": authority.subject_id,
                "task_id": authority.task_id,
                "capabilities": tuple(sorted(capabilities)),
                "resources": tuple(sorted(resources)),
                "budget": budget or {},
                "issued_at": issued_at,
                "expires_at": expires_at.isoformat(),
                "authority_context_ref": authority_ref,
                "delegable": delegable,
                "owned_scope_only": True,
                "issued_epoch": epoch,
            }
            grant_hash = sha256_json(body)
            record = self.witness.append_in_transaction(
                connection,
                event_type="capability_grant",
                subject=authority.subject_id,
                payload={
                    "grant_id": grant_id,
                    "task_id": authority.task_id,
                    "capabilities": sorted(capabilities),
                    "resources": sorted(resources),
                    "expires_at": expires_at.isoformat(),
                    "issued_epoch": epoch,
                    "grant_hash": grant_hash,
                },
                decision="ACCEPT",
            )
            failure.hit("capability.issue.after_witness")
            connection.execute(
                """
                INSERT INTO capability_grants(
                    grant_id, subject_id, task_id, capabilities_json,
                    resources_json, budget_json, issued_at, expires_at,
                    authority_context_ref, witness_ref, delegable,
                    owned_scope_only, issued_epoch, grant_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    grant_id, authority.subject_id, authority.task_id,
                    SQLiteKernelStore.encode(sorted(capabilities)),
                    SQLiteKernelStore.encode(sorted(resources)),
                    SQLiteKernelStore.encode(budget or {}),
                    issued_at, expires_at.isoformat(), authority_ref,
                    record.record_hash, int(delegable), epoch, grant_hash,
                ),
            )
            failure.hit("capability.issue.after_insert")
        grant = self.get(grant_id)
        if grant is None:
            raise StoreIntegrityError("committed capability grant cannot be reloaded")
        return grant

    def get(self, grant_id: str) -> PersistentCapabilityGrant | None:
        with self.store.reader() as connection:
            row = connection.execute(
                self._select_sql() + " WHERE g.grant_id=?", (grant_id,)
            ).fetchone()
        return None if row is None else self._row_to_grant(row)

    def revoke(
        self,
        grant_id: str,
        reason: str,
        *,
        failure: FailureInjector | None = None,
    ) -> PersistentCapabilityGrant:
        if not reason.strip():
            raise AuthorizationDenied("revocation reason is required")
        failure = failure or FailureInjector()
        with self.store.transaction() as connection:
            row = connection.execute(
                self._select_sql() + " WHERE g.grant_id=?", (grant_id,)
            ).fetchone()
            if row is None:
                raise KeyError(grant_id)
            grant = self._row_to_grant(row)
            if grant.revoked:
                return grant
            record = self.witness.append_in_transaction(
                connection,
                event_type="capability_revoked",
                subject=grant.subject_id,
                payload={"grant_id": grant_id, "reason": reason},
                decision="ACCEPT",
            )
            failure.hit("capability.revoke.after_witness")
            connection.execute(
                """
                INSERT INTO capability_revocations(
                    revocation_id, grant_id, revoked_at, reason, witness_ref
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (str(uuid4()), grant_id, self.store.utcnow(), reason, record.record_hash),
            )
            failure.hit("capability.revoke.after_insert")
        result = self.get(grant_id)
        if result is None or not result.revoked:
            raise StoreIntegrityError("committed capability revocation cannot be reloaded")
        return result

    def revoke_all(
        self,
        reason: str,
        *,
        failure: FailureInjector | None = None,
    ) -> int:
        if not reason.strip():
            raise AuthorizationDenied("global revocation reason is required")
        failure = failure or FailureInjector()
        with self.store.transaction() as connection:
            next_epoch = self.current_epoch(connection) + 1
            record = self.witness.append_in_transaction(
                connection,
                event_type="capability_epoch_advanced",
                subject="capability-broker",
                payload={"epoch": next_epoch, "reason": reason},
                decision="REVOKE",
            )
            failure.hit("capability.revoke_all.after_witness")
            connection.execute(
                "INSERT INTO capability_epochs(epoch, reason, created_at, witness_ref) VALUES (?, ?, ?, ?)",
                (next_epoch, reason, self.store.utcnow(), record.record_hash),
            )
            failure.hit("capability.revoke_all.after_insert")
        return next_epoch

    def authorize(
        self,
        grant_id: str,
        capability: str,
        resource: str,
        now: datetime | None = None,
    ) -> bool:
        now = now or datetime.now(timezone.utc)
        with self.store.reader() as connection:
            state = connection.execute(
                "SELECT value_json FROM kernel_state WHERE key='recovery_required'"
            ).fetchone()
            if state is not None and bool(SQLiteKernelStore.decode(str(state["value_json"]))):
                return False
            actions = self._active_emergency_actions(connection)
            if PersistentEmergencyControlPlane.actions_block_request(
                actions, {capability}, {resource}
            ):
                return False
            row = connection.execute(
                self._select_sql() + " WHERE g.grant_id=?", (grant_id,)
            ).fetchone()
        if row is None:
            return False
        grant = self._row_to_grant(row)
        if grant.revoked:
            return False
        if datetime.fromisoformat(grant.expires_at) <= now:
            return False
        return capability in grant.capabilities and resource in grant.resources

    def list_grants(self) -> list[PersistentCapabilityGrant]:
        with self.store.reader() as connection:
            rows = connection.execute(self._select_sql() + " ORDER BY g.issued_at").fetchall()
        return [self._row_to_grant(row) for row in rows]

    def verify(self) -> bool:
        for grant in self.list_grants():
            body = {
                "grant_id": grant.grant_id,
                "subject_id": grant.subject_id,
                "task_id": grant.task_id,
                "capabilities": grant.capabilities,
                "resources": grant.resources,
                "budget": grant.budget,
                "issued_at": grant.issued_at,
                "expires_at": grant.expires_at,
                "authority_context_ref": grant.authority_context_ref,
                "delegable": grant.delegable,
                "owned_scope_only": grant.owned_scope_only,
                "issued_epoch": grant.issued_epoch,
            }
            if sha256_json(body) != grant.grant_hash:
                raise StoreIntegrityError(f"capability grant hash mismatch: {grant.grant_id}")
        return True

    def _health_emergency_actions(self) -> list[str]:
        with self.store.reader() as connection:
            return sorted(self._active_emergency_actions(connection))

    def health(self) -> dict[str, Any]:
        grants = self.list_grants()
        try:
            self.verify()
            status = "HEALTHY"
        except StoreIntegrityError:
            status = "FAILED"
        return {
            "component": self.component_id,
            "status": status,
            "grants": len(grants),
            "active": sum(not grant.revoked for grant in grants),
            "revoked": sum(grant.revoked for grant in grants),
            "current_epoch": self.current_epoch(),
            "active_emergency_actions": self._health_emergency_actions(),
            "restart_safe_revocation": True,
        }
