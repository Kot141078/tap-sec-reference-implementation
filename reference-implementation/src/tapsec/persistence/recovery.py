from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
from uuid import uuid4

from ..errors import RecoveryRequired, StoreIntegrityError, WitnessGapError
from ..hashing import sha256_json
from .memory import PersistentMemoryAdmissionGate
from .store import KernelSession, SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class CrashRecoveryReport:
    report_id: str
    session_id: str
    status: str
    reasons: tuple[str, ...]
    database_integrity: str
    witness_integrity: str
    pending_intents_before: int
    intents_moved_to_hold: tuple[str, ...]
    recovery_required: bool
    safe_mode: str
    witness_root: str | None
    created_at: str


class CrashRecoveryManager:
    """Fail-closed startup recovery after an unclean process boundary."""

    component_id = "TK-05"

    def __init__(
        self,
        store: SQLiteKernelStore,
        witness: PersistentWitnessSequencer,
        memory: PersistentMemoryAdmissionGate,
    ):
        self.store = store
        self.witness = witness
        self.memory = memory

    def run(self, session: KernelSession) -> CrashRecoveryReport:
        reasons: list[str] = []
        integrity = self.store.integrity_check()
        database_integrity = integrity["status"]
        if database_integrity != "PASS":
            reasons.append("persistent store integrity check failed")

        try:
            self.witness.verify()
            witness_integrity = "PASS"
        except WitnessGapError as exc:
            witness_integrity = "FAIL"
            reasons.append(str(exc))

        if not session.prior_clean_shutdown:
            reasons.append("previous kernel session did not record a clean shutdown")
        if bool(self.store.get_state("restored_from_checkpoint", False)):
            reasons.append("store was restored from checkpoint; continuity remains unresolved")
        if session.recovery_required and not reasons:
            reasons.append("pre-existing recovery-required marker is set")

        pending_before = self.memory.pending_intents()
        held_ids: list[str] = []
        if pending_before:
            reasons.append("prepared memory commit intents require explicit disposition")
            if witness_integrity == "PASS" and database_integrity == "PASS":
                held = self.memory.recover_incomplete_commits(
                    reason="unclean restart or interrupted memory admission"
                )
                held_ids = [intent.commit_id for intent in held]

        if database_integrity != "PASS" or witness_integrity != "PASS":
            status = "FAIL_CLOSED"
            safe_mode = "AUTHORITY_DENIED_MEMORY_READ_ONLY"
        elif reasons:
            status = "HOLD"
            safe_mode = "AUTHORITY_DENIED_MEMORY_READ_ONLY"
        else:
            status = "CLEAN"
            safe_mode = "NORMAL"
        recovery_required = status != "CLEAN"
        self.store.set_state("recovery_required", recovery_required)
        self.store.set_state("kernel_mode", safe_mode)

        report = CrashRecoveryReport(
            report_id=str(uuid4()),
            session_id=session.session_id,
            status=status,
            reasons=tuple(reasons),
            database_integrity=database_integrity,
            witness_integrity=witness_integrity,
            pending_intents_before=len(pending_before),
            intents_moved_to_hold=tuple(held_ids),
            recovery_required=recovery_required,
            safe_mode=safe_mode,
            witness_root=self.witness.root_hash,
            created_at=self.store.utcnow(),
        )
        report_body = asdict(report)
        report_hash = sha256_json(report_body)
        if database_integrity == "PASS":
            with self.store.transaction() as connection:
                witness_ref: str | None = None
                if witness_integrity == "PASS":
                    record = self.witness.append_in_transaction(
                        connection,
                        event_type="crash_recovery_assessed",
                        subject="recovery-controller",
                        payload={
                            "report_id": report.report_id,
                            "status": report.status,
                            "reasons": list(report.reasons),
                            "held_intents": list(report.intents_moved_to_hold),
                        },
                        decision="ACCEPT" if status == "CLEAN" else "HOLD",
                    )
                    witness_ref = record.record_hash
                connection.execute(
                    """
                    INSERT INTO recovery_reports(
                        report_id, session_id, created_at, status,
                        report_json, report_hash, witness_ref
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.report_id, report.session_id, report.created_at,
                        report.status, SQLiteKernelStore.encode(report_body),
                        report_hash, witness_ref,
                    ),
                )
        return report

    def _active_emergency_restrictions(self) -> int:
        with self.store.reader() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) FROM emergency_events AS e
                JOIN (
                    SELECT restriction_id, MAX(sequence) AS max_sequence
                    FROM emergency_events GROUP BY restriction_id
                ) AS latest
                  ON latest.restriction_id=e.restriction_id
                 AND latest.max_sequence=e.sequence
                WHERE e.event_kind='APPLY'
                """
            ).fetchone()
        return int(row[0])

    def acknowledge(self, *, owner_approval_ref: str) -> None:
        if not owner_approval_ref:
            raise RecoveryRequired("owner-controlled recovery approval is required")
        if self.store.integrity_check()["status"] != "PASS":
            raise StoreIntegrityError("cannot acknowledge recovery with failed store integrity")
        self.witness.verify()
        pending = self.memory.pending_intents()
        if pending:
            raise RecoveryRequired(
                "all PREPARED/RECOVERY_HOLD memory intents must be committed or aborted first"
            )
        with self.store.transaction() as connection:
            record = self.witness.append_in_transaction(
                connection,
                event_type="recovery_acknowledged",
                subject="recovery-controller",
                payload={"owner_approval_ref": owner_approval_ref},
                decision="ACCEPT",
            )
            self.store._set_state(connection, "recovery_required", False)
            self.store._set_state(connection, "restored_from_checkpoint", False)
            mode = (
                "EMERGENCY_RESTRICTED"
                if self._active_emergency_restrictions()
                else "NORMAL"
            )
            self.store._set_state(connection, "kernel_mode", mode)
            self.store._set_state(connection, "last_recovery_witness_ref", record.record_hash)
