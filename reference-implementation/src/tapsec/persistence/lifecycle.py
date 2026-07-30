from __future__ import annotations

from dataclasses import dataclass

from .store import KernelSession, SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class BootReport:
    session_id: str
    prior_session_id: str | None
    previous_clean_shutdown: bool
    recovery_required_at_open: bool
    witness_root_at_start: str | None


class BootSessionManager:
    def __init__(
        self,
        store: SQLiteKernelStore,
        session: KernelSession,
        witness: PersistentWitnessSequencer,
    ):
        self.store = store
        self.session = session
        self.witness = witness
        self.closed = False

    @property
    def report(self) -> BootReport:
        return BootReport(
            session_id=self.session.session_id,
            prior_session_id=self.session.prior_session_id,
            previous_clean_shutdown=self.session.prior_clean_shutdown,
            recovery_required_at_open=self.session.recovery_required,
            witness_root_at_start=self.store.get_state("witness_root_at_start", None),
        )

    def record_start(self) -> None:
        self.witness.append(
            event_type="boot_session_started",
            subject="persistent-kernel",
            payload={
                "session_id": self.session.session_id,
                "prior_session_id": self.session.prior_session_id,
                "prior_clean_shutdown": self.session.prior_clean_shutdown,
                "recovery_required": self.session.recovery_required,
            },
            decision="HOLD" if self.session.recovery_required else "ACCEPT",
        )

    def clean_shutdown(self) -> None:
        if self.closed:
            return
        with self.store.transaction() as connection:
            record = self.witness.append_in_transaction(
                connection,
                event_type="boot_session_clean_shutdown",
                subject="persistent-kernel",
                payload={"session_id": self.session.session_id},
                decision="ACCEPT",
            )
            self.store.close_session(
                self.session.session_id,
                witness_root_at_end=record.record_hash,
                connection=connection,
            )
        self.closed = True

    def crash_close(self) -> None:
        # Intentionally leaves clean_shutdown=0. No claim is made that Python
        # object destruction is equivalent to a physical power-loss boundary.
        self.closed = True
