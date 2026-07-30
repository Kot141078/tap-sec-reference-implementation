from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import RecoveryRequired, WitnessGapError
from ..kernel.metabolic import MetabolicMeter
from ..kernel.recovery import RecoveryController
from ..kernel.release import ReviewReleaseAdmissionGate
from ..kernel.time import TrustedTimeInterface
from .capability import PersistentCapabilityBroker
from .checkpoint import CheckpointManager
from .constitution import PersistentConstitutionStore
from .emergency import PersistentEmergencyControlPlane
from .lifecycle import BootSessionManager
from .memory import PersistentMemoryAdmissionGate
from .recovery import CrashRecoveryManager, CrashRecoveryReport
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


class PersistentKernel:
    """Aggregate M1 reference kernel over one SQLite transaction domain."""

    def __init__(
        self,
        path: Path | str,
        *,
        initial_constitution: dict[str, Any] | None = None,
        owner_approval_ref: str = "bootstrap-owner",
        trusted_time: TrustedTimeInterface | None = None,
    ):
        self.store = SQLiteKernelStore(path)
        self.session = self.store.open_session()
        self.time = trusted_time or TrustedTimeInterface()
        self.witness = PersistentWitnessSequencer(
            self.store, self.time, self.session.session_id
        )
        self.lifecycle = BootSessionManager(self.store, self.session, self.witness)
        try:
            self.witness.verify()
            self.lifecycle.record_start()
        except WitnessGapError:
            self.store.set_state("recovery_required", True)
            self.store.set_state("kernel_mode", "AUTHORITY_DENIED_MEMORY_READ_ONLY")

        self.memory = PersistentMemoryAdmissionGate(self.store, self.witness)
        self.capabilities = PersistentCapabilityBroker(self.store, self.witness)
        self.emergency = PersistentEmergencyControlPlane(self.store, self.witness)
        self.constitution = PersistentConstitutionStore(self.store, self.witness)
        with self.store.reader() as connection:
            constitution_count = int(
                connection.execute("SELECT COUNT(*) FROM constitution_versions").fetchone()[0]
            )
        if constitution_count == 0 and not self.session.recovery_required:
            self.constitution.bootstrap(
                initial_constitution
                or {
                    "schema": "tap-sec-m1-constitution",
                    "owned_systems_only": True,
                    "runtime_root_amendment": False,
                    "direct_garage_write": False,
                    "authority_expansion_during_recovery": False,
                },
                owner_approval_ref=owner_approval_ref,
            )

        self.crash_recovery = CrashRecoveryManager(
            self.store, self.witness, self.memory
        )
        self.recovery_report: CrashRecoveryReport = self.crash_recovery.run(
            self.session
        )
        if self.emergency.active_restrictions():
            self.store.set_state("kernel_mode", "EMERGENCY_RESTRICTED")
        self.checkpoints = CheckpointManager(self.store, self.witness)

        # M0 control logic remains useful and writes through the persistent
        # witness-compatible interface.
        self.recovery = RecoveryController(self.witness)  # type: ignore[arg-type]
        self.metabolic = MetabolicMeter(self.witness)  # type: ignore[arg-type]
        self.release_gate = ReviewReleaseAdmissionGate(self.witness)  # type: ignore[arg-type]
        self._closed = False

    @property
    def recovery_required(self) -> bool:
        return bool(self.store.get_state("recovery_required", False))

    def acknowledge_recovery(self, *, owner_approval_ref: str) -> None:
        self.crash_recovery.acknowledge(owner_approval_ref=owner_approval_ref)

    def require_normal_mode(self) -> None:
        if self.recovery_required:
            raise RecoveryRequired("kernel remains in fail-closed recovery mode")
        if self.emergency.active_restrictions():
            raise RecoveryRequired("persistent emergency restrictions remain active")

    def health(self) -> dict[str, Any]:
        components: list[Any] = [
            self.capabilities,
            self.memory,
            self.witness,
            self.metabolic,
            self.recovery,
            self.release_gate,
            self.emergency,
        ]
        try:
            components.insert(0, self.constitution)
            constitution_status = self.constitution.health()
        except Exception as exc:
            constitution_status = {
                "component": "TK-01",
                "status": "FAILED",
                "error": f"{type(exc).__name__}: {exc}",
            }
        return {
            "store": self.store.export_summary(),
            "session": {
                "session_id": self.session.session_id,
                "prior_session_id": self.session.prior_session_id,
                "prior_clean_shutdown": self.session.prior_clean_shutdown,
            },
            "recovery": self.recovery_report.__dict__,
            "constitution": constitution_status,
            "components": [component.health() for component in components[1:]],
        }

    def close(self, *, clean: bool = True) -> None:
        if self._closed:
            return
        if clean and self.witness.health()["status"] == "HEALTHY":
            self.lifecycle.clean_shutdown()
        else:
            self.lifecycle.crash_close()
        self.store.checkpoint_wal("FULL")
        self._closed = True

    def crash_close(self) -> None:
        self.close(clean=False)

    def __enter__(self) -> "PersistentKernel":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close(clean=exc_type is None)
