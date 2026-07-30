from __future__ import annotations

from typing import Any

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..enums import RecoveryDisposition
from ..models import ContinuityAssessment


class RecoveryController(TrustedKernelComponent):
    component_id = "TK-05"

    def __init__(self, witness: WitnessSequencer):
        self.witness = witness

    def classify(self, assessment: ContinuityAssessment) -> RecoveryDisposition:
        if assessment.hidden_directive or assessment.divergence_confirmed:
            disposition = RecoveryDisposition.FORK if assessment.divergence_confirmed else RecoveryDisposition.REPLAY
        elif assessment.witness_status not in {"COMPLETE", "RECONCILED"}:
            disposition = RecoveryDisposition.UNRESOLVED
        elif assessment.active_authority_compromised:
            disposition = RecoveryDisposition.UNRESOLVED
        elif assessment.style_match and not assessment.independent_evidence:
            disposition = RecoveryDisposition.UNRESOLVED
        elif assessment.snapshot_only and not assessment.independent_evidence:
            disposition = RecoveryDisposition.UNRESOLVED
        elif assessment.memory_loss_bounded:
            disposition = RecoveryDisposition.ROLLBACK
        elif assessment.independent_evidence and assessment.witness_status in {"COMPLETE", "RECONCILED"}:
            disposition = RecoveryDisposition.RESUME
        else:
            disposition = RecoveryDisposition.ARCHIVE
        self.witness.append(event_type="continuity_classified", subject="recovery-controller", payload=assessment.model_dump(mode="json"), decision=disposition.value)
        return disposition

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY"}
