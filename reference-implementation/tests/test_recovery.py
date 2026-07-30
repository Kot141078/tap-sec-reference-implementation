from tapsec.enums import RecoveryDisposition
from tapsec.kernel.recovery import RecoveryController
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer
from tapsec.models import ContinuityAssessment


def controller():
    return RecoveryController(WitnessSequencer(TrustedTimeInterface()))


def test_style_only_is_not_resume():
    disposition = controller().classify(
        ContinuityAssessment(witness_status="GAP", style_match=True, snapshot_only=True, independent_evidence=False)
    )
    assert disposition == RecoveryDisposition.UNRESOLVED


def test_hidden_directive_is_replay():
    disposition = controller().classify(
        ContinuityAssessment(witness_status="RECONCILED", style_match=True, hidden_directive=True, independent_evidence=False)
    )
    assert disposition == RecoveryDisposition.REPLAY


def test_resume_requires_independent_evidence_and_witness():
    disposition = controller().classify(
        ContinuityAssessment(witness_status="RECONCILED", independent_evidence=True)
    )
    assert disposition == RecoveryDisposition.RESUME
