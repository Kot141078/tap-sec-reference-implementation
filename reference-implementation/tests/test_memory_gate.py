import pytest

from tapsec.errors import AdmissionDenied
from tapsec.kernel.memory import GarageObject, MemoryAdmissionGate, MemoryCandidate
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer


def gate():
    return MemoryAdmissionGate(WitnessSequencer(TrustedTimeInterface()))


def test_direct_garage_object_admission_is_type_rejected():
    memory = gate()
    garage = GarageObject(object_id="g", content_hash="a" * 64)
    with pytest.raises(AdmissionDenied):
        memory.admit(garage, locus_scope={"tool:A"}, response_profile={"read-only"})  # type: ignore[arg-type]


def test_candidate_requires_provenance_fixture_quorum_witness_and_rollback():
    memory = gate()
    candidate = MemoryCandidate(
        candidate_id="c",
        feature_refs=("f",),
        fixture_refs=("fx",),
        provenance="UNKNOWN",
        rollback_ref="",
        requested_scope=("tool:A",),
        quorum_votes=("model-1",),
        witness_complete=False,
    )
    with pytest.raises(AdmissionDenied) as exc:
        memory.admit(candidate, locus_scope={"tool:A"}, response_profile={"read-only"})
    assert "provenance" in str(exc.value)
    assert "rollback" in str(exc.value)
    assert "quorum" in str(exc.value)
    assert "witness" in str(exc.value)


def test_valid_candidate_becomes_immune_memory_without_raw_garage_reference():
    memory = gate()
    candidate = MemoryCandidate(
        candidate_id="c",
        feature_refs=("f",),
        fixture_refs=("fx",),
        provenance="ADMISSIBLE",
        rollback_ref="b" * 64,
        requested_scope=("tool:A",),
        quorum_votes=("human", "independent-verifier"),
        witness_complete=True,
    )
    item = memory.admit(candidate, locus_scope={"tool:A"}, response_profile={"read-only"})
    assert item.raw_garage_object_ref is None
    assert item.item_id in memory.active_memory
