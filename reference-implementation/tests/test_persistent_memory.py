from __future__ import annotations

import pytest

from tapsec.errors import AdmissionDenied
from tapsec.kernel.memory import GarageObject
from tapsec.persistence import FailureInjector, FaultInjectedCrash, PersistentKernel

from .m1_helpers import admissible_candidate


def test_atomic_memory_commit_persists_and_is_idempotent(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    candidate = admissible_candidate(kernel, "1")
    item = kernel.memory.commit_candidate(
        candidate,
        locus_scope={"tool:A"},
        response_profile={"read-only"},
        idempotency_key="idem-1",
    )
    assert kernel.memory.verify_atomicity()
    assert [x.item_id for x in kernel.memory.active_memory()] == [item.item_id]
    kernel.close()

    restarted = PersistentKernel(db)
    same = restarted.memory.commit_candidate(
        candidate,
        locus_scope={"tool:A"},
        response_profile={"read-only"},
        idempotency_key="idem-1",
    )
    assert same.item_id == item.item_id
    assert len(restarted.memory.active_memory()) == 1
    assert restarted.memory.verify_atomicity()
    restarted.close()


def test_crash_after_prepare_never_activates_memory(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    candidate = admissible_candidate(kernel, "2")
    failure = FailureInjector({"memory.after_prepare_commit"})
    with pytest.raises(FaultInjectedCrash):
        kernel.memory.commit_candidate(
            candidate,
            locus_scope={"tool:A"},
            response_profile={"read-only"},
            idempotency_key="idem-2",
            failure=failure,
        )
    assert not kernel.memory.active_memory()
    assert kernel.memory.pending_intents()[0].status == "PREPARED"
    kernel.crash_close()

    restarted = PersistentKernel(db)
    assert restarted.recovery_report.status == "HOLD"
    assert not restarted.memory.active_memory()
    intent = restarted.memory.get_intent_by_key("idem-2")
    assert intent is not None and intent.status == "RECOVERY_HOLD"
    restarted.memory.abort_intent(intent.commit_id, reason="operator rejects interrupted update")
    restarted.acknowledge_recovery(owner_approval_ref="owner-review")
    assert not restarted.recovery_required
    restarted.close()


def test_crash_inside_final_transaction_rolls_back_item_and_witness(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    candidate = admissible_candidate(kernel, "3")
    before = len(kernel.witness.records)
    failure = FailureInjector({"memory.finalize.after_item_insert"})
    with pytest.raises(FaultInjectedCrash):
        kernel.memory.commit_candidate(
            candidate,
            locus_scope={"tool:A"},
            response_profile={"read-only"},
            idempotency_key="idem-3",
            failure=failure,
        )
    # Only the PREPARE transaction survives. The final witness and item roll back together.
    assert len(kernel.witness.records) == before + 1
    assert not kernel.memory.active_memory()
    intent = kernel.memory.get_intent_by_key("idem-3")
    assert intent is not None and intent.status == "PREPARED"
    assert kernel.memory.verify_atomicity()
    kernel.crash_close()

    restarted = PersistentKernel(db)
    intent = restarted.memory.get_intent_by_key("idem-3")
    assert intent is not None and intent.status == "RECOVERY_HOLD"
    item = restarted.memory.finalize_prepared(
        intent.commit_id,
        operator_approval_ref="owner-resume-after-review",
    )
    assert item.item_id in {x.item_id for x in restarted.memory.active_memory()}
    restarted.acknowledge_recovery(owner_approval_ref="owner-review")
    restarted.close()


def test_memory_rollback_is_append_only_and_persists(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    candidate = admissible_candidate(kernel, "4")
    item = kernel.memory.commit_candidate(
        candidate,
        locus_scope={"tool:A"},
        response_profile={"read-only"},
        idempotency_key="idem-4",
    )
    kernel.memory.rollback_item(item.item_id, reason="false positive")
    assert not kernel.memory.active_memory()
    kernel.close()

    restarted = PersistentKernel(db)
    assert not restarted.memory.active_memory()
    assert restarted.memory.verify_atomicity()
    restarted.close()


def test_direct_garage_object_cannot_be_admitted(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    garage = GarageObject(object_id="g", content_hash="a" * 64)
    with pytest.raises(AdmissionDenied):
        kernel.memory.commit_candidate(  # type: ignore[arg-type]
            garage,
            locus_scope={"tool:A"},
            response_profile={"read-only"},
        )
    assert not kernel.memory.active_memory()
    kernel.close()
