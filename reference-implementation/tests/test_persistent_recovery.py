from __future__ import annotations

import pytest

from tapsec.errors import RecoveryRequired
from tapsec.persistence import FailureInjector, FaultInjectedCrash, PersistentKernel

from .m1_helpers import admissible_candidate, issue_read_grant


def test_unclean_restart_enters_fail_closed_hold_until_owner_ack(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    first.crash_close()

    second = PersistentKernel(db)
    assert second.recovery_report.status == "HOLD"
    assert second.recovery_required
    assert second.store.get_state("kernel_mode") == "AUTHORITY_DENIED_MEMORY_READ_ONLY"
    second.acknowledge_recovery(owner_approval_ref="owner")
    assert not second.recovery_required
    second.close()


def test_recovery_ack_requires_disposition_of_pending_memory(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    candidate = admissible_candidate(first, "5")
    with pytest.raises(FaultInjectedCrash):
        first.memory.commit_candidate(
            candidate,
            locus_scope={"tool:A"},
            response_profile={"read-only"},
            failure=FailureInjector({"memory.after_prepare_commit"}),
        )
    first.crash_close()

    second = PersistentKernel(db)
    with pytest.raises(RecoveryRequired):
        second.acknowledge_recovery(owner_approval_ref="owner")
    intent = second.memory.pending_intents()[0]
    second.memory.abort_intent(intent.commit_id, reason="reviewed and rejected")
    second.acknowledge_recovery(owner_approval_ref="owner")
    second.close()


def test_clean_restart_does_not_open_recovery_gate(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    grant = issue_read_grant(first)
    first.close()

    second = PersistentKernel(db)
    assert second.recovery_report.status == "CLEAN"
    assert not second.recovery_required
    assert second.capabilities.authorize(grant.grant_id, "read", "file:owned")
    second.close()
