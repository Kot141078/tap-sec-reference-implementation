from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from tapsec.errors import AuthorizationDenied, RecoveryRequired, StoreIntegrityError
from tapsec.persistence import FailureInjector, FaultInjectedCrash, PersistentKernel

from .m1_helpers import authority, issue_read_grant


def issue_read_write_grant(kernel: PersistentKernel):
    return kernel.capabilities.issue(
        authority(),
        capabilities={"read", "write"},
        resources={"file:owned", "memory:immune"},
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
    )


def test_freeze_survives_restart_and_owner_lift(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    grant = issue_read_grant(first)
    restriction = first.emergency.execute(
        "freeze", {"reason": "owned fixture", "scope": {"kind": "kernel"}}
    )
    assert not first.capabilities.authorize(grant.grant_id, "read", "file:owned")
    first.close()

    second = PersistentKernel(db)
    assert {item.action for item in second.emergency.active_restrictions()} == {"freeze"}
    assert second.store.get_state("kernel_mode") == "EMERGENCY_RESTRICTED"
    assert not second.capabilities.authorize(grant.grant_id, "read", "file:owned")
    with pytest.raises(AuthorizationDenied):
        issue_read_grant(second)

    second.emergency.lift(
        restriction.restriction_id,
        owner_approval_ref="owner-review",
        reason="fixture resolved",
    )
    assert second.emergency.active_restrictions() == []
    assert second.capabilities.authorize(grant.grant_id, "read", "file:owned")
    second.close()


def test_read_only_restriction_is_capability_specific_and_persistent(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    grant = issue_read_write_grant(first)
    first.emergency.execute("read_only", {"reason": "investigation"})
    assert first.capabilities.authorize(grant.grant_id, "read", "file:owned")
    assert not first.capabilities.authorize(grant.grant_id, "write", "memory:immune")
    with pytest.raises(AuthorizationDenied):
        first.capabilities.issue(
            authority(),
            capabilities={"write"},
            resources={"memory:immune"},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    first.close()

    second = PersistentKernel(db)
    assert second.capabilities.authorize(grant.grant_id, "read", "file:owned")
    assert not second.capabilities.authorize(grant.grant_id, "write", "memory:immune")
    second.close()


def test_revoke_action_advances_epoch_atomically_and_lift_does_not_restore_old_grants(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    grant = issue_read_grant(kernel)
    before = kernel.capabilities.current_epoch()
    restriction = kernel.emergency.execute("revoke", {"reason": "emergency revocation"})
    assert kernel.capabilities.current_epoch() == before + 1
    assert not kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    kernel.emergency.lift(
        restriction.restriction_id,
        owner_approval_ref="owner",
        reason="emergency ended",
    )
    assert not kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    new_grant = issue_read_grant(kernel)
    assert kernel.capabilities.authorize(new_grant.grant_id, "read", "file:owned")
    kernel.close()


def test_emergency_apply_rolls_back_event_epoch_and_witness_on_crash(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    grant = issue_read_grant(kernel)
    witness_count = len(kernel.witness.records)
    epoch = kernel.capabilities.current_epoch()
    with pytest.raises(FaultInjectedCrash):
        kernel.emergency.execute(
            "revoke",
            {"reason": "synthetic crash"},
            failure=FailureInjector({"emergency.apply.after_witness"}),
        )
    assert len(kernel.witness.records) == witness_count
    assert kernel.capabilities.current_epoch() == epoch
    assert kernel.emergency.events() == []
    assert kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    kernel.close()


def test_one_shot_actions_do_not_create_persistent_restrictions(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    event = kernel.emergency.execute("external_alarm", {"reason": "fixture alarm"})
    assert event.event_kind == "EXECUTE"
    assert kernel.emergency.active_restrictions() == []
    kernel.require_normal_mode()
    kernel.close()


def test_emergency_event_store_is_append_only(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    event = kernel.emergency.execute("freeze", {"reason": "fixture"})
    with kernel.store.transaction() as connection:
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute(
                "UPDATE emergency_events SET reason='changed' WHERE event_id=?",
                (event.event_id,),
            )
    with kernel.store.transaction() as connection:
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute(
                "DELETE FROM emergency_events WHERE event_id=?", (event.event_id,)
            )
    assert kernel.emergency.verify()
    kernel.close()


def test_emergency_restriction_survives_recovery_acknowledgement(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    restriction = first.emergency.execute("freeze", {"reason": "fixture"})
    first.crash_close()

    second = PersistentKernel(db)
    assert second.recovery_required
    with pytest.raises(RecoveryRequired):
        second.emergency.lift(
            restriction.restriction_id,
            owner_approval_ref="owner",
            reason="too early",
        )
    second.acknowledge_recovery(owner_approval_ref="owner")
    assert not second.recovery_required
    assert second.store.get_state("kernel_mode") == "EMERGENCY_RESTRICTED"
    assert {item.action for item in second.emergency.active_restrictions()} == {"freeze"}
    second.emergency.lift(
        restriction.restriction_id,
        owner_approval_ref="owner",
        reason="review complete",
    )
    assert second.store.get_state("kernel_mode") == "NORMAL"
    second.close()


def test_raw_emergency_event_tamper_is_detected(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    event = kernel.emergency.execute("freeze", {"reason": "fixture"})
    raw = sqlite3.connect(kernel.store.path)
    try:
        raw.execute("DROP TRIGGER emergency_event_no_update")
        raw.execute(
            "UPDATE emergency_events SET reason='tampered' WHERE event_id=?",
            (event.event_id,),
        )
        raw.commit()
    finally:
        raw.close()
    with pytest.raises(StoreIntegrityError):
        kernel.emergency.verify()
    kernel.crash_close()
