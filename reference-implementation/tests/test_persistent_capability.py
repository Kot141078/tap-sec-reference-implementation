from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tapsec.errors import AuthorizationDenied
from tapsec.persistence import FailureInjector, FaultInjectedCrash, PersistentKernel

from .m1_helpers import authority, issue_read_grant


def test_grant_and_revocation_survive_restart(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    grant = issue_read_grant(kernel)
    assert kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    kernel.close()

    restarted = PersistentKernel(db)
    assert restarted.capabilities.authorize(grant.grant_id, "read", "file:owned")
    restarted.capabilities.revoke(grant.grant_id, "fixture")
    assert not restarted.capabilities.authorize(grant.grant_id, "read", "file:owned")
    restarted.close()

    third = PersistentKernel(db)
    assert not third.capabilities.authorize(grant.grant_id, "read", "file:owned")
    assert third.capabilities.get(grant.grant_id).revoked
    third.close()


def test_revocation_and_witness_are_one_transaction(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    grant = issue_read_grant(kernel)
    count_before = len(kernel.witness.records)
    failure = FailureInjector({"capability.revoke.after_witness"})
    with pytest.raises(FaultInjectedCrash):
        kernel.capabilities.revoke(grant.grant_id, "synthetic crash", failure=failure)
    assert kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    assert len(kernel.witness.records) == count_before
    kernel.close()


def test_global_epoch_revokes_stale_handles_across_restart(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    grant = issue_read_grant(kernel)
    epoch = kernel.capabilities.revoke_all("emergency freeze")
    assert epoch == grant.issued_epoch + 1
    assert not kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
    kernel.close()

    restarted = PersistentKernel(db)
    loaded = restarted.capabilities.get(grant.grant_id)
    assert loaded is not None and loaded.epoch_revoked and loaded.revoked
    assert not restarted.capabilities.authorize(grant.grant_id, "read", "file:owned")
    restarted.close()


def test_new_grant_is_blocked_during_recovery(tmp_path):
    db = tmp_path / "kernel.db"
    first = PersistentKernel(db)
    first.crash_close()

    recovery = PersistentKernel(db)
    assert recovery.recovery_required
    with pytest.raises(AuthorizationDenied):
        recovery.capabilities.issue(
            authority(),
            capabilities={"read"},
            resources={"file:owned"},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
    recovery.acknowledge_recovery(owner_approval_ref="owner-review")
    grant = issue_read_grant(recovery)
    assert recovery.capabilities.authorize(grant.grant_id, "read", "file:owned")
    recovery.close()
