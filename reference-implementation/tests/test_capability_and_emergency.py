from datetime import datetime, timedelta, timezone

import pytest

from tapsec.errors import AuthorizationDenied
from tapsec.kernel.capability import CapabilityBroker
from tapsec.kernel.emergency import EmergencyControlPlane
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer
from tapsec.models import AuthorityContext


def components():
    witness = WitnessSequencer(TrustedTimeInterface())
    return witness, CapabilityBroker(witness), EmergencyControlPlane(witness)


def test_capability_broker_denies_scope_expansion():
    witness, broker, _ = components()
    authority = AuthorityContext(subject_id="agent", task_id="t", scope={"read"}, resources={"file:a"})
    with pytest.raises(AuthorizationDenied):
        broker.issue(authority, capabilities={"write"}, resources={"file:a"}, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))


def test_capability_broker_issues_and_revokes_bounded_grant():
    witness, broker, _ = components()
    authority = AuthorityContext(
        subject_id="agent",
        task_id="t",
        scope={"read"},
        resources={"file:a"},
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
    )
    grant = broker.issue(authority, capabilities={"read"}, resources={"file:a"}, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
    assert broker.authorize(grant.grant_id, "read", "file:a")
    broker.revoke(grant.grant_id, "test")
    assert not broker.authorize(grant.grant_id, "read", "file:a")
    assert witness.verify()


def test_emergency_plane_can_reduce_but_not_grant():
    _, _, emergency = components()
    assert emergency.execute("freeze") == {"simulated": True, "action": "freeze"}
    with pytest.raises(AuthorizationDenied):
        emergency.execute("grant")
