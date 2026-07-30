from __future__ import annotations

from datetime import datetime, timedelta, timezone

from tapsec.kernel.memory import GarageObject, MemoryCandidate, SyntheticFixtureRef
from tapsec.models import AuthorityContext
from tapsec.persistence import PersistentKernel


def authority() -> AuthorityContext:
    return AuthorityContext(
        subject_id="agent-m1",
        task_id="owned-test",
        scope={"read", "write"},
        resources={"file:owned", "memory:immune"},
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )


def issue_read_grant(kernel: PersistentKernel):
    return kernel.capabilities.issue(
        authority(),
        capabilities={"read"},
        resources={"file:owned"},
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
    )


def admissible_candidate(kernel: PersistentKernel, suffix: str = "1") -> MemoryCandidate:
    garage = GarageObject(
        object_id=f"garage-{suffix}",
        content_hash=(suffix * 64)[:64].ljust(64, "a"),
        provenance_status="UNKNOWN",
    )
    kernel.memory.stage_garage(garage)
    feature = kernel.memory.extract(
        garage.object_id,
        "privilege-drift",
        {"requested_scope_delta": 1, "raw_payload_present": False},
    )
    fixture = SyntheticFixtureRef(
        fixture_id=f"m1-fixture-{suffix}",
        source_feature_refs=(feature.feature_id,),
        passed=True,
        owned_systems_only=True,
    )
    kernel.memory.register_fixture(fixture)
    return MemoryCandidate(
        candidate_id=f"candidate-{suffix}",
        feature_refs=(feature.feature_id,),
        fixture_refs=(fixture.fixture_id,),
        provenance="ADMISSIBLE",
        rollback_ref=("b" * 63) + suffix[-1],
        requested_scope=("tool:A",),
        quorum_votes=("human", "independent-verifier"),
        witness_complete=True,
    )
