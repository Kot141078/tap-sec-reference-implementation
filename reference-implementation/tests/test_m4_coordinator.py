import pytest

from tapsec.m4.coordinator import (
    CriticalIntent,
    DirectMutationRejected,
    DurableCoordinator,
    require_coordinator_token,
)


def intent(action_id="a1"):
    return CriticalIntent(
        service_id="state",
        action_id=action_id,
        request={"kind": "transition", "value": 1},
        base_state_hash="0" * 64,
        intended_state_hash="1" * 64,
        launch_lease_id="lease-1",
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
    )


def test_coordinator_exact_retry_and_token_consumption(tmp_path):
    coord = DurableCoordinator(tmp_path / "journal.jsonl")
    first = coord.prepare(intent())
    retry = coord.prepare(intent())
    assert retry.sequence == first.sequence
    coord.local_witness("a1", {"root": "local"})
    coord.remote_append_pending("a1")
    coord.remote_appended("a1", {"root": "remote"})
    token = coord.issue_commit_token("a1")
    with pytest.raises(DirectMutationRejected):
        require_coordinator_token(coord, None, service_id="state", action_id="a1")
    require_coordinator_token(coord, token, service_id="state", action_id="a1")
    assert coord.commit(token, {"version": 1}).phase == "COMMITTED"


def test_coordinator_rejects_changed_payload_same_action(tmp_path):
    coord = DurableCoordinator(tmp_path / "journal.jsonl")
    coord.prepare(intent())
    changed = CriticalIntent(
        service_id="state",
        action_id="a1",
        request={"kind": "transition", "value": 2},
        base_state_hash="0" * 64,
        intended_state_hash="2" * 64,
        launch_lease_id="lease-1",
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
    )
    with pytest.raises(Exception):
        coord.prepare(changed)
    assert coord.lookup("a1").phase == "CONFLICT_HOLD"
