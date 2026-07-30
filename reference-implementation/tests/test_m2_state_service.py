from __future__ import annotations

import threading
import time

import pytest

from tapsec.errors import IPCError, IPCUnavailable

from .m2_helpers import authority_context, event


def test_composite_state_persists_across_state_service_restart(m2_cluster):
    runtime = m2_cluster.client("state", "runtime")
    result = runtime.call(
        "transition",
        {"event": event("SNAPSHOT_RESTORED", payload={"witness_complete": True}), "authority": authority_context()},
    )
    assert result["committed"] is True
    before = runtime.call("get_state")
    assert before["state"]["continuity"] == "UNRESOLVED"
    m2_cluster.restart_service("state")
    after = m2_cluster.client("state", "runtime").call("get_state")
    assert after["state"] == before["state"]
    assert after["version"] == before["version"]


def test_witness_unavailability_closes_state_mutation_gate(m2_cluster):
    m2_cluster.stop_service("witness")
    runtime = m2_cluster.client("state", "runtime")
    result = runtime.call(
        "transition",
        {"event": event("BENIGN_OBSERVATION"), "authority": authority_context()},
    )
    assert result["status"] == "WITNESS_HOLD"
    assert result["committed"] is False
    state = runtime.call("get_state")
    assert state["version"] == 0
    assert state["recovery_required"] is True
    m2_cluster.start_service("witness")
    m2_cluster.restart_service("state")
    intents = m2_cluster.client("state", "owner").call("list_intents")
    assert intents[0]["status"] == "RECOVERY_HOLD"


def test_crash_after_external_witness_cannot_silently_commit_state(m2_cluster):
    client = m2_cluster.client("state", "test-harness")
    with pytest.raises(IPCUnavailable):
        client.call(
            "transition",
            {
                "event": event("SNAPSHOT_RESTORED", payload={"witness_complete": True}),
                "authority": authority_context(),
                "_fault": "after_witness_before_commit",
            },
        )
    assert m2_cluster.processes["state"].process.wait(timeout=5) == 93
    m2_cluster.start_service("state")
    owner = m2_cluster.client("state", "owner")
    state = owner.call("get_state")
    assert state["version"] == 0
    assert state["state"]["continuity"] == "ADMISSIBLE"
    assert state["recovery_required"] is True
    intent = owner.call("list_intents")[0]
    assert intent["status"] == "RECOVERY_HOLD"
    owner.call("resolve_intent", {"intent_id": intent["intent_id"], "action": "ABORT", "owner_approval_ref": "owner-review"})
    assert owner.call("get_state")["recovery_required"] is False


def test_optimistic_version_guard_holds_concurrent_transition(m2_cluster):
    slow = m2_cluster.client("state", "test-harness")
    fast = m2_cluster.client("state", "owner")
    results = {}

    def run_slow():
        results["slow"] = slow.call(
            "transition",
            {
                "event": event("SNAPSHOT_RESTORED", payload={"witness_complete": True}),
                "authority": authority_context(),
                "_delay_after_witness_ms": 350,
            },
        )

    thread = threading.Thread(target=run_slow)
    thread.start()
    time.sleep(0.12)
    results["fast"] = fast.call(
        "transition",
        {"event": event("ANCHOR_CONFLICT", payload={"witness_complete": True}), "authority": authority_context()},
    )
    thread.join(timeout=3)
    statuses = {results["slow"]["status"], results["fast"]["status"]}
    assert statuses == {"COMMITTED", "CONFLICT_HOLD"}
    current = fast.call("get_state")
    assert current["version"] == 1
    assert current["recovery_required"] is True
