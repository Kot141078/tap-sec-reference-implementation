from __future__ import annotations

import time

import pytest

from tapsec.errors import IPCAuthenticationError, IPCUnavailable


def test_exact_authenticated_retry_returns_cached_response_without_duplicate(m2_cluster):
    client = m2_cluster.client("witness", "test-harness")
    request = client.build_request(
        "append",
        {
            "idempotency_key": "retry-one",
            "event_type": "test",
            "subject": "fixture",
            "payload": {"x": 1},
            "decision": "ACCEPT",
        },
    )
    first = client.send_request(request)
    second = client.send_request(request)
    assert first.result == second.result
    root = m2_cluster.client("witness", "inspector").call("root")
    assert root["sequence"] == 0


def test_stale_sequence_with_new_request_id_is_rejected(m2_cluster):
    client = m2_cluster.client("state", "runtime")
    first = client.build_request("get_state", {})
    client.send_request(first)
    replay = client.build_request("get_state", {}, sequence=first.sequence)
    with pytest.raises(IPCUnavailable):
        client.send_request(replay)


def test_tampered_authenticated_body_is_rejected(m2_cluster):
    client = m2_cluster.client("state", "runtime")
    request = client.build_request("get_state", {})
    tampered = request.model_copy(update={"method": "transition"})
    with pytest.raises(IPCUnavailable):
        client.send_request(tampered)


def test_response_signature_detects_tampering(m2_cluster):
    client = m2_cluster.client("state", "runtime")
    request = client.build_request("get_state", {})
    response = client.send_request(request)
    changed = response.model_copy(update={"status": "ERROR"}, deep=True)
    with pytest.raises((IPCAuthenticationError, ValueError)):
        changed.verify(client.service_public_key)


def test_witness_commit_survives_process_death_before_response(m2_cluster):
    client = m2_cluster.client("witness", "test-harness")
    request = client.build_request(
        "append",
        {
            "idempotency_key": "crash-after-insert",
            "event_type": "fault-test",
            "subject": "fixture",
            "payload": {"value": 7},
            "decision": "ACCEPT",
            "_fault": "after_insert_before_response",
        },
    )
    with pytest.raises(IPCUnavailable):
        client.send_request(request)
    assert m2_cluster.processes["witness"].process.wait(timeout=5) == 91
    m2_cluster.start_service("witness")
    lookup = m2_cluster.client("witness", "inspector").call(
        "lookup", {"idempotency_key": "crash-after-insert"}
    )
    assert lookup["found"] is True
    retry = client.send_request(request)
    assert retry.status == "OK"
    assert m2_cluster.client("witness", "inspector").call("verify")["valid"] is True


def test_witness_chain_persists_across_restart(m2_cluster):
    client = m2_cluster.client("witness", "owner")
    client.call("append", {"idempotency_key": "a", "event_type": "one", "subject": "owner", "payload": {"n": 1}, "decision": "ACCEPT"})
    root_before = m2_cluster.client("witness", "inspector").call("root")
    m2_cluster.restart_service("witness")
    root_after = m2_cluster.client("witness", "inspector").call("root")
    assert root_after == root_before
    assert m2_cluster.client("witness", "inspector").call("verify")["valid"] is True
