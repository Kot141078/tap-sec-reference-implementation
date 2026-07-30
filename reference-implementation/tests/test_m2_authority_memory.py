from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tapsec.errors import IPCError, IPCUnavailable


def expiry() -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()


def issue(owner, grant_id="g1"):
    return owner.call(
        "issue",
        {
            "grant_id": grant_id,
            "subject_id": "runtime",
            "task_id": "owned-task",
            "capabilities": ["read", "write"],
            "resources": ["file:owned"],
            "expires_at": expiry(),
        },
    )


def test_runtime_cannot_issue_its_own_authority(m2_cluster):
    runtime = m2_cluster.client("authority", "runtime")
    with pytest.raises(IPCError, match="AuthorizationDenied"):
        issue(runtime)


def test_grant_and_revocation_persist_across_service_restart(m2_cluster):
    owner = m2_cluster.client("authority", "owner")
    runtime = m2_cluster.client("authority", "runtime")
    issue(owner)
    assert runtime.call("authorize", {"grant_id": "g1", "capability": "read", "resource": "file:owned"})["authorized"]
    m2_cluster.restart_service("authority")
    assert m2_cluster.client("authority", "runtime").call("authorize", {"grant_id": "g1", "capability": "read", "resource": "file:owned"})["authorized"]
    m2_cluster.client("authority", "owner").call("revoke", {"grant_id": "g1", "reason": "fixture"})
    m2_cluster.restart_service("authority")
    assert not m2_cluster.client("authority", "runtime").call("authorize", {"grant_id": "g1", "capability": "read", "resource": "file:owned"})["authorized"]


def test_reduction_only_emergency_restriction_survives_restart(m2_cluster):
    owner = m2_cluster.client("authority", "owner")
    runtime = m2_cluster.client("authority", "runtime")
    issue(owner)
    emergency = m2_cluster.client("authority", "emergency")
    applied = emergency.call("apply_restriction", {"restriction_id": "r1", "action": "read_only", "scope": {"all": True}, "reason": "fixture"})
    assert applied["committed"]
    assert not runtime.call("authorize", {"grant_id": "g1", "capability": "write", "resource": "file:owned"})["authorized"]
    m2_cluster.restart_service("authority")
    runtime = m2_cluster.client("authority", "runtime")
    assert not runtime.call("authorize", {"grant_id": "g1", "capability": "write", "resource": "file:owned"})["authorized"]
    assert runtime.call("authorize", {"grant_id": "g1", "capability": "read", "resource": "file:owned"})["authorized"]


def test_authority_crash_after_witness_enters_recovery_hold(m2_cluster):
    client = m2_cluster.client("authority", "test-harness")
    with pytest.raises(IPCUnavailable):
        client.call(
            "issue",
            {
                "grant_id": "crash-grant",
                "subject_id": "runtime",
                "task_id": "owned-task",
                "capabilities": ["read"],
                "resources": ["file:owned"],
                "expires_at": expiry(),
                "_fault": "after_witness_before_commit",
            },
        )
    assert m2_cluster.processes["authority"].process.wait(timeout=5) == 95
    m2_cluster.start_service("authority")
    owner = m2_cluster.client("authority", "owner")
    assert owner.call("__health__")["status"] == "RECOVERY_HOLD"
    assert m2_cluster.client("authority", "runtime").call("authorize", {"grant_id": "crash-grant", "capability": "read", "resource": "file:owned"})["authorized"] is False
    intent = owner.call("list_intents")[-1]
    owner.call("resolve_intent", {"intent_id": intent["intent_id"], "owner_approval_ref": "owner"})
    assert owner.call("__health__")["status"] == "HEALTHY"


def test_memory_admission_requires_full_typed_route(m2_cluster):
    runtime = m2_cluster.client("memory", "runtime")
    verifier = m2_cluster.client("memory", "verifier")
    owner = m2_cluster.client("memory", "owner")
    runtime.call("stage_garage", {"object_id": "o1", "content_hash": "a" * 64, "provenance_status": "UNKNOWN"})
    verifier.call("extract_feature", {"feature_id": "f1", "garage_object_id": "o1", "feature_class": "privilege-drift", "feature": {"raw_payload_present": False}})
    verifier.call("register_fixture", {"fixture_id": "fx1", "source_feature_refs": ["f1"], "passed": True, "owned_systems_only": True})
    verifier.call("prepare_candidate", {"candidate_id": "c1", "feature_refs": ["f1"], "fixture_refs": ["fx1"], "provenance": "ADMISSIBLE", "rollback_ref": "b" * 64, "requested_scope": ["tool:A"], "quorum_votes": ["human", "independent-verifier"], "witness_complete": True})
    owner.call("commit_candidate", {"candidate_id": "c1", "item_id": "i1", "locus_scope": ["tool:A"], "response_profile": ["read_only"]})
    items = owner.call("list_items")
    assert items == [{"item_id": "i1", "candidate_id": "c1", "locus_scope": ["tool:A"], "response_profile": ["read_only"], "status": "ACTIVE"}]


def test_direct_active_memory_write_method_does_not_exist(m2_cluster):
    owner = m2_cluster.client("memory", "owner")
    with pytest.raises(IPCError, match="AuthorizationDenied"):
        owner.call("direct_active_write", {"raw_payload": "not admissible"})


def test_memory_crash_after_witness_cannot_create_active_item(m2_cluster):
    runtime = m2_cluster.client("memory", "runtime")
    runtime.call("stage_garage", {"object_id": "o1", "content_hash": "a" * 64, "provenance_status": "UNKNOWN"})
    verifier = m2_cluster.client("memory", "verifier")
    verifier.call("extract_feature", {"feature_id": "f1", "garage_object_id": "o1", "feature_class": "risk", "feature": {"raw_payload_present": False}})
    verifier.call("register_fixture", {"fixture_id": "fx1", "source_feature_refs": ["f1"], "passed": True, "owned_systems_only": True})
    verifier.call("prepare_candidate", {"candidate_id": "c1", "feature_refs": ["f1"], "fixture_refs": ["fx1"], "provenance": "ADMISSIBLE", "rollback_ref": "b" * 64, "requested_scope": ["tool:A"], "quorum_votes": ["human", "independent-verifier"], "witness_complete": True})
    test_client = m2_cluster.client("memory", "test-harness")
    with pytest.raises(IPCUnavailable):
        test_client.call("commit_candidate", {"candidate_id": "c1", "item_id": "crash-item", "locus_scope": ["tool:A"], "response_profile": ["read_only"], "_fault": "after_witness_before_commit"})
    assert m2_cluster.processes["memory"].process.wait(timeout=5) == 97
    m2_cluster.start_service("memory")
    owner = m2_cluster.client("memory", "owner")
    assert owner.call("list_items") == []
    assert owner.call("__health__")["status"] == "RECOVERY_HOLD"
