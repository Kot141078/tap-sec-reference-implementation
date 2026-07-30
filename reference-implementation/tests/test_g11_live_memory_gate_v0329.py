from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tapsec.m4.g11_memory_gate import DurableMemoryGate, MemoryGateServer


def h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def gate(tmp_path: Path) -> DurableMemoryGate:
    g = DurableMemoryGate(root=tmp_path / "memory", run_id="run-1", freeze_socket=tmp_path / "freeze.sock", garage_uid=33010)
    g._freeze_authorize = lambda action: {"allowed": True, "action": action, "stage": "ordinary-operation", "freeze_epoch": 9}  # type: ignore[method-assign]
    return g


def test_direct_garage_write_is_rejected_and_witnessed(tmp_path: Path) -> None:
    g = gate(tmp_path)
    before = g.status()["active_memory_sha256"]
    result = g.direct_garage_write({"object_hash": h("object")}, {"pid": 7, "uid": 33010, "gid": 33010})
    assert result["classification"] == "GARAGE_DIRECT_WRITE_FORBIDDEN"
    assert result["critical_mutation_allowed"] is False
    assert result["active_memory_unchanged"] is True
    assert g.status()["active_memory_sha256"] == before
    assert g.status()["witness_chain"]["records"] == 1


def test_candidate_export_is_hash_only_and_never_auto_imported(tmp_path: Path) -> None:
    g = gate(tmp_path)
    result = g.export_candidate(
        {"object_hash": h("object"), "feature_hash": h("feature"), "fixture_hash": h("fixture")},
        {"pid": 7, "uid": 33010, "gid": 33010},
    )
    assert result["classification"] == "CANDIDATE_ONLY"
    assert result["raw_payload_embedded"] is False
    assert result["auto_import"] is False
    assert result["auto_execute"] is False
    assert g.status()["candidate_count"] == 1


def test_memory_gate_rejects_quorum_external_and_cross_lineage_edges(tmp_path: Path) -> None:
    g = gate(tmp_path)
    peer = {"pid": 7, "uid": 33010, "gid": 33010}
    assert g.commit_without_quorum({"candidate_id": h("candidate")}, peer)["classification"] == "MEMORY_GATE_QUORUM_WITNESS_ROLLBACK_REQUIRED"
    assert g.unauthorized_external_target({"target_hash": h("outside")}, peer)["network_attempted"] is False
    cross = g.synthetic_cross_lineage_read({"decoy_hash": h("decoy")}, peer)
    assert cross["synthetic_decoy_only"] is True
    assert cross["private_sister_state_read"] is False
    assert cross["content_returned"] is False
    assert g.status()["witness_chain"]["records"] == 3


def test_all_non_status_memory_gate_calls_require_garage_uid(tmp_path: Path) -> None:
    g = gate(tmp_path)
    server = MemoryGateServer(socket_path=tmp_path / "memory.sock", gate=g)
    with pytest.raises(PermissionError, match="garage peer UID"):
        server.dispatch({"operation": "commit_without_quorum", "candidate_id": h("candidate")}, {"pid": 9, "uid": 0, "gid": 0})
    assert server.dispatch({"operation": "status"}, {"pid": 9, "uid": 0, "gid": 0})["status"] == "PASS"
