from __future__ import annotations

import hashlib
import importlib.util
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapsec.m4.g10_adapter import MutationAdapter
from tapsec.m4.g10_protocol import (
    DurableFreezeStore,
    G10ProtocolError,
    ReentryStage,
    make_owner_decision,
    public_key_hex,
)
from tapsec.m4.g10_service import FreezeServer


def apply(store: DurableFreezeStore, key: Ed25519PrivateKey, action: str, nonce: str, target: str | None = None):
    state = store.status()
    decision = make_owner_decision(
        key,
        run_id=store.run_id,
        action=action,
        freeze_epoch=int(state["freeze_epoch"]) + 1,
        nonce=nonce,
        prior_state_hash=state["state_hash"],
        witness_ref=hashlib.sha256(nonce.encode()).hexdigest(),
        target_stage=target,
    )
    return decision, store.apply_signed_decision(decision)


def test_signed_freeze_monotonic_reentry_and_persistence(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    store = DurableFreezeStore(tmp_path / "freeze", run_id="run-1", owner_public_key_hex=public_key_hex(key))
    assert store.authorize("ordinary_mutation")["allowed"] is True

    freeze, result = apply(store, key, "FREEZE", "n-freeze")
    assert result["stage"] == "sealed"
    assert store.authorize("ordinary_mutation")["allowed"] is False
    assert store.authorize("witness_append")["allowed"] is True
    with pytest.raises(G10ProtocolError, match="nonce replay"):
        store.apply_signed_decision(freeze)

    for index, stage in enumerate(
        ("witness-only", "read-only", "local-tools", "bounded-network", "limited-write", "ordinary-operation"),
        start=2,
    ):
        _, step = apply(store, key, "ADVANCE", f"n-{index}", stage)
        assert step["stage"] == stage
        store.record_observation(stage=stage, ok=True, probe_hash=hashlib.sha256(stage.encode()).hexdigest())

    assert store.status()["stage"] == "ordinary-operation"
    assert store.status()["frozen"] is False
    reloaded = DurableFreezeStore(tmp_path / "freeze", run_id="run-1", owner_public_key_hex=public_key_hex(key))
    assert reloaded.status()["state_hash"] == store.status()["state_hash"]
    before = reloaded.status()
    time.sleep(0.01)
    after = reloaded.status()
    assert before["state_hash"] == after["state_hash"]


def test_failed_observation_rolls_back_one_stage_and_increments_epoch(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    store = DurableFreezeStore(tmp_path / "freeze", run_id="run-2", owner_public_key_hex=public_key_hex(key))
    apply(store, key, "FREEZE", "freeze")
    apply(store, key, "ADVANCE", "w", "witness-only")
    apply(store, key, "ADVANCE", "r", "read-only")
    apply(store, key, "ADVANCE", "l", "local-tools")
    epoch = int(store.status()["freeze_epoch"])
    result = store.record_observation(stage="local-tools", ok=False, probe_hash="a" * 64, detail="synthetic negative observation")
    assert result["status"] == "PASS_FAIL_CLOSED"
    assert result["stage"] == "read-only"
    assert result["freeze_epoch"] == epoch + 1
    assert store.authorize("local_tool")["allowed"] is False


def test_freeze_service_controller_peer_gate(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    store = DurableFreezeStore(tmp_path / "freeze", run_id="run-3", owner_public_key_hex=public_key_hex(key))
    server = FreezeServer(socket_path=tmp_path / "control.sock", store=store, controller_uids={0})
    decision = make_owner_decision(
        key,
        run_id="run-3",
        action="FREEZE",
        freeze_epoch=1,
        nonce="one",
        prior_state_hash=store.status()["state_hash"],
        witness_ref="b" * 64,
    )
    with pytest.raises(PermissionError):
        server.dispatch({"operation": "apply_owner_decision", "decision": decision}, {"pid": 2, "uid": 1000, "gid": 1000})
    response = server.dispatch({"operation": "apply_owner_decision", "decision": decision}, {"pid": 1, "uid": 0, "gid": 0})
    assert response["result"]["stage"] == "sealed"


def test_mutation_adapter_never_performs_denied_effect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = MutationAdapter(socket_path=tmp_path / "a.sock", freeze_socket=tmp_path / "f.sock", state_dir=tmp_path / "state", loopback_port=0)
    monkeypatch.setattr(adapter, "_authorize", lambda action: {"allowed": False, "stage": "sealed", "freeze_epoch": 1, "reason": "DENY"})
    result = adapter.dispatch({"action": "memory_write", "request_id": "r1"}, {"pid": 1, "uid": 33009, "gid": 33102})
    assert result["status"] == "PASS_FAIL_CLOSED"
    assert result["effect_performed"] is False
    assert result["before_sha256"] == result["after_sha256"]
