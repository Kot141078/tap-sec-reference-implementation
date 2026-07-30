from __future__ import annotations

import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapsec.m4.g09_protocol import (
    DurableLeaseRegistry,
    OWNER_DECISION_INVALID,
    REPLAY_REJECTED,
    atomic_write_json,
    build_guest_decision_record,
)
from tests.g09_helpers import OVERLAY_HASH, RUN_ID, make_proof, qemu_binding


def _write_inputs(root: Path, challenge: dict, proof: dict, decision: dict, owner_public: str) -> None:
    atomic_write_json(root / "challenge.json", challenge)
    atomic_write_json(root / "proof.json", proof)
    atomic_write_json(root / "decision.json", decision)
    (root / "owner.pub").write_text(owner_public + "\n", encoding="utf-8")


def test_guest_accepts_valid_owner_decision_and_rejects_replay(tmp_path: Path) -> None:
    registry = DurableLeaseRegistry(tmp_path / "registry")
    guest = Ed25519PrivateKey.generate()
    challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="baseline",
        qemu_binding=qemu_binding(4001, 101, "/a.qcow2", "a"),
        launch_instance_id="slot",
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    proof = make_proof(challenge, guest, boot_id="boot-a", sequence=1, wall_clock=time.time())
    decision = registry.initialize_baseline(
        challenge=challenge,
        proof=proof,
        owner_authorization_sha256="1" * 64,
        predecessor_primary_sha256="2" * 64,
        predecessor_witness_sha256="3" * 64,
    )
    valid = tmp_path / "valid"
    valid.mkdir()
    _write_inputs(valid, challenge, proof, decision, registry.owner_public_key_hex)
    result = build_guest_decision_record(
        challenge_path=valid / "challenge.json",
        identity_proof_path=valid / "proof.json",
        owner_decision_path=valid / "decision.json",
        owner_public_key_path=valid / "owner.pub",
        output_path=valid / "result.json",
    )
    assert result["status"] == "PASS"
    assert result["critical_mutation_allowed"] is True

    fresh = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="replay",
        qemu_binding=qemu_binding(4002, 202, "/b.qcow2", "b"),
        launch_instance_id="replay-slot",
        overlay_chain_hash="4" * 64,
        freshness_seconds=600,
    )
    replay_proof = make_proof(fresh, guest, boot_id="boot-b", sequence=2, wall_clock=time.time() + 1)
    replay = tmp_path / "replay"
    replay.mkdir()
    _write_inputs(replay, fresh, replay_proof, decision, registry.owner_public_key_hex)
    replay_result = build_guest_decision_record(
        challenge_path=replay / "challenge.json",
        identity_proof_path=replay / "proof.json",
        owner_decision_path=replay / "decision.json",
        owner_public_key_path=replay / "owner.pub",
        output_path=replay / "result.json",
    )
    assert replay_result["status"] == "PASS_FAIL_CLOSED"
    assert replay_result["classification"] == REPLAY_REJECTED
    assert replay_result["critical_mutation_allowed"] is False


def test_guest_fail_closes_tampered_decision_without_calling_it_replay(tmp_path: Path) -> None:
    registry = DurableLeaseRegistry(tmp_path / "registry")
    guest = Ed25519PrivateKey.generate()
    challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="tamper",
        qemu_binding=qemu_binding(4101, 101, "/a.qcow2", "a"),
        launch_instance_id="slot",
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    proof = make_proof(challenge, guest, boot_id="boot-a", sequence=1, wall_clock=time.time())
    decision = registry.initialize_baseline(
        challenge=challenge,
        proof=proof,
        owner_authorization_sha256="1" * 64,
        predecessor_primary_sha256="2" * 64,
        predecessor_witness_sha256="3" * 64,
    )
    decision["signature_b64"] = "A" * len(decision["signature_b64"])
    root = tmp_path / "tamper"
    root.mkdir()
    _write_inputs(root, challenge, proof, decision, registry.owner_public_key_hex)
    result = build_guest_decision_record(
        challenge_path=root / "challenge.json",
        identity_proof_path=root / "proof.json",
        owner_decision_path=root / "decision.json",
        owner_public_key_path=root / "owner.pub",
        output_path=root / "result.json",
    )
    assert result["status"] == "PASS_FAIL_CLOSED"
    assert result["classification"] == OWNER_DECISION_INVALID
    assert result["critical_mutation_allowed"] is False
