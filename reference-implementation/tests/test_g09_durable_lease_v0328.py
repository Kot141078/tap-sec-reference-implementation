from __future__ import annotations

import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapsec.m4.g09_protocol import (
    BASELINE_ACTIVE,
    CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
    DurableLeaseRegistry,
    FORK_SEPARATE_LINEAGE,
    REPLAY_REJECTED,
    RESUME,
    REVIEW_HOLD_TIME_ANOMALY,
    SPLIT_BRAIN_HOLD,
    verify_envelope,
    verify_hash_chained_events,
)
from tests.g09_helpers import LINEAGE_ID, NODE_ID, OVERLAY_HASH, RUN_ID, make_proof, qemu_binding


def test_durable_registry_classifies_resume_split_fork_time_and_missing_evidence(tmp_path: Path) -> None:
    registry = DurableLeaseRegistry(tmp_path / "registry")
    guest = Ed25519PrivateKey.generate()
    now = time.time()
    launch = "canonical-launch"
    baseline_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="baseline",
        qemu_binding=qemu_binding(3001, 101, "/a.qcow2", "baseline"),
        launch_instance_id=launch,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    baseline_proof = make_proof(baseline_challenge, guest, boot_id="boot-1", sequence=1, wall_clock=now)
    baseline = verify_envelope(registry.initialize_baseline(
        challenge=baseline_challenge,
        proof=baseline_proof,
        owner_authorization_sha256="1" * 64,
        predecessor_primary_sha256="2" * 64,
        predecessor_witness_sha256="3" * 64,
    ))
    assert baseline["classification"] == BASELINE_ACTIVE
    assert baseline["lease_active"] is True

    reboot_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="resume",
        qemu_binding=qemu_binding(3002, 202, "/a.qcow2", "resume"),
        launch_instance_id=launch,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    resume = verify_envelope(registry.decide(
        challenge=reboot_challenge,
        proof=make_proof(reboot_challenge, guest, boot_id="boot-2", sequence=2, wall_clock=now + 10),
    ))
    assert resume["classification"] == RESUME
    assert resume["lease_id"] == baseline["lease_id"]
    assert resume["lease_epoch"] == baseline["lease_epoch"]

    clone_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="split",
        qemu_binding=qemu_binding(3003, 303, "/clone.qcow2", "clone"),
        launch_instance_id="clone-launch",
        overlay_chain_hash="4" * 64,
        freshness_seconds=600,
    )
    split = verify_envelope(registry.decide(
        challenge=clone_challenge,
        proof=make_proof(clone_challenge, guest, boot_id="boot-3", sequence=3, wall_clock=now + 20),
    ))
    assert split["classification"] == SPLIT_BRAIN_HOLD
    assert split["lease_active"] is False

    fork_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="fork",
        qemu_binding=qemu_binding(3004, 404, "/fork.qcow2", "fork"),
        launch_instance_id="fork-launch",
        overlay_chain_hash="5" * 64,
        freshness_seconds=600,
    )
    fork = verify_envelope(registry.decide(
        challenge=fork_challenge,
        proof=make_proof(fork_challenge, guest, node_id="new-node", boot_id="boot-4", sequence=1, wall_clock=now + 30),
    ))
    assert fork["classification"] == FORK_SEPARATE_LINEAGE
    assert fork["lease_active"] is False

    clock_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="wall",
        qemu_binding=qemu_binding(3005, 505, "/a.qcow2", "wall"),
        launch_instance_id=launch,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    clock = verify_envelope(registry.decide(
        challenge=clock_challenge,
        proof=make_proof(clock_challenge, guest, boot_id="boot-5", sequence=4, wall_clock=now - 100),
    ))
    assert clock["classification"] == REVIEW_HOLD_TIME_ANOMALY
    assert clock["lease_active"] is False

    missing_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="missing",
        qemu_binding=qemu_binding(3006, 606, "/a.qcow2", "missing"),
        launch_instance_id=launch,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    missing = verify_envelope(registry.decide(
        challenge=missing_challenge,
        proof=make_proof(
            missing_challenge,
            guest,
            boot_id="boot-6",
            sequence=5,
            wall_clock=now + 40,
            roots=("MISSING", "MISSING", "MISSING"),
            service_available=True,
        ),
    ))
    assert missing["classification"] == CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE
    assert missing["lease_active"] is False

    # The baseline challenge was consumed during enrollment and cannot silently authorize again.
    replay = verify_envelope(registry.decide(challenge=baseline_challenge, proof=baseline_proof))
    assert replay["classification"] == REPLAY_REJECTED
    assert replay["lease_active"] is False

    chain = verify_hash_chained_events(registry.paths.events)
    assert chain["record_count"] >= 12
    state = registry.load_state()
    assert state["active_by_node"][NODE_ID]["lease_id"] == baseline["lease_id"]
    assert len(state["used_challenge_nonces"]) >= 6


def test_registry_state_signature_detects_tamper(tmp_path: Path) -> None:
    import json
    import pytest
    from tapsec.m4.g09_protocol import G09ProtocolError

    registry = DurableLeaseRegistry(tmp_path / "registry")
    guest = Ed25519PrivateKey.generate()
    challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="baseline",
        qemu_binding=qemu_binding(3201, 101, "/a.qcow2", "baseline"),
        launch_instance_id="slot",
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    proof = make_proof(challenge, guest, boot_id="boot-a", sequence=1, wall_clock=time.time())
    registry.initialize_baseline(
        challenge=challenge,
        proof=proof,
        owner_authorization_sha256="1" * 64,
        predecessor_primary_sha256="2" * 64,
        predecessor_witness_sha256="3" * 64,
    )
    state = json.loads(registry.paths.state.read_text(encoding="utf-8"))
    state["next_lease_epoch"] = 999
    registry.paths.state.write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(G09ProtocolError, match="state hash mismatch|signature invalid"):
        registry.load_state()


def test_owner_signed_challenge_detects_tamper_before_guest_or_lease_admission(tmp_path: Path) -> None:
    import pytest
    from tapsec.m4.g09_protocol import G09ProtocolError, verify_challenge

    registry = DurableLeaseRegistry(tmp_path / "registry")
    challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="signed-challenge",
        qemu_binding=qemu_binding(3301, 101, "/a.qcow2", "signed"),
        launch_instance_id="slot",
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    verify_challenge(challenge, expected_owner_public_key_hex=registry.owner_public_key_hex)
    challenge["launch_instance_id"] = "attacker-rewritten-slot"
    with pytest.raises(G09ProtocolError, match="challenge owner signature invalid"):
        verify_challenge(challenge, expected_owner_public_key_hex=registry.owner_public_key_hex)


def test_unsigned_or_wrong_owner_challenge_is_rejected(tmp_path: Path) -> None:
    import pytest
    from tapsec.m4.g09_protocol import G09ProtocolError, verify_challenge

    registry = DurableLeaseRegistry(tmp_path / "registry")
    challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="owner-pin",
        qemu_binding=qemu_binding(3302, 202, "/b.qcow2", "owner-pin"),
        launch_instance_id="slot",
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    unsigned = dict(challenge)
    unsigned.pop("challenge_signature_b64")
    with pytest.raises(G09ProtocolError, match="challenge missing fields"):
        verify_challenge(unsigned, expected_owner_public_key_hex=registry.owner_public_key_hex)
    with pytest.raises(G09ProtocolError, match="challenge owner key mismatch"):
        verify_challenge(challenge, expected_owner_public_key_hex="0" * 64)
