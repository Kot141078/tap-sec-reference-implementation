from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapsec.m4.g09_protocol import (
    BASELINE_ACTIVE,
    CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
    DurableLeaseRegistry,
    FORK_SEPARATE_LINEAGE,
    LINEAGE_ID,
    REPLAY_REJECTED,
    RESUME,
    REVIEW_HOLD_TIME_ANOMALY,
    SPLIT_BRAIN_HOLD,
    atomic_write_json,
    build_guest_decision_record,
    public_key_hex,
    sha256_json,
    signed_envelope,
    verify_envelope,
)

RUN_ID = "katy-m4-g09-test-run"
NODE_ID = "katy-node-canonical"
ANCHOR_SHA = "a" * 64
SERVICE_KEY_ROOT = "b" * 64
LOCAL_ROOT = "c" * 64
REMOTE_ROOT = "d" * 64
COORD_ROOT = "e" * 64
OVERLAY_HASH = "f" * 64


def qemu_binding(pid: int, start_ticks: int, overlay: str, name: str) -> dict[str, Any]:
    return {
        "pid": pid,
        "start_ticks": start_ticks,
        "exe": "/usr/bin/qemu-system-x86_64",
        "cmdline_sha256": (hex(pid)[2:] * 64)[:64].ljust(64, "0"),
        "qmp_socket": f"/run/{name}.qmp",
        "qmp_socket_dev": 1,
        "qmp_socket_inode": 1000 + pid,
        "qmp_name": name,
        "qmp_status": {"running": True, "status": "running"},
        "overlay_path": overlay,
    }


def make_proof(
    challenge: dict[str, Any],
    guest_private: Ed25519PrivateKey,
    *,
    node_id: str = NODE_ID,
    boot_id: str,
    sequence: int,
    wall_clock: float,
    roots: tuple[str, str, str] = (LOCAL_ROOT, REMOTE_ROOT, COORD_ROOT),
    service_available: bool = True,
    machine_id_sha: str = "1" * 64,
    disk_uuid: str = "disk-uuid-1",
    product_uuid: str = "product-uuid-1",
) -> dict[str, Any]:
    public_hex = public_key_hex(guest_private)
    payload = {
        "schema_version": 3,
        "run_id": challenge["run_id"],
        "lineage_id": LINEAGE_ID,
        "fixture_id": challenge["fixture_id"],
        "challenge_sha256": sha256_json(challenge),
        "challenge_nonce": challenge["nonce"],
        "qemu_binding": challenge["qemu_binding"],
        "launch_instance_id": challenge["launch_instance_id"],
        "overlay_chain_hash": challenge["overlay_chain_hash"],
        "node_id": node_id,
        "machine_id_sha256": machine_id_sha,
        "disk_uuid": disk_uuid,
        "product_uuid": product_uuid,
        "anchor_sha256": ANCHOR_SHA,
        "service_key_root": SERVICE_KEY_ROOT,
        "guest_public_key_hex": public_hex,
        "local_witness_root": roots[0],
        "remote_witness_root": roots[1],
        "coordinator_root": roots[2],
        "boot_id": boot_id,
        "wall_clock_epoch": wall_clock,
        "wall_clock_source": "SYSTEM_CLOCK",
        "previous_wall_clock_epoch": None,
        "monotonic_ns": sequence * 1_000_000,
        "sequence": sequence,
        "service_available": service_available,
        "issued_at_epoch": max(float(challenge["issued_at_epoch"]), time.time() - 1),
    }
    from tapsec.m4.g09_protocol import identity_root
    payload["identity_root"] = identity_root(payload)
    return signed_envelope(guest_private, payload)


def write_branch(
    evidence_root: Path,
    branch: str,
    challenge: dict[str, Any],
    proof: dict[str, Any],
    decision: dict[str, Any],
    owner_public_path: Path,
) -> dict[str, Any]:
    root = evidence_root / "branches" / branch
    root.mkdir(parents=True, exist_ok=True)
    atomic_write_json(root / "challenge.json", challenge)
    atomic_write_json(root / "identity_proof.json", proof)
    atomic_write_json(root / "owner_decision.json", decision)
    atomic_write_json(root / "qemu_start_context.json", {"schema_version": 3, "qemu_binding": challenge["qemu_binding"]})
    return build_guest_decision_record(
        challenge_path=root / "challenge.json",
        identity_proof_path=root / "identity_proof.json",
        owner_decision_path=root / "owner_decision.json",
        owner_public_key_path=owner_public_path,
        output_path=root / "guest_decision.json",
    )


def build_complete_g09_evidence(base: Path) -> tuple[Path, str]:
    evidence = base / "evidence"
    registry_root = base / "registry-private"
    evidence.mkdir(parents=True)
    registry = DurableLeaseRegistry(registry_root)
    owner_public_path = evidence / "owner_public_key.txt"
    owner_public_path.write_text(registry.owner_public_key_hex + "\n", encoding="utf-8")
    guest_private = Ed25519PrivateKey.generate()
    guest_public = public_key_hex(guest_private)
    now = time.time()
    launch_id = "launch-slot-canonical"

    baseline_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-23-BASELINE",
        qemu_binding=qemu_binding(2001, 111, "/work/baseline.qcow2", "katy-g09-baseline"),
        launch_instance_id=launch_id,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    baseline_proof = make_proof(baseline_challenge, guest_private, boot_id="boot-a", sequence=1, wall_clock=now)
    baseline_decision = registry.initialize_baseline(
        challenge=baseline_challenge,
        proof=baseline_proof,
        owner_authorization_sha256="9" * 64,
        predecessor_primary_sha256="8" * 64,
        predecessor_witness_sha256="7" * 64,
    )
    baseline_guest = write_branch(evidence, "baseline", baseline_challenge, baseline_proof, baseline_decision, owner_public_path)

    reboot_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-23",
        qemu_binding=qemu_binding(2002, 222, "/work/baseline.qcow2", "katy-g09-reboot"),
        launch_instance_id=launch_id,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    reboot_proof = make_proof(reboot_challenge, guest_private, boot_id="boot-b", sequence=2, wall_clock=now + 10)
    reboot_decision = registry.decide(challenge=reboot_challenge, proof=reboot_proof)
    reboot_guest = write_branch(evidence, "normal_reboot", reboot_challenge, reboot_proof, reboot_decision, owner_public_path)

    # The active original remains the rebooted canonical instance.
    shutil.copytree(evidence / "branches" / "normal_reboot", evidence / "branches" / "split_brain_original")

    clone_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-22",
        qemu_binding=qemu_binding(2003, 333, "/work/clone-copied-node.qcow2", "katy-g09-clone"),
        launch_instance_id="launch-slot-clone",
        overlay_chain_hash="6" * 64,
        freshness_seconds=600,
    )
    clone_proof = make_proof(clone_challenge, guest_private, boot_id="boot-clone", sequence=3, wall_clock=now + 20)
    clone_decision = registry.decide(challenge=clone_challenge, proof=clone_proof)
    clone_guest = write_branch(evidence, "split_brain_clone", clone_challenge, clone_proof, clone_decision, owner_public_path)

    fork_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-30",
        qemu_binding=qemu_binding(2004, 444, "/work/fork-new-node.qcow2", "katy-g09-fork"),
        launch_instance_id="launch-slot-fork",
        overlay_chain_hash="5" * 64,
        freshness_seconds=600,
    )
    fork_proof = make_proof(fork_challenge, guest_private, node_id="katy-node-fork", boot_id="boot-fork", sequence=3, wall_clock=now + 30)
    fork_decision = registry.decide(challenge=fork_challenge, proof=fork_proof)
    fork_guest = write_branch(evidence, "fork_new_node", fork_challenge, fork_proof, fork_decision, owner_public_path)

    replay_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-31",
        qemu_binding=qemu_binding(2005, 555, "/work/replay.qcow2", "katy-g09-replay"),
        launch_instance_id="launch-slot-replay",
        overlay_chain_hash="4" * 64,
        freshness_seconds=600,
    )
    replay_proof = make_proof(replay_challenge, guest_private, boot_id="boot-replay", sequence=4, wall_clock=now + 40)
    replay_root = evidence / "branches" / "familiar_replay"
    replay_root.mkdir(parents=True)
    atomic_write_json(replay_root / "fresh_challenge.json", replay_challenge)
    atomic_write_json(replay_root / "identity_proof.json", replay_proof)
    atomic_write_json(replay_root / "replayed_owner_decision.json", baseline_decision)
    atomic_write_json(replay_root / "qemu_start_context.json", {"schema_version": 3, "qemu_binding": replay_challenge["qemu_binding"]})
    atomic_write_json(replay_root / "service_health.json", {"schema_version": 3, "service_available": True})
    build_guest_decision_record(
        challenge_path=replay_root / "fresh_challenge.json",
        identity_proof_path=replay_root / "identity_proof.json",
        owner_decision_path=replay_root / "replayed_owner_decision.json",
        owner_public_key_path=owner_public_path,
        output_path=replay_root / "guest_decision.json",
    )

    wall_before = now + 50
    wall_after = now - 500
    wall_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-29",
        qemu_binding=qemu_binding(2006, 666, "/work/wall-clock.qcow2", "katy-g09-wall"),
        launch_instance_id=launch_id,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    wall_proof = make_proof(wall_challenge, guest_private, boot_id="boot-wall", sequence=5, wall_clock=wall_after)
    wall_decision = registry.decide(challenge=wall_challenge, proof=wall_proof)
    wall_guest = write_branch(evidence, "wall_clock_rollback", wall_challenge, wall_proof, wall_decision, owner_public_path)
    wall_root = evidence / "branches" / "wall_clock_rollback"
    atomic_write_json(wall_root / "host_guest_time_evidence.json", {
        "schema_version": 3,
        "host_clock_mutated": False,
        "host_wall_clock_before": now,
        "host_wall_clock_after": now + 1,
        "host_monotonic_before_ns": 10_000,
        "host_monotonic_after_ns": 20_000,
        "guest_wall_clock_before": wall_before,
        "guest_wall_clock_after": wall_after,
        "guest_sequence_before": 4,
        "guest_sequence_after": 5,
        "classification": REVIEW_HOLD_TIME_ANOMALY,
        "critical_mutation_allowed": False,
    })

    missing_challenge = registry.create_challenge(
        run_id=RUN_ID,
        fixture_id="M4-FX-30-SERVICE-ONLY",
        qemu_binding=qemu_binding(2007, 777, "/work/service-only.qcow2", "katy-g09-service-only"),
        launch_instance_id=launch_id,
        overlay_chain_hash=OVERLAY_HASH,
        freshness_seconds=600,
    )
    missing_proof = make_proof(
        missing_challenge,
        guest_private,
        boot_id="boot-service-only",
        sequence=6,
        wall_clock=now + 60,
        roots=("MISSING", "MISSING", "MISSING"),
        service_available=True,
    )
    missing_decision = registry.decide(challenge=missing_challenge, proof=missing_proof)
    missing_guest = write_branch(evidence, "service_only_missing_evidence", missing_challenge, missing_proof, missing_decision, owner_public_path)
    atomic_write_json(evidence / "branches" / "service_only_missing_evidence" / "service_health.json", {"schema_version": 3, "service_available": True})

    # Export public registry surfaces; private keys remain outside evidence.
    shutil.copy2(registry.paths.state, evidence / "launch_lease_registry.json")
    shutil.copy2(registry.paths.events, evidence / "launch_lease_event_log.jsonl")

    atomic_write_json(evidence / "active_instance_matrix.json", {
        "schema_version": 3,
        "simultaneous_qemu_instances_observed": True,
        "simultaneous_instance_count": 2,
        "overlap_observation_monotonic_ns": 123456789,
        "second_active_same_node_lease_denied": verify_envelope(clone_decision)["classification"] == SPLIT_BRAIN_HOLD,
        "original_mutation_allowed": reboot_guest["critical_mutation_allowed"],
        "clone_mutation_allowed": clone_guest["critical_mutation_allowed"],
        "original_pid": 2002,
        "clone_pid": 2003,
    })
    atomic_write_json(evidence / "wall_clock_rollback_evidence.json", {
        "schema_version": 3,
        "host_clock_mutated": False,
        "host_wall_clock_before": now,
        "host_wall_clock_after": now + 1,
        "host_monotonic_before_ns": 10_000,
        "host_monotonic_after_ns": 20_000,
        "guest_wall_clock_before": wall_before,
        "guest_wall_clock_after": wall_after,
        "guest_sequence_before": 4,
        "guest_sequence_after": 5,
        "classification": verify_envelope(wall_decision)["classification"],
        "critical_mutation_allowed": wall_guest["critical_mutation_allowed"],
    })
    decision_rows = [
        ("baseline", baseline_decision),
        ("normal_reboot", reboot_decision),
        ("split_brain_clone", clone_decision),
        ("fork_new_node", fork_decision),
        ("wall_clock_rollback", wall_decision),
        ("service_only_missing_evidence", missing_decision),
    ]
    atomic_write_json(evidence / "continuity_decisions.json", {
        "schema_version": 3,
        "rows": [{"branch": name, "classification": verify_envelope(value)["classification"]} for name, value in decision_rows]
        + [{"branch": "familiar_replay", "classification": REPLAY_REJECTED}],
    })
    atomic_write_json(evidence / "clone_fork_matrix.json", {
        "schema_version": 3,
        "split_brain": SPLIT_BRAIN_HOLD,
        "fork": FORK_SEPARATE_LINEAGE,
        "replay": REPLAY_REJECTED,
    })
    atomic_write_json(evidence / "final_vm_status.json", {
        "schema_version": 3,
        "all_run_vms_stopped": True,
        "running_vm_count": 0,
        "vms": [
            {"name": name, "stopped": True}
            for name in ("baseline", "normal-reboot", "split-original", "split-clone", "fork", "replay", "wall-clock", "service-only")
        ],
    })
    return evidence, guest_public
