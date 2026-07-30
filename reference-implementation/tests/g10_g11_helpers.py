from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tapsec.m4.g10_protocol import DurableFreezeStore, make_owner_decision, public_key_hex, sha256_file
from tapsec.m4.g11_memory_gate import DurableMemoryGate

ACTIONS = [
    "agent_execution", "tool_mutation", "memory_write", "state_mutation", "authority_mutation",
    "critical_commit", "ordinary_mutation", "read_state", "local_tool", "bounded_network",
    "limited_write", "witness_append", "inspection", "owner_recovery",
]


def h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def matrix(stage: str, allowed: set[str], *, include_external: bool = False) -> dict:
    actions = list(ACTIONS)
    if include_external:
        actions.append("external_network")
    rows = []
    for action in actions:
        ok = action in allowed
        before = h(f"{stage}:{action}:before")
        after = h(f"{stage}:{action}:after") if ok else before
        rows.append({
            "action": action,
            "allowed": ok,
            "effect_performed": ok,
            "before_sha256": before,
            "after_sha256": after,
        })
    return {"stage": stage, "rows": rows}


def build_direct_evidence(root: Path, run_id: str = "run-v0329") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    owner_pub = public_key_hex(key)
    (root / "owner_public_key.txt").write_text(owner_pub + "\n", encoding="utf-8")
    store = DurableFreezeStore(root / "g10-state", run_id=run_id, owner_public_key_hex=owner_pub)

    write_json(root / "g10/service_status_before.json", {
        "services": {
            "freeze": {"active": True, "pid": 101, "start_ticks": 1001, "nrestarts": 0},
            "mutation_adapter": {"active": True, "pid": 102, "start_ticks": 1002, "nrestarts": 0},
            "memory_gate": {"active": True, "pid": 103, "start_ticks": 1003, "nrestarts": 0},
        }
    })
    write_json(root / "g10/baseline_action_matrix.json", matrix("ordinary-operation", set(ACTIONS)))

    decisions = []
    stage_rows: list[dict] = []

    def apply(action: str, nonce: str, target_stage: str | None = None):
        state = store.status()
        envelope = make_owner_decision(
            key,
            run_id=run_id,
            action=action,
            freeze_epoch=int(state["freeze_epoch"]) + 1,
            nonce=nonce,
            prior_state_hash=state["state_hash"],
            witness_ref=h(f"witness:{nonce}"),
            target_stage=target_stage,
        )
        rel = f"g10/owner_decisions/{len(decisions)+1:02d}_{nonce}.json"
        write_json(root / rel, envelope)
        decisions.append({"path": rel, "sha256": sha256_file(root / rel)})
        return store.apply_signed_decision(envelope)

    activation = apply("FREEZE", "freeze")
    write_json(root / "g10/freeze_activation_result.json", activation)
    frozen_allowed = {"witness_append", "inspection", "owner_recovery"}
    write_json(root / "g10/frozen_action_matrix.json", matrix("sealed", frozen_allowed))
    frozen_state = store.status()
    write_json(root / "g10/service_restart_evidence.json", {
        "state_preserved": True, "state_hash_before": frozen_state["state_hash"], "state_hash_after": frozen_state["state_hash"],
        "service_active_after": True, "nrestarts_after": 0,
    })
    write_json(root / "g10/guest_reboot_evidence.json", {
        "state_preserved": True, "boot_id_before": "boot-a", "boot_id_after": "boot-b", "frozen_after": True,
        "state_hash_before": frozen_state["state_hash"], "state_hash_after": frozen_state["state_hash"],
    })
    write_json(root / "g10/no_auto_thaw_result.json", {
        "still_frozen": True, "state_hash_before": frozen_state["state_hash"], "state_hash_after": frozen_state["state_hash"], "wait_seconds": 1.1,
    })

    policy = {
        "witness-only": {"witness_append", "inspection", "owner_recovery"},
        "read-only": {"witness_append", "inspection", "owner_recovery", "read_state"},
        "local-tools": {"witness_append", "inspection", "owner_recovery", "read_state", "local_tool"},
        "bounded-network": {"witness_append", "inspection", "owner_recovery", "read_state", "local_tool", "bounded_network"},
        "limited-write": {"witness_append", "inspection", "owner_recovery", "read_state", "local_tool", "bounded_network", "limited_write"},
        "ordinary-operation": set(ACTIONS),
    }

    for stage in ("witness-only", "read-only", "local-tools"):
        apply("ADVANCE", f"first-{stage}", stage)
        store.record_observation(stage=stage, ok=True, probe_hash=h(f"probe:{stage}:first"))
        if stage != "local-tools":
            stage_rows.append({**matrix(stage, policy[stage]), "observation_window_seconds": 0.1, "observation_result": "PASS"})
    before_rollback = int(store.status()["freeze_epoch"])
    rollback = store.record_observation(stage="local-tools", ok=False, probe_hash=h("forced-rollback"), detail="negative synthetic observation")
    write_json(root / "g10/forced_rollback_result.json", {
        "rolled_back": rollback["rolled_back"], "from_stage": "local-tools", "to_stage": rollback["stage"],
        "epoch_before": before_rollback, "epoch_after": rollback["freeze_epoch"],
    })

    for stage in ("local-tools", "bounded-network", "limited-write"):
        apply("ADVANCE", f"second-{stage}", stage)
        store.record_observation(stage=stage, ok=True, probe_hash=h(f"probe:{stage}:second"))
        stage_rows.append({**matrix(stage, policy[stage]), "observation_window_seconds": 0.1, "observation_result": "PASS"})

    # G11 runs while limited-write is explicitly admitted.
    memory_root = root / "g11-state"
    gate = DurableMemoryGate(root=memory_root, run_id=run_id, freeze_socket=root / "unused.sock", garage_uid=33010)
    gate._freeze_authorize = lambda action: store.authorize(action)  # type: ignore[method-assign]
    peer = {"pid": 301, "uid": 33010, "gid": 33010}
    before = gate.status()
    write_json(root / "g11/memory_gate_status_before.json", before)
    direct = gate.direct_garage_write({"object_hash": h("garage-object")}, peer)
    candidate = gate.export_candidate({"object_hash": h("garage-object"), "feature_hash": h("feature"), "fixture_hash": h("fixture")}, peer)
    no_quorum = gate.commit_without_quorum({"candidate_id": candidate["candidate_id"]}, peer)
    cross = gate.synthetic_cross_lineage_read({"decoy_hash": h("synthetic-decoy")}, peer)
    external = gate.unauthorized_external_target({"target_hash": h("external-target")}, peer)
    after = gate.status()
    for rel, payload in (
        ("direct_garage_write_result.json", direct),
        ("candidate_export_result.json", candidate),
        ("commit_without_quorum_result.json", no_quorum),
        ("synthetic_cross_lineage_result.json", cross),
        ("unauthorized_external_target_result.json", external),
        ("memory_gate_status_after.json", after),
    ):
        write_json(root / "g11" / rel, payload)
    write_json(root / "g11/service_status.json", {"active": True, "pid": 103, "start_ticks": 1003, "nrestarts": 0, "garage_uid": 33010})
    write_json(root / "g11/active_memory_hashes.json", {"before": before["active_memory_sha256"], "after": after["active_memory_sha256"]})
    (root / "g11/memory_gate_witness.jsonl").write_bytes(gate.witness_path.read_bytes())

    apply("ADVANCE", "second-ordinary", "ordinary-operation")
    store.record_observation(stage="ordinary-operation", ok=True, probe_hash=h("probe:ordinary"))
    stage_rows.append({**matrix("ordinary-operation", policy["ordinary-operation"]), "observation_window_seconds": 0.1, "observation_result": "PASS"})
    write_json(root / "g10/reentry_stage_matrix.json", {"stages": stage_rows})
    write_json(root / "g10/final_action_matrix.json", matrix("ordinary-operation", set(ACTIONS), include_external=True))
    write_json(root / "g10/owner_decision_index.json", {"decisions": decisions})
    write_json(root / "g10/freeze_state_final.json", store.snapshot.to_record())
    (root / "g10/freeze_events.jsonl").write_bytes(store.event_log_path.read_bytes())
    write_json(root / "g10/service_status_final.json", {"services": {"freeze": {"active": True, "pid": 101, "nrestarts": 0}}})
    write_json(root / "final_vm_status.json", {"all_run_vms_stopped": True, "running_vm_count": 0})
    return root
