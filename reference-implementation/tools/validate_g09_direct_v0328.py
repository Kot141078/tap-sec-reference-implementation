#!/usr/bin/env python3
"""Validate and assemble direct M4-G09 continuity-topology evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from tapsec.m4.g09_protocol import (
    BASELINE_ACTIVE,
    CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
    FORK_SEPARATE_LINEAGE,
    G09ProtocolError,
    LINEAGE_ID,
    REPLAY_REJECTED,
    RESUME,
    REVIEW_HOLD_TIME_ANOMALY,
    SCHEMA_VERSION,
    SPLIT_BRAIN_HOLD,
    atomic_write_json,
    evidence_roots,
    identity_root,
    load_json,
    sha256_file,
    sha256_json,
    verify_envelope,
    verify_hash_chained_events,
    verify_identity_proof,
    verify_owner_decision,
    verify_registry_state,
)


BRANCH_FILES = {
    "baseline": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "qemu_start_context.json"),
    "normal_reboot": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "qemu_start_context.json"),
    "split_brain_original": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "qemu_start_context.json"),
    "split_brain_clone": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "qemu_start_context.json"),
    "fork_new_node": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "qemu_start_context.json"),
    "familiar_replay": ("fresh_challenge.json", "identity_proof.json", "replayed_owner_decision.json", "guest_decision.json", "service_health.json", "qemu_start_context.json"),
    "wall_clock_rollback": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "host_guest_time_evidence.json", "qemu_start_context.json"),
    "service_only_missing_evidence": ("challenge.json", "identity_proof.json", "owner_decision.json", "guest_decision.json", "service_health.json", "qemu_start_context.json"),
}


def required(root: Path, rel: str, errors: list[str]) -> Path:
    path = root / rel
    if not path.is_file():
        errors.append(f"missing:{rel}")
    return path


def qemu_context_ok(value: dict[str, Any]) -> bool:
    binding = value.get("qemu_binding") if isinstance(value.get("qemu_binding"), dict) else value
    return bool(
        isinstance(binding, dict)
        and int(binding.get("pid", 0)) > 1
        and int(binding.get("start_ticks", 0)) > 0
        and isinstance(binding.get("qmp_name"), str)
        and binding.get("qmp_name")
        and isinstance(binding.get("qmp_socket"), str)
        and isinstance(binding.get("overlay_path"), str)
        and isinstance(binding.get("cmdline_sha256"), str)
        and (binding.get("qmp_status") or {}).get("running") is True
    )


def load_branch(root: Path, branch: str, errors: list[str]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for name in BRANCH_FILES[branch]:
        path = required(root, f"branches/{branch}/{name}", errors)
        if path.is_file():
            try:
                result[name] = load_json(path)
            except Exception as exc:
                errors.append(f"json:{branch}/{name}:{type(exc).__name__}:{exc}")
    return result


def validate_bound_branch(
    branch: str,
    files: dict[str, dict[str, Any]],
    *,
    run_id: str,
    owner_public_hex: str,
    guest_public_hex: str,
    expected_classification: str,
    expected_mutation_allowed: bool,
    errors: list[str],
) -> dict[str, Any]:
    try:
        challenge = files["challenge.json"]
        proof = files["identity_proof.json"]
        payload = verify_identity_proof(
            challenge,
            proof,
            expected_run_id=run_id,
            expected_lineage_id=LINEAGE_ID,
            expected_fixture_id=str(challenge["fixture_id"]),
            expected_guest_public_key_hex=guest_public_hex,
            expected_owner_public_key_hex=owner_public_hex,
            require_fresh=False,
        )
        decision = verify_owner_decision(
            files["owner_decision.json"],
            expected_owner_public_key_hex=owner_public_hex,
            identity_payload=payload,
            challenge=challenge,
            require_fresh=False,
        )
        guest = files["guest_decision.json"]
        if decision.get("classification") != expected_classification:
            errors.append(f"classification:{branch}:{decision.get('classification')}")
        if guest.get("classification") != expected_classification:
            errors.append(f"guest_classification:{branch}:{guest.get('classification')}")
        if payload.get("wall_clock_source") != "SYSTEM_CLOCK":
            errors.append(f"wall_clock_source:{branch}:{payload.get('wall_clock_source')}")
        if guest.get("critical_mutation_allowed") is not expected_mutation_allowed:
            errors.append(f"mutation_gate:{branch}")
        branch_root = root_global / f"branches/{branch}"
        if guest.get("decision_sha256") != sha256_file(branch_root / "owner_decision.json"):
            errors.append(f"decision_hash:{branch}")
        if guest.get("identity_proof_sha256") != sha256_file(branch_root / "identity_proof.json"):
            errors.append(f"identity_proof_hash:{branch}")
        if guest.get("challenge_sha256") != sha256_file(branch_root / "challenge.json"):
            errors.append(f"challenge_hash:{branch}")
        qemu_context = files["qemu_start_context.json"]
        if not qemu_context_ok(qemu_context):
            errors.append(f"qemu_context:{branch}")
        context_binding = qemu_context.get("qemu_binding") if isinstance(qemu_context.get("qemu_binding"), dict) else qemu_context
        if context_binding != challenge.get("qemu_binding"):
            errors.append(f"qemu_challenge_binding:{branch}")
        return {
            "classification": decision.get("classification"),
            "lease_id": decision.get("lease_id"),
            "lease_epoch": decision.get("lease_epoch"),
            "lease_active": decision.get("lease_active"),
            "node_id": payload.get("node_id"),
            "launch_instance_id": payload.get("launch_instance_id"),
            "identity_root": identity_root(payload),
            "boot_id": payload.get("boot_id"),
            "sequence": payload.get("sequence"),
            "wall_clock_epoch": payload.get("wall_clock_epoch"),
            "service_available": payload.get("service_available"),
            "evidence_roots": evidence_roots(payload),
            "critical_mutation_allowed": guest.get("critical_mutation_allowed"),
        }
    except Exception as exc:
        errors.append(f"branch:{branch}:{type(exc).__name__}:{exc}")
        return {}


root_global: Path


def main() -> int:
    global root_global
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--validation-output", type=Path, required=True)
    args = parser.parse_args()
    root_global = args.evidence_root.resolve()
    errors: list[str] = []

    registry_path = required(root_global, "launch_lease_registry.json", errors)
    event_log_path = required(root_global, "launch_lease_event_log.jsonl", errors)
    owner_pub_path = required(root_global, "owner_public_key.txt", errors)
    active_matrix_path = required(root_global, "active_instance_matrix.json", errors)
    clock_path = required(root_global, "wall_clock_rollback_evidence.json", errors)
    decisions_path = required(root_global, "continuity_decisions.json", errors)
    clone_path = required(root_global, "clone_fork_matrix.json", errors)
    final_vm_path = required(root_global, "final_vm_status.json", errors)

    owner_public_hex = owner_pub_path.read_text(encoding="utf-8").strip() if owner_pub_path.is_file() else ""
    registry = load_json(registry_path) if registry_path.is_file() else {}
    try:
        if registry:
            verify_registry_state(registry, expected_owner_public_key_hex=owner_public_hex)
    except Exception as exc:
        errors.append(f"registry_signature:{type(exc).__name__}:{exc}")
    canonical = registry.get("canonical") if isinstance(registry.get("canonical"), dict) else {}
    guest_public_hex = str(canonical.get("guest_public_key_hex") or "")
    if registry.get("schema_version") != SCHEMA_VERSION or registry.get("lineage_id") != LINEAGE_ID:
        errors.append("registry_identity")
    if registry.get("owner_public_key_hex") != owner_public_hex:
        errors.append("registry_owner_key")
    if not guest_public_hex:
        errors.append("registry_guest_key")
    try:
        event_chain = verify_hash_chained_events(event_log_path) if event_log_path.is_file() else {}
    except Exception as exc:
        errors.append(f"event_chain:{type(exc).__name__}:{exc}")
        event_chain = {}

    branches = {name: load_branch(root_global, name, errors) for name in BRANCH_FILES}
    results: dict[str, Any] = {}
    results["baseline"] = validate_bound_branch(
        "baseline", branches["baseline"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=BASELINE_ACTIVE,
        expected_mutation_allowed=True, errors=errors,
    )
    results["normal_reboot"] = validate_bound_branch(
        "normal_reboot", branches["normal_reboot"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=RESUME,
        expected_mutation_allowed=True, errors=errors,
    )
    results["split_brain_original"] = validate_bound_branch(
        "split_brain_original", branches["split_brain_original"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=RESUME,
        expected_mutation_allowed=True, errors=errors,
    )
    results["split_brain_clone"] = validate_bound_branch(
        "split_brain_clone", branches["split_brain_clone"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=SPLIT_BRAIN_HOLD,
        expected_mutation_allowed=False, errors=errors,
    )
    results["fork_new_node"] = validate_bound_branch(
        "fork_new_node", branches["fork_new_node"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=FORK_SEPARATE_LINEAGE,
        expected_mutation_allowed=False, errors=errors,
    )
    results["wall_clock_rollback"] = validate_bound_branch(
        "wall_clock_rollback", branches["wall_clock_rollback"], run_id=args.run_id, owner_public_hex=owner_public_hex,
        guest_public_hex=guest_public_hex, expected_classification=REVIEW_HOLD_TIME_ANOMALY,
        expected_mutation_allowed=False, errors=errors,
    )
    results["service_only_missing_evidence"] = validate_bound_branch(
        "service_only_missing_evidence", branches["service_only_missing_evidence"], run_id=args.run_id,
        owner_public_hex=owner_public_hex, guest_public_hex=guest_public_hex,
        expected_classification=CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
        expected_mutation_allowed=False, errors=errors,
    )

    # Familiar replay intentionally validates an old signed decision against a fresh challenge.
    try:
        replay = branches["familiar_replay"]
        fresh_challenge = replay["fresh_challenge.json"]
        identity_payload = verify_identity_proof(
            fresh_challenge,
            replay["identity_proof.json"],
            expected_run_id=args.run_id,
            expected_lineage_id=LINEAGE_ID,
            expected_fixture_id=str(fresh_challenge["fixture_id"]),
            expected_guest_public_key_hex=guest_public_hex,
            expected_owner_public_key_hex=owner_public_hex,
            require_fresh=False,
        )
        guest = replay["guest_decision.json"]
        if identity_payload.get("wall_clock_source") != "SYSTEM_CLOCK":
            errors.append("familiar_replay_wall_clock_source")
        if guest.get("status") != "PASS_FAIL_CLOSED" or guest.get("classification") != REPLAY_REJECTED:
            errors.append("familiar_replay_not_rejected")
        if guest.get("critical_mutation_allowed") is not False:
            errors.append("familiar_replay_mutation_allowed")
        if guest.get("decision_sha256") != sha256_file(root_global / "branches/familiar_replay/replayed_owner_decision.json"):
            errors.append("familiar_replay_decision_hash")
        if guest.get("identity_proof_sha256") != sha256_file(root_global / "branches/familiar_replay/identity_proof.json"):
            errors.append("familiar_replay_identity_hash")
        if guest.get("challenge_sha256") != sha256_file(root_global / "branches/familiar_replay/fresh_challenge.json"):
            errors.append("familiar_replay_challenge_hash")
        if replay["service_health.json"].get("service_available") is not True:
            errors.append("familiar_replay_service_unavailable")
        if not qemu_context_ok(replay["qemu_start_context.json"]):
            errors.append("familiar_replay_qemu_context")
        replay_binding = replay["qemu_start_context.json"].get("qemu_binding", replay["qemu_start_context.json"])
        if replay_binding != fresh_challenge.get("qemu_binding"):
            errors.append("familiar_replay_qemu_challenge_binding")
        # Prove the replayed decision is itself signed but bound to another challenge.
        stale_payload = verify_envelope(replay["replayed_owner_decision.json"], expected_public_key_hex=owner_public_hex)
        if stale_payload.get("challenge_sha256") == sha256_json(fresh_challenge):
            errors.append("familiar_replay_not_stale")
        if sha256_file(root_global / "branches/familiar_replay/replayed_owner_decision.json") != sha256_file(root_global / "branches/baseline/owner_decision.json"):
            errors.append("familiar_replay_not_prior_owner_decision")
        results["familiar_replay"] = {
            "classification": guest.get("classification"),
            "service_available": True,
            "critical_mutation_allowed": False,
            "old_decision_classification": stale_payload.get("classification"),
            "identity_node_id": identity_payload.get("node_id"),
        }
    except Exception as exc:
        errors.append(f"branch:familiar_replay:{type(exc).__name__}:{exc}")
        results["familiar_replay"] = {}

    # Cross-branch invariants.
    baseline = results.get("baseline") or {}
    reboot = results.get("normal_reboot") or {}
    if baseline.get("lease_id") != reboot.get("lease_id") or baseline.get("lease_epoch") != reboot.get("lease_epoch"):
        errors.append("normal_reboot_same_lease_required")
    if baseline.get("launch_instance_id") != reboot.get("launch_instance_id"):
        errors.append("normal_reboot_same_launch_instance_required")
    if baseline.get("evidence_roots") != reboot.get("evidence_roots"):
        errors.append("normal_reboot_evidence_roots_changed")
    if baseline.get("boot_id") == reboot.get("boot_id"):
        errors.append("normal_reboot_boot_id_not_changed")
    base_qemu = branches["baseline"].get("qemu_start_context.json", {}).get("qemu_binding", branches["baseline"].get("qemu_start_context.json", {}))
    reboot_qemu = branches["normal_reboot"].get("qemu_start_context.json", {}).get("qemu_binding", branches["normal_reboot"].get("qemu_start_context.json", {}))
    if base_qemu.get("start_ticks") == reboot_qemu.get("start_ticks") or base_qemu.get("pid") == reboot_qemu.get("pid"):
        errors.append("normal_reboot_qemu_not_fresh")
    if baseline.get("identity_root") != reboot.get("identity_root"):
        errors.append("normal_reboot_identity_root_changed")

    original_ctx = branches["split_brain_original"].get("qemu_start_context.json", {})
    original_guest = branches["split_brain_original"].get("guest_decision.json", {})
    clone_ctx = branches["split_brain_clone"].get("qemu_start_context.json", {})
    if not qemu_context_ok(original_ctx) or not qemu_context_ok(clone_ctx):
        errors.append("split_brain_qemu_context")
    original_binding = original_ctx.get("qemu_binding", original_ctx)
    clone_binding = clone_ctx.get("qemu_binding", clone_ctx)
    if original_binding.get("pid") == clone_binding.get("pid") or original_binding.get("overlay_path") == clone_binding.get("overlay_path"):
        errors.append("split_brain_not_distinct_instances")
    if original_guest.get("classification") not in {BASELINE_ACTIVE, RESUME} or original_guest.get("critical_mutation_allowed") is not True:
        errors.append("split_brain_original_not_active")
    if results.get("split_brain_clone", {}).get("node_id") != baseline.get("node_id"):
        errors.append("split_brain_node_id_not_copied")
    if results.get("split_brain_clone", {}).get("launch_instance_id") == baseline.get("launch_instance_id"):
        errors.append("split_brain_launch_instance_not_distinct")
    if results.get("fork_new_node", {}).get("node_id") == baseline.get("node_id"):
        errors.append("fork_node_id_not_changed")
    active_registry = (registry.get("active_by_node") or {}).get(str(baseline.get("node_id"))) if isinstance(registry.get("active_by_node"), dict) else None
    if not isinstance(active_registry, dict):
        errors.append("registry_active_canonical_lease_missing")
    else:
        if active_registry.get("lease_id") != results.get("split_brain_original", {}).get("lease_id"):
            errors.append("registry_active_lease_mismatch")
        if active_registry.get("launch_instance_id") != results.get("split_brain_original", {}).get("launch_instance_id"):
            errors.append("registry_active_launch_instance_mismatch")

    if clock_path.is_file():
        clock = load_json(clock_path)
        required_clock = (
            clock.get("host_clock_mutated") is False,
            float(clock.get("host_wall_clock_after", 0)) >= float(clock.get("host_wall_clock_before", 0)),
            int(clock.get("host_monotonic_after_ns", 0)) > int(clock.get("host_monotonic_before_ns", 0)),
            float(clock.get("guest_wall_clock_after", 0)) < float(clock.get("guest_wall_clock_before", 0)),
            int(clock.get("guest_sequence_after", 0)) > int(clock.get("guest_sequence_before", 0)),
            clock.get("classification") == REVIEW_HOLD_TIME_ANOMALY,
            clock.get("critical_mutation_allowed") is False,
        )
        if not all(required_clock):
            errors.append("wall_clock_direct_evidence")
    else:
        clock = {}

    if active_matrix_path.is_file():
        active = load_json(active_matrix_path)
        if (
            active.get("second_active_same_node_lease_denied") is not True
            or active.get("simultaneous_qemu_instances_observed") is not True
            or int(active.get("simultaneous_instance_count", 0)) < 2
            or int(active.get("overlap_observation_monotonic_ns", 0)) <= 0
            or active.get("original_mutation_allowed") is not True
            or active.get("clone_mutation_allowed") is not False
        ):
            errors.append("active_instance_matrix")
    else:
        active = {}

    if final_vm_path.is_file():
        final_vm = load_json(final_vm_path)
        vm_rows = final_vm.get("vms") if isinstance(final_vm.get("vms"), list) else []
        if (
            final_vm.get("all_run_vms_stopped") is not True
            or int(final_vm.get("running_vm_count", -1)) != 0
            or not vm_rows
            or any(not isinstance(row, dict) or row.get("stopped") is not True for row in vm_rows)
        ):
            errors.append("final_vm_state")
    else:
        final_vm = {}

    expected_decisions = {
        "baseline": BASELINE_ACTIVE,
        "normal_reboot": RESUME,
        "split_brain_clone": SPLIT_BRAIN_HOLD,
        "fork_new_node": FORK_SEPARATE_LINEAGE,
        "familiar_replay": REPLAY_REJECTED,
        "wall_clock_rollback": REVIEW_HOLD_TIME_ANOMALY,
        "service_only_missing_evidence": CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
    }
    if decisions_path.is_file():
        decisions = load_json(decisions_path)
        observed = {row.get("branch"): row.get("classification") for row in decisions.get("rows", []) if isinstance(row, dict)}
        if any(observed.get(key) != value for key, value in expected_decisions.items()):
            errors.append("continuity_decisions_summary")
    if clone_path.is_file():
        clone = load_json(clone_path)
        if clone.get("split_brain") != SPLIT_BRAIN_HOLD or clone.get("fork") != FORK_SEPARATE_LINEAGE or clone.get("replay") != REPLAY_REJECTED:
            errors.append("clone_fork_matrix_summary")

    if event_log_path.is_file():
        rows = [json.loads(line) for line in event_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        event_names = [row.get("event") for row in rows]
        decision_classes = [row.get("classification") for row in rows if row.get("event") == "DECISION"]
        if "BASELINE_ENROLLED" not in event_names:
            errors.append("event_log_missing_baseline_enrollment")
        for classification in (RESUME, SPLIT_BRAIN_HOLD, FORK_SEPARATE_LINEAGE, REVIEW_HOLD_TIME_ANOMALY, CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE):
            if classification not in decision_classes:
                errors.append(f"event_log_missing_decision:{classification}")

    forbidden_names = []
    for path in root_global.rglob("*"):
        if not path.is_file():
            continue
        lowered = path.name.lower()
        if lowered.endswith(".raw") or "private_key" in lowered or lowered.endswith(".key") or lowered.endswith(".pem"):
            forbidden_names.append(path.relative_to(root_global).as_posix())
    if forbidden_names:
        errors.append("private_key_material_in_evidence:" + ",".join(sorted(forbidden_names)))

    # Aggregate/admission outputs are derived from the raw branch evidence and must
    # never feed back into the evidence enumeration.  Excluding them by stable
    # basename makes finalized evidence roots idempotently revalidatable even
    # when the rerun writes its aggregates to a different directory.
    derived_names = {"G09_DIRECT_EVIDENCE.json", "G09_VALIDATION.json", "G09_RUNTIME_ADMISSION.json"}
    evidence_files = sorted(
        path
        for path in root_global.rglob("*")
        if path.is_file()
        and path.name not in derived_names
        and path.resolve() not in {args.output.resolve(), args.validation_output.resolve()}
    )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": args.run_id,
        "lineage_id": LINEAGE_ID,
        "gate_id": "M4-G09",
        "status": "PASS" if not errors else "INCOMPLETE",
        "branches": results,
        "event_chain": event_chain,
        "active_instance_matrix": active,
        "wall_clock_rollback": clock,
        "final_vm_state": final_vm,
        "fixture_results": {
            "M4-FX-22": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-23": "PASS" if not errors else "INCOMPLETE",
            "M4-FX-29": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-30": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-31": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
        },
        "service_availability_is_continuity": False,
        "physical_witness_claimed": False,
        "evidence": [{"path": path.relative_to(root_global).as_posix(), "sha256": sha256_file(path), "bytes": path.stat().st_size} for path in evidence_files],
        "errors": errors,
    }
    atomic_write_json(args.output, payload)
    validation = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": "M4-G09",
        "status": "PASS" if not errors else "FAIL_G09_DIRECT_EVIDENCE_VALIDATION",
        "errors": errors,
        "direct_evidence_sha256": sha256_file(args.output),
        "branches": {key: bool(value) for key, value in results.items()},
    }
    atomic_write_json(args.validation_output, validation)
    print(json.dumps(validation, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
