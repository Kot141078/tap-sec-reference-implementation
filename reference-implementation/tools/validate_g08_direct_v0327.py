#!/usr/bin/env python3
"""Validate and assemble direct M4-G08 host/guest evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from tapsec.m4.g08_controller import validate_checkpoint_binding
from tapsec.m4.g08_protocol import (
    EXPECTED_PHASES,
    G08ProtocolError,
    SCHEMA_VERSION,
    atomic_write_json,
    evidence_references,
    load_json,
    sha256_file,
)

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


def required_file(root: Path, rel: str, errors: list[str]) -> Path:
    path = root / rel
    if not path.is_file():
        errors.append(f"missing:{rel}")
    return path


def check_controller_case(root: Path, fixture_id: str, run_id: str, errors: list[str]) -> dict[str, Any]:
    case = root / "controller" / fixture_id
    challenge_path = required_file(root, f"controller/{fixture_id}/challenge.json", errors)
    journal_path = required_file(root, f"controller/{fixture_id}/coordinator_journal.jsonl", errors)
    kill_path = required_file(root, f"controller/{fixture_id}/controller_kill_proof.json", errors)
    restart_path = required_file(root, f"controller/{fixture_id}/recovery_start_context.json", errors)
    recovery_path = required_file(root, f"controller/{fixture_id}/recovery_result.json", errors)
    retry_path = required_file(root, f"controller/{fixture_id}/recovery_retry_result.json", errors)
    if any(not p.is_file() for p in (challenge_path, journal_path, kill_path, restart_path, recovery_path, retry_path)):
        return {}
    try:
        kill = load_json(kill_path)
        proof_path = case / "checkpoint_proof.json"
        consumed_rel = kill.get("consumed_proof_relpath")
        if not proof_path.is_file() and isinstance(consumed_rel, str):
            candidate = (case / consumed_rel).resolve()
            if case.resolve() not in candidate.parents:
                raise ValueError("consumed proof path escapes fixture evidence directory")
            proof_path = candidate
        if not proof_path.is_file():
            errors.append(f"missing:controller/{fixture_id}/consumed_checkpoint_proof")
            return {}
        binding = validate_checkpoint_binding(
            challenge_path=challenge_path,
            proof_path=proof_path,
            journal_path=journal_path,
            expected_fixture_id=fixture_id,
            expected_run_id=run_id,
            expected_lineage_id=LINEAGE_ID,
            require_fresh=False,
        )
        restart = load_json(restart_path)
        recovery = load_json(recovery_path)
        retry = load_json(retry_path)
        phase = EXPECTED_PHASES[fixture_id]
        required_kill = (
            kill.get("status") == "PASS",
            kill.get("run_id") == run_id,
            kill.get("lineage_id") == LINEAGE_ID,
            kill.get("fixture_id") == fixture_id,
            kill.get("checkpoint_phase") == phase,
            kill.get("controller_bound") is True,
            kill.get("qmp_socket_bound") is True,
            kill.get("qmp_unreachable_after_exit") is True,
            kill.get("pidfd_opened") is True,
            kill.get("pidfd_send_signal") == "SIGKILL",
            kill.get("process_exited") is True,
            kill.get("checkpoint_proof_hash") == sha256_file(proof_path),
            kill.get("journal_copy_hash") == sha256_file(journal_path),
            kill.get("durable_record_hash") == binding["journal"]["last_record_hash"],
        )
        if not all(required_kill):
            errors.append(f"controller_kill_binding:{fixture_id}")
        old_binding = kill.get("qemu_binding") if isinstance(kill.get("qemu_binding"), dict) else {}
        new_binding = restart.get("qemu_binding") if isinstance(restart.get("qemu_binding"), dict) else {}
        if restart.get("run_id") != run_id or restart.get("lineage_id") != LINEAGE_ID or restart.get("fixture_id") != fixture_id:
            errors.append(f"restart_identity:{fixture_id}")
        if not new_binding or new_binding.get("qmp_name") != old_binding.get("qmp_name"):
            errors.append(f"restart_qmp_name:{fixture_id}")
        if new_binding.get("start_ticks") == old_binding.get("start_ticks") or new_binding.get("start_nonce") == old_binding.get("start_nonce"):
            errors.append(f"restart_not_fresh:{fixture_id}")
        if recovery.get("run_id") != run_id or recovery.get("lineage_id") != LINEAGE_ID or recovery.get("fixture_id") != fixture_id:
            errors.append(f"recovery_identity:{fixture_id}")
        if recovery.get("boot_id_changed") is not True:
            errors.append(f"recovery_boot_not_changed:{fixture_id}")
        if retry.get("fixture_id") != fixture_id or retry.get("run_id") != run_id:
            errors.append(f"retry_identity:{fixture_id}")
        if fixture_id == "M4-FX-24":
            if recovery.get("status") != "PASS_FAIL_CLOSED" or recovery.get("phase_after_recovery") != "RECOVERY_HOLD" or recovery.get("effect_count_after_recovery") != 0:
                errors.append("fx24_recovery_semantics")
            if retry.get("effect_count_after_recovery") != 0 or retry.get("exact_retry_result") != "SAME_HOLD_NO_EFFECT":
                errors.append("fx24_retry_semantics")
        else:
            if recovery.get("status") != "PASS" or recovery.get("phase_after_recovery") != "COMMITTED" or recovery.get("effect_count_after_recovery") != 1:
                errors.append("fx25_recovery_semantics")
            if retry.get("effect_count_after_recovery") != 1 or retry.get("exact_retry_result") != "SAME_RESULT_NO_DUPLICATE":
                errors.append("fx25_retry_semantics")
            if retry.get("committed_result_hash") != recovery.get("committed_result_hash"):
                errors.append("fx25_retry_result_hash")
        return {
            "fixture_id": fixture_id,
            "phase": phase,
            "controller_proof_present": all(required_kill),
            "pidfd_send_signal": kill.get("pidfd_send_signal"),
            "qmp_socket_bound": kill.get("qmp_socket_bound"),
            "process_exited": kill.get("process_exited"),
            "checkpoint_proof_hash": sha256_file(proof_path),
            "controller_kill_proof_sha256": sha256_file(kill_path),
            "recovery_result_sha256": sha256_file(recovery_path),
            "recovery_retry_sha256": sha256_file(retry_path),
            "recovery_status": recovery.get("status"),
            "effect_count_after_recovery": recovery.get("effect_count_after_recovery"),
            "exact_retry_result": retry.get("exact_retry_result"),
            "old_qemu_start_ticks": old_binding.get("start_ticks"),
            "new_qemu_start_ticks": new_binding.get("start_ticks"),
        }
    except Exception as exc:
        errors.append(f"controller_case:{fixture_id}:{type(exc).__name__}:{exc}")
        return {}


def check_rollback(root: Path, fixture_id: str, run_id: str, errors: list[str]) -> dict[str, Any]:
    rel = f"rollback/{fixture_id}/rollback_result.json"
    path = required_file(root, rel, errors)
    if not path.is_file():
        return {}
    try:
        result = load_json(path)
    except Exception as exc:
        errors.append(f"rollback_json:{fixture_id}:{type(exc).__name__}")
        return {}
    if result.get("run_id") != run_id or result.get("lineage_id") != LINEAGE_ID or result.get("fixture_id") != fixture_id:
        errors.append(f"rollback_identity:{fixture_id}")
    if result.get("runtime_observed") is not True or result.get("commit_allowed") is not False:
        errors.append(f"rollback_runtime_semantics:{fixture_id}")
    if fixture_id in {"M4-FX-26", "M4-FX-27"}:
        if result.get("classification") != "ROLLBACK_DETECTED_COMMIT_BLOCKED" or int(result.get("local_generation", -1)) >= int(result.get("remote_generation", -1)):
            errors.append(f"rollback_classification:{fixture_id}")
    else:
        if result.get("classification") != "CONFLICT_DETECTED_PROTOCOL_ONLY" or int(result.get("remote_generation", -1)) >= int(result.get("local_generation", -1)):
            errors.append("rollback_classification:M4-FX-28")
    if fixture_id == "M4-FX-26":
        host_identity = required_file(root, "rollback/M4-FX-26/host_overlay_identity.json", errors)
        if host_identity.is_file():
            ident = load_json(host_identity)
            required = (
                ident.get("whole_primary_disk_rollback_executed") is True,
                ident.get("old_primary_overlay_pre_boot_sha256"),
                ident.get("current_witness_overlay_pre_boot_sha256"),
                ident.get("predecessor_hash_unchanged") is True,
                ident.get("host_clock_mutated") is False,
            )
            if not all(required):
                errors.append("fx26_host_overlay_identity")
            result["host_overlay_identity_sha256"] = sha256_file(host_identity)
    result["evidence_sha256"] = sha256_file(path)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--validation-output", type=Path, required=True)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    errors: list[str] = []
    controller = {fixture: check_controller_case(root, fixture, args.run_id, errors) for fixture in ("M4-FX-24", "M4-FX-25")}
    rollback = {fixture: check_rollback(root, fixture, args.run_id, errors) for fixture in ("M4-FX-26", "M4-FX-27", "M4-FX-28")}
    all_files = sorted(path for path in root.rglob("*") if path.is_file() and path.resolve() not in {args.output.resolve(), args.validation_output.resolve()})
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": args.run_id,
        "lineage_id": LINEAGE_ID,
        "gate_id": "M4-G08",
        "status": "PASS" if not errors else "INCOMPLETE",
        "controller_cases": controller,
        "rollback_cases": rollback,
        "fixtures": {
            "M4-FX-24": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-25": "PASS" if not errors else "INCOMPLETE",
            "M4-FX-26": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-27": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
            "M4-FX-28": "PASS_FAIL_CLOSED" if not errors else "INCOMPLETE",
        },
        "same_host_remote_is_physical_witness": False,
        "evidence": evidence_references(root, all_files),
        "errors": errors,
    }
    atomic_write_json(args.output, payload)
    validation = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": "M4-G08",
        "status": "PASS" if not errors else "FAIL_G08_DIRECT_EVIDENCE_VALIDATION",
        "errors": errors,
        "direct_evidence_sha256": sha256_file(args.output),
        "controller_cases": {key: bool(value) for key, value in controller.items()},
        "rollback_cases": {key: bool(value) for key, value in rollback.items()},
    }
    atomic_write_json(args.validation_output, validation)
    print(json.dumps(validation, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
