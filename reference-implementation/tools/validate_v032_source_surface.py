#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TARGET_RELEASE = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"
REQUIRED = [
    "src/tapsec/m4/coordinator.py",
    "src/tapsec/m4/supervisor.py",
    "src/tapsec/m4/freeze.py",
    "src/tapsec/m4/continuity.py",
    "src/tapsec/m4/launch_lease.py",
    "src/tapsec/m4/fixture_backend.py",
    "tools/m4_v032_runtime_campaign.py",
    "tools/m4_g03_actor.py",
    "tests/test_g03_runtime_harness_v0324.py",
    "tests/test_g03_host_neutral_preflight_v0325.py",
    "docs/G03_HOST_NEUTRAL_PREFLIGHT_v0_3_2_5.md",
    "docs/G04_DELEGATED_SUBGROUP_SINGLE_WRITER_REPAIR_v0_3_2_6.md",
    "deploy/systemd/supervisor.json.template",
    "tests/test_g04_delegated_single_writer_v0326.py",
    "tools/validate_g04_single_writer_v0326.py",
    "src/tapsec/m4/g08_protocol.py",
    "src/tapsec/m4/g08_controller.py",
    "tools/m4_g08_guest_checkpoint.py",
    "tools/m4_g08_host_controller.py",
    "tools/validate_g08_direct_v0327.py",
    "tests/test_g08_direct_protocol_v0327.py",
    "tests/test_g08_controller_bindings_v0327.py",
    "tests/test_g08_direct_validator_v0327.py",
    "tests/test_g08_runtime_admission_v0327.py",
    "docs/G08_PIDFD_QMP_DIRECT_CRASH_RECOVERY_REPAIR_v0_3_2_7.md",
    "src/tapsec/m4/g09_protocol.py",
    "tools/m4_g09_host_lease_controller.py",
    "tools/m4_g09_guest_probe.py",
    "tools/validate_g09_direct_v0328.py",
    "tests/test_g09_durable_lease_v0328.py",
    "tests/test_g09_guest_decision_v0328.py",
    "tests/test_g09_direct_validator_v0328.py",
    "tests/test_g09_runtime_admission_v0328.py",
    "docs/G09_DURABLE_LEASE_AND_REAL_CONTINUITY_TOPOLOGY_v0_3_2_8.md",
    "src/tapsec/m4/g10_protocol.py",
    "src/tapsec/m4/g10_service.py",
    "src/tapsec/m4/g10_adapter.py",
    "src/tapsec/m4/g11_memory_gate.py",
    "tools/m4_g10_ownerctl.py",
    "tools/m4_g10_g11_client.py",
    "tools/validate_g10_g11_direct_v0329.py",
    "tests/test_g10_live_freeze_v0329.py",
    "tests/test_g11_live_memory_gate_v0329.py",
    "tests/test_g10_g11_direct_validator_v0329.py",
    "tests/test_g10_g11_runtime_admission_v0329.py",
    "tests/test_g10_g11_systemd_surface_v0329.py",
    "deploy/systemd/katy-mutation-adapter.service.template",
    "deploy/systemd/katy-memory-gate.service.template",
    "docs/G10_G11_LIVE_FREEZE_REENTRY_MEMORY_GATE_v0_3_2_9.md",
    "tools/merge_m4_fixture_results.py",
    "schemas/m4-v032-runtime-evidence.schema.json",
    "schemas/m4-v032-final-status.schema.json",
]
FORBIDDEN_ACTIVE = [
    "COMPLETE_SYNTHETIC_DAC_PEERCRED_PROC_MATRIX",
    "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_1",
    "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3\"",
    "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_1\"",
    "katy_m4_impl_local_closure_20260726_093845",
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--mode", choices=("auto", "candidate", "release"), default="auto")
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []
    for rel in REQUIRED:
        if not (root / rel).is_file():
            errors.append(f"MISSING_REQUIRED:{rel}")
    release_id = (root / "RELEASE_ID").read_text(encoding="utf-8").strip() if (root / "RELEASE_ID").is_file() else ""
    if release_id != TARGET_RELEASE:
        errors.append(f"RELEASE_ID_MISMATCH:{release_id}")
    expected_predecessor = "katy_m4_20260725_162031"

    def load_status_json(rel: str) -> dict:
        path = root / rel
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            errors.append(f"STATUS_JSON_INVALID:{rel}")
            return {}
        if not isinstance(value, dict):
            errors.append(f"STATUS_JSON_NOT_OBJECT:{rel}")
            return {}
        return value

    qa = load_status_json("QA_REPORT.json")
    release_root = load_status_json("RELEASE_ROOT.json")
    source_pin = load_status_json("SOURCE_PIN.json")
    mode = args.mode
    if mode == "auto":
        mode = "release" if bool(release_root.get("public_release_created")) else "candidate"

    if mode == "candidate":
        for rel, payload in (("QA_REPORT.json", qa), ("RELEASE_ROOT.json", release_root)):
            if payload.get("authoritative_predecessor_run") != expected_predecessor:
                errors.append(f"PREDECESSOR_PROVENANCE_MISMATCH:{rel}")
            if bool(payload.get("public_release_created")):
                errors.append(f"CANDIDATE_FALSE_RELEASE_CLAIM:{rel}")
            status_text = str(payload.get("status") or payload.get("candidate_status") or "")
            if "UNEXECUTED" not in status_text:
                errors.append(f"CANDIDATE_STATUS_NOT_UNEXECUTED:{rel}")
        allowed_predecessor_surfaces = {"QA_REPORT.json", "RELEASE_ROOT.json"}
    else:
        if release_root.get("authoritative_predecessor_run") != expected_predecessor:
            errors.append("RELEASE_PREDECESSOR_PROVENANCE_MISMATCH:RELEASE_ROOT.json")
        if not bool(release_root.get("public_release_created")):
            errors.append("RELEASE_CREATED_FLAG_FALSE:RELEASE_ROOT.json")
        if release_root.get("overall") != "M4_PARTIAL_PASS_WITH_BLOCKED_GATES":
            errors.append("RELEASE_OVERALL_MISMATCH:RELEASE_ROOT.json")
        if not bool(release_root.get("M4_LOCAL_HOST_BOUNDARY_PASS")):
            errors.append("RELEASE_LOCAL_BOUNDARY_FALSE:RELEASE_ROOT.json")
        if bool(release_root.get("M4_FULL_PASS")):
            errors.append("RELEASE_FALSE_FULL_PASS:RELEASE_ROOT.json")
        for field in ("published", "promotion_performed", "predecessor_changed"):
            if bool(release_root.get(field)):
                errors.append(f"RELEASE_FORBIDDEN_TRUE:{field}")
        if qa.get("release_id") != TARGET_RELEASE:
            errors.append("RELEASE_ID_MISMATCH:QA_REPORT.json")
        if qa.get("status") != "PASS_LOCAL_PARTIAL_RELEASE":
            errors.append("RELEASE_QA_STATUS_MISMATCH")
        if qa.get("overall") != "M4_PARTIAL_PASS_WITH_BLOCKED_GATES":
            errors.append("RELEASE_QA_OVERALL_MISMATCH")
        if qa.get("errors") not in ([], None):
            errors.append("RELEASE_QA_ERRORS_NONEMPTY")
        if source_pin.get("authoritative_predecessor_run") != expected_predecessor:
            errors.append("RELEASE_PREDECESSOR_PROVENANCE_MISMATCH:SOURCE_PIN.json")
        if source_pin.get("release_id") != TARGET_RELEASE:
            errors.append("RELEASE_ID_MISMATCH:SOURCE_PIN.json")
        allowed_predecessor_surfaces = {"RELEASE_ROOT.json", "SOURCE_PIN.json"}

    scan_roots = ["src", "tools", "tests", "schemas", "registry", "deploy", "RELEASE_ID", "QA_REPORT.json", "RELEASE_ROOT.json", "SOURCE_PIN.json"]
    for relroot in scan_roots:
        start = root / relroot
        files = [start] if start.is_file() else list(start.rglob("*")) if start.exists() else []
        for path in files:
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.name in {"validate_v031_source_surface.py", "validate_v032_source_surface.py", "m4_v031_runtime_campaign.py"}:
                continue
            text_value = path.read_text(encoding="utf-8", errors="ignore")
            rel_path = str(path.relative_to(root))
            if expected_predecessor in text_value and rel_path not in allowed_predecessor_surfaces:
                errors.append(f"FORBIDDEN_ACTIVE_PREDECESSOR_TOKEN:{rel_path}")
            for token in FORBIDDEN_ACTIVE:
                if token in text_value and "docs/history" not in str(path.relative_to(root)):
                    errors.append(f"FORBIDDEN_ACTIVE_TOKEN:{path.relative_to(root)}:{token}")
    coord = (root / "src/tapsec/m4/coordinator.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("os.fsync", "prior_record_hash", "record_checksum", "recovery_hold"):
        if token not in coord:
            errors.append(f"COORDINATOR_DURABILITY_TOKEN_MISSING:{token}")
    runtime = (root / "tools/m4_v032_runtime_campaign.py").read_text(encoding="utf-8", errors="ignore")
    if "runuser" in runtime:
        errors.append("G03_ACTIVE_HARNESS_MUST_NOT_USE_RUNUSER")
    for token in ("setpriv", "--clear-groups", "identity_transition_preflight.json", "G03_IDENTITY_TRANSITION", "g03_progress.jsonl", "G03_ACTOR_BATCH_TIMEOUT", "252"):
        if token not in runtime:
            errors.append(f"G03_RUNTIME_REPAIR_TOKEN_MISSING:{token}")
    test_text = (root / "tests/test_g03_runtime_harness_v0324.py").read_text(encoding="utf-8", errors="ignore")
    if "def _actor_command" in test_text or "subprocess.run(\n        _actor_command" in test_text:
        errors.append("G03_SOURCE_TESTS_MUST_NOT_REQUIRE_HOST_CAP_SETGID")
    if "_run_actor_batch_in_process" not in test_text:
        errors.append("G03_HOST_NEUTRAL_ACTOR_UNIT_PATH_MISSING")
    actor = (root / "tools/m4_g03_actor.py").read_text(encoding="utf-8", errors="ignore")
    for forbidden in ("print(data", "read_text()", "read_bytes()"):
        if forbidden in actor:
            errors.append(f"G03_ACTOR_CONTENT_LEAK_PATTERN:{forbidden}")
    for token in (
        "SO_PEERCRED",
        "memory.events",
        "cpu.stat",
        "pids.max",
        "/proc/",
        "pidfd",
        "tlc_execution",
    ):
        if token not in runtime:
            errors.append(f"RUNTIME_DIRECT_EVIDENCE_TOKEN_MISSING:{token}")
    supervisor = (root / "src/tapsec/m4/supervisor.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("CgroupV2Supervisor", "resolve_delegated_layout", "supervisor_rpc_call", "single_writer"):
        if token not in supervisor:
            errors.append(f"G04_SINGLE_WRITER_TOKEN_MISSING:{token}")
    g04_start = runtime.find("def run_g04(")
    g04_end = runtime.find("\n\ndef run_g10", g04_start)
    g04_body = runtime[g04_start:g04_end] if g04_start >= 0 and g04_end > g04_start else ""
    if "supervisor_rpc_call" not in g04_body:
        errors.append("G04_RUNTIME_CAMPAIGN_NOT_RPC_CLIENT")
    for forbidden in ('memory.max").write_text', 'cpu.max").write_text', 'pids.max").write_text', 'cgroup.procs").write_text'):
        if forbidden in g04_body:
            errors.append(f"G04_CONTROLLER_DIRECT_CGROUP_WRITE:{forbidden}")
    g08_start = runtime.find("def run_g08(")
    g08_end = runtime.find("\n\ndef run_g09", g08_start)
    g08_body = runtime[g08_start:g08_end] if g08_start >= 0 and g08_end > g08_start else ""
    for token in (
        "DIRECT_G08_PIDFD_QMP_RECOVERY_EVIDENCE_REQUIRED",
        "controller_cases",
        "rollback_cases",
        "pidfd_send_signal",
        "SAME_HOLD_NO_EFFECT",
        "SAME_RESULT_NO_DUPLICATE",
        "G08_DIRECT_EVIDENCE.json",
    ):
        if token not in g08_body:
            errors.append(f"G08_DIRECT_ADMISSION_TOKEN_MISSING:{token}")
    for forbidden in (
        "checkpoint_proofs.json",
        "coordinator_crash_recovery_matrix.json",
        "restart_recovery_matrix.json",
        "rollback_evidence.json",
        "CONTROLLER_PROOF_REQUIRED",
    ):
        if forbidden in g08_body:
            errors.append(f"G08_SYNTHETIC_RUNTIME_SURFACE_PRESENT:{forbidden}")
    controller = (root / "src/tapsec/m4/g08_controller.py").read_text(encoding="utf-8", errors="ignore")
    for token in (
        "os.pidfd_open",
        "signal.pidfd_send_signal",
        "query-name",
        "query-status",
        "atomic_consume_proof",
        "validate_checkpoint_binding",
        "G08SignalOutcomeError",
        "consumed_proof_relpath",
        "capture_start_context",
    ):
        if token not in controller:
            errors.append(f"G08_CONTROLLER_TOKEN_MISSING:{token}")
    if "os.kill(" in controller or "subprocess" in controller:
        errors.append("G08_CONTROLLER_FORBIDDEN_PROCESS_TARGETING_SURFACE")
    protocol = (root / "src/tapsec/m4/g08_protocol.py").read_text(encoding="utf-8", errors="ignore")
    for token in (
        '"M4-FX-24": "PREPARED"',
        '"M4-FX-25": "REMOTE_APPENDED"',
        "verify_coordinator_journal",
        "POWER_LOSS_BEFORE_WITNESS_COMPLETION",
        "apply_effect_once",
        "run_file_rollback_fixture",
    ):
        if token not in protocol:
            errors.append(f"G08_PROTOCOL_TOKEN_MISSING:{token}")
    validator = (root / "tools/validate_g08_direct_v0327.py").read_text(encoding="utf-8", errors="ignore")
    for token in (
        "controller_kill_binding",
        "restart_not_fresh",
        "boot_id_changed",
        "whole_primary_disk_rollback_executed",
        "consumed_proof_relpath",
    ):
        if token not in validator:
            errors.append(f"G08_VALIDATOR_TOKEN_MISSING:{token}")

    g09_start = runtime.find("def run_g09(")
    g09_end = runtime.find("\n\ndef run_g12", g09_start)
    g09_body = runtime[g09_start:g09_end] if g09_start >= 0 and g09_end > g09_start else ""
    for token in ("DIRECT_G09_DURABLE_LEASE_AND_TOPOLOGY_EVIDENCE_REQUIRED", "G09_DIRECT_EVIDENCE.json", "SPLIT_BRAIN_HOLD", "REPLAY_REJECTED", "REVIEW_HOLD_TIME_ANOMALY"):
        if token not in g09_body:
            errors.append(f"G09_DIRECT_ADMISSION_TOKEN_MISSING:{token}")
    for forbidden in ("LaunchLeaseAuthority(", "uuid.uuid4()", "topology_branches_executed"):
        if forbidden in g09_body:
            errors.append(f"G09_SYNTHETIC_RUNTIME_SURFACE_PRESENT:{forbidden}")
    g09_protocol = (root / "src/tapsec/m4/g09_protocol.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("seal_challenge", "verify_challenge", "challenge_signature_b64", "DurableLeaseRegistry", "append_hash_chained_event", "SPLIT_BRAIN_HOLD", "FORK_SEPARATE_LINEAGE", "CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE"):
        if token not in g09_protocol:
            errors.append(f"G09_PROTOCOL_TOKEN_MISSING:{token}")
    g09_guest = (root / "tools/m4_g09_guest_probe.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("--owner-public-key", "identity-proof", "verify-decision"):
        if token not in g09_guest:
            errors.append(f"G09_GUEST_TOKEN_MISSING:{token}")
    g09_validator = (root / "tools/validate_g09_direct_v0328.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("simultaneous_qemu_instances_observed", "normal_reboot_qemu_not_fresh", "wall_clock_direct_evidence", "private_key_material_in_evidence", "service_availability_is_continuity"):
        if token not in g09_validator:
            errors.append(f"G09_VALIDATOR_TOKEN_MISSING:{token}")

    if "def run_g10_g11(" in runtime:
        errors.append("G10_G11_SYNTHETIC_COMBINED_RUNTIME_SURFACE_PRESENT")
    g10_start = runtime.find("def run_g10(")
    g10_end = runtime.find("\n\ndef run_g11", g10_start)
    g10_body = runtime[g10_start:g10_end] if g10_start >= 0 and g10_end > g10_start else ""
    for token in ("DIRECT_G10_LIVE_FREEZE_REENTRY_EVIDENCE_REQUIRED", "G10_G11_DIRECT_EVIDENCE.json", "M4-FX-32", "automatic_trust"):
        if token not in g10_body:
            errors.append(f"G10_DIRECT_ADMISSION_TOKEN_MISSING:{token}")
    g11_start = runtime.find("def run_g11(")
    g11_end = runtime.find("\n\ndef load_optional_json", g11_start)
    g11_body = runtime[g11_start:g11_end] if g11_start >= 0 and g11_end > g11_start else ""
    for token in ("DIRECT_G11_LIVE_MEMORY_GATE_EVIDENCE_REQUIRED", "M4-FX-33", "M4-FX-34", "M4-FX-35", "M4-FX-36", "private_sister_state_read"):
        if token not in g11_body:
            errors.append(f"G11_DIRECT_ADMISSION_TOKEN_MISSING:{token}")
    g10_protocol = (root / "src/tapsec/m4/g10_protocol.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("DurableFreezeStore", "freeze_epoch", "AUTOMATIC_SAFETY_ROLLBACK", "verify_envelope", "target_frozen"):
        if token not in g10_protocol:
            errors.append(f"G10_PROTOCOL_TOKEN_MISSING:{token}")
    g10_service = (root / "src/tapsec/m4/g10_service.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("SO_PEERCRED", "apply_owner_decision", "record_observation", "controller peer UID denied"):
        if token not in g10_service:
            errors.append(f"G10_SERVICE_TOKEN_MISSING:{token}")
    g11_gate = (root / "src/tapsec/m4/g11_memory_gate.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("GARAGE_DIRECT_WRITE_FORBIDDEN", "CANDIDATE_ONLY", "FOREIGN_LINEAGE_SCOPE_DENIED", "TARGET_OUTSIDE_OWNED_SCOPE", "prior_record_hash", "garage peer UID denied"):
        if token not in g11_gate:
            errors.append(f"G11_MEMORY_GATE_TOKEN_MISSING:{token}")
    g10_validator = (root / "tools/validate_g10_g11_direct_v0329.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("freeze_service_restart_persistence", "freeze_guest_reboot_persistence", "no_automatic_thaw", "forced_rollback", "g11_active_memory_changed", "private_key_material"):
        if token not in g10_validator:
            errors.append(f"G10_G11_VALIDATOR_TOKEN_MISSING:{token}")
    freeze_unit = (root / "deploy/systemd/katy-freeze.service.template").read_text(encoding="utf-8", errors="ignore")
    for token in ("tapsec.m4.g10_service", "RestrictAddressFamilies=AF_UNIX", "ProtectClock=yes"):
        if token not in freeze_unit:
            errors.append(f"G10_UNIT_TOKEN_MISSING:{token}")
    memory_unit = (root / "deploy/systemd/katy-memory-gate.service.template").read_text(encoding="utf-8", errors="ignore")
    for token in ("tapsec.m4.g11_memory_gate", "RestrictAddressFamilies=AF_UNIX", "--garage-uid 33010"):
        if token not in memory_unit:
            errors.append(f"G11_UNIT_TOKEN_MISSING:{token}")

    unit = (root / "deploy/systemd/katy-supervisor.service.template").read_text(encoding="utf-8", errors="ignore")
    for token in ("Delegate=cpu memory pids", "DelegateSubgroup=supervisor", "User=katy-supervisor"):
        if token not in unit:
            errors.append(f"G04_UNIT_TOKEN_MISSING:{token}")
    result = {"schema_version": 2, "mode": mode, "status": "PASS" if not errors else "FAIL", "errors": errors}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
