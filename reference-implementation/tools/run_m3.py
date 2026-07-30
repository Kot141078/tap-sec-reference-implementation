#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONPATH": str(ROOT / "src")}


def execute(name: str, command: list[str], timeout: int = 300) -> dict[str, object]:
    print(f"[M3] START {name}", flush=True)
    try:
        completed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, env=ENV, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        print(f"[M3] TIMEOUT {name}", flush=True)
        return {"name": name, "command": command, "returncode": 124, "stdout": exc.stdout or "", "stderr": exc.stderr or "", "passed": False, "timeout": True}
    print(f"[M3] END {name} rc={completed.returncode}", flush=True)
    return {"name": name, "command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "passed": completed.returncode == 0}


def write_execution(path: Path, run_id: str, results: list[dict[str, object]]) -> dict[str, object]:
    execution = {"run_id": run_id, "executed_at": datetime.now(timezone.utc).isoformat(), "status": "PASS" if all(r["passed"] for r in results) else "FAIL", "results": results}
    path.write_text(json.dumps(execution, indent=2) + "\n", encoding="utf-8")
    return execution


def phase_a1_commands() -> list[tuple[str, list[str], int]]:
    return [
        ("schemas", [sys.executable, "-m", "tapsec", "schemas", "validate", "schemas", "--output", "evidence/schema_validation.json"], 180),
        ("registries", [sys.executable, "-m", "tapsec", "registries", "validate", "registry", "--output", "evidence/registry_validation.json"], 180),
        ("m0_safe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/safe", "--output", "evidence/fixture_results.json"], 180),
        ("m0_unsafe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/unsafe", "--expect-failure", "--output", "evidence/unsafe_fixture_results.json"], 180),
    ]


def phase_a2_commands() -> list[tuple[str, list[str], int]]:
    return [
        ("m1_persistence_fixtures", [sys.executable, "tools/run_m1_fixtures.py", "--root", ".", "--fixtures", "fixtures/m1/safe", "--output", "evidence/m1_fixture_results.json"], 240),
        ("m2_process_fixtures", [sys.executable, "tools/run_m2_fixtures.py", "--root", ".", "--fixtures", "fixtures/m2/safe", "--output", "evidence/m2_fixture_results.json"], 300),
    ]


def phase_a3_commands() -> list[tuple[str, list[str], int]]:
    return [
        ("m3_host_fixtures", [sys.executable, "tools/run_m3_fixtures.py", "--root", ".", "--fixtures", "fixtures/m3/safe", "--output", "evidence/m3_fixture_results.json"], 600),
    ]


def phase_b1_commands() -> list[tuple[str, list[str], int]]:
    pytest_command = [
        sys.executable, "-m", "pytest", "-q", "tests",
        "--ignore=tests/test_m2_process_boundaries.py",
        "--ignore=tests/test_m2_witness_ipc.py",
        "--ignore=tests/test_m2_state_service.py",
        "--ignore=tests/test_m2_authority_memory.py",
        "--junitxml=evidence/pytest_core.xml",
    ]
    return [
        ("pytest_core", pytest_command, 300),
        ("kernel_implementation", [sys.executable, "tools/check_kernel_implementation.py"], 180),
        ("type_separation", [sys.executable, "tools/check_type_separation.py"], 180),
        ("scope_lint", [sys.executable, "tools/check_scope_lint.py"], 180),
        ("persistence_contract", [sys.executable, "tools/check_persistence_contract.py"], 180),
        ("sqlite_schema", [sys.executable, "tools/check_sqlite_schema.py"], 180),
        ("m2_contract", [sys.executable, "tools/check_m2_contract.py"], 180),
        ("m3_contract", [sys.executable, "tools/check_m3_contract.py"], 180),
    ]


def phase_b2_commands() -> list[tuple[str, list[str], int]]:
    return [
        ("m2_formal_explorer", [sys.executable, "tools/explore_m2_formal.py", "--output", "evidence/m2_formal_explorer.json"], 180),
        ("m3_formal_explorer", [sys.executable, "tools/explore_m3_formal.py", "--output", "evidence/m3_formal_explorer.json"], 180),
        ("systemd_profiles", [sys.executable, "tools/check_systemd_profiles.py", "--directory", "deploy/systemd", "--output", "evidence/systemd_profile_check.json"], 180),
        ("host_feature_probe", [sys.executable, "tools/probe_host_features.py", "--output", "evidence/host_feature_probe.json"], 180),
        ("energy_probe", [sys.executable, "tools/probe_energy.py"], 180),
        ("tlc_attempt", [sys.executable, "tools/run_tlc.py", "--formal-dir", "formal", "--output", "evidence/tlc_gate_result.json"], 300),
        ("compileall", [sys.executable, "-m", "compileall", "-q", "src", "tools"], 180),
    ]

def run_phase(name: str, commands: list[tuple[str, list[str], int]]) -> int:
    results = [execute(check, command, timeout) for check, command, timeout in commands]
    path = ROOT / "evidence" / f"M3_PHASE_{name.upper()}_RESULTS.json"
    record = write_execution(path, f"M3-PHASE-{name.upper()}", results)
    print(json.dumps({"phase": name, "status": record["status"], "checks": len(results)}, indent=2))
    return 0 if record["status"] == "PASS" else 1


def finalize() -> int:
    phase_paths = [ROOT / f"evidence/M3_PHASE_{name.upper()}_RESULTS.json" for name in ("a1", "a2", "a3", "b1", "b2")]
    if not all(path.exists() for path in phase_paths):
        raise SystemExit(f"missing phase results: {[str(p) for p in phase_paths if not p.exists()]}")
    phase_records = [json.loads(path.read_text(encoding="utf-8")) for path in phase_paths]
    base_results = [row for record in phase_records for row in record["results"]]
    base_path = ROOT / "evidence/M3_BASE_EXECUTION_RESULTS.json"
    base = write_execution(base_path, "M3-HOST-BOUNDARY-BASE-EXECUTION", base_results)
    if base["status"] != "PASS":
        print(json.dumps({"status": "FAIL", "reason": "base phase failure"}, indent=2))
        return 1

    qa_result = execute("qa_report", [sys.executable, "tools/build_qa_report.py"], 180)
    final_results = [*base_results, qa_result]
    final_path = ROOT / "evidence/M3_EXECUTION_RESULTS.json"
    write_execution(final_path, "M3-HOST-BOUNDARY-REFERENCE-EXECUTION", final_results)

    evidence_result = execute("release_evidence", [sys.executable, "-m", "tapsec", "evidence", "build", "--root", ".", "--output", "evidence/RELEASE_EVIDENCE.json"], 300)
    verification_result = execute("release_evidence_verification", [sys.executable, "tools/verify_release_evidence.py", "--root", ".", "--evidence", "evidence/RELEASE_EVIDENCE.json", "--output", "evidence/RELEASE_EVIDENCE_VERIFICATION.json"], 300)
    all_results = [*final_results, evidence_result, verification_result]
    report = {
        "run_id": "M3-HOST-BOUNDARY-REFERENCE-RUN",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in all_results) else "FAIL",
        "checks": len(all_results),
        "results": all_results,
        "execution_binding": {
            "phase_a1": "evidence/M3_PHASE_A1_RESULTS.json",
            "phase_a2": "evidence/M3_PHASE_A2_RESULTS.json",
            "phase_a3": "evidence/M3_PHASE_A3_RESULTS.json",
            "phase_b1": "evidence/M3_PHASE_B1_RESULTS.json",
            "phase_b2": "evidence/M3_PHASE_B2_RESULTS.json",
            "base_execution": "evidence/M3_BASE_EXECUTION_RESULTS.json",
            "final_execution": "evidence/M3_EXECUTION_RESULTS.json",
            "policy": "Current phase, base and final execution records are exact inputs to RELEASE_EVIDENCE; stored PASS alone is insufficient.",
        },
        "m3_scope": [
            "five trusted services under five distinct numeric Linux UID/GID identities",
            "SO_PEERCRED UID/GID binding in addition to Ed25519 request authentication",
            "no_new_privs, zero effective capabilities, dumpability disabled and seccomp denylist",
            "DAC-separated private keys, databases, configs, sequences and sockets",
            "same-host signed append-only rollback anchor for witness-root rollback detection",
            "static systemd confinement profiles and honest reporting of unavailable Landlock/cgroup/TPM enforcement",
            "service kill, restart and IPC-partition fault injection",
        ],
        "formal_gate_closed": False,
        "formal_gate_reason": "TLC remains blocked unless the checksum-verified official external tool binary is available.",
        "direct_joule_gate_closed": False,
        "distinct_os_identity_reference_gate_closed": True,
        "hardware_key_custody_gate_closed": False,
        "external_witness_audit_closed": False,
        "a3_a4_independence_claim": False,
        "normative_claim": False,
        "production_claim": False,
    }
    (ROOT / "evidence/M3_RUN_REPORT.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "checks": [{"name": r["name"], "passed": r["passed"]} for r in all_results]}, indent=2))
    return 0 if report["status"] == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("a1", "a2", "a3", "b1", "b2", "a", "b", "finalize", "all"), default="all")
    args = parser.parse_args()
    chunks = {
        "a1": phase_a1_commands, "a2": phase_a2_commands, "a3": phase_a3_commands,
        "b1": phase_b1_commands, "b2": phase_b2_commands,
    }
    if args.phase in chunks:
        return run_phase(args.phase, chunks[args.phase]())
    if args.phase == "a":
        for name in ("a1", "a2", "a3"):
            if run_phase(name, chunks[name]()) != 0:
                return 1
        return 0
    if args.phase == "b":
        for name in ("b1", "b2"):
            if run_phase(name, chunks[name]()) != 0:
                return 1
        return 0
    if args.phase == "finalize":
        return finalize()
    for name in ("a1", "a2", "a3", "b1", "b2"):
        if run_phase(name, chunks[name]()) != 0:
            return 1
    return finalize()


if __name__ == "__main__":
    raise SystemExit(main())
