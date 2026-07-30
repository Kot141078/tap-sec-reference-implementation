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


def execute(name: str, command: list[str]) -> dict[str, object]:
    print(f"[M2] START {name}", flush=True)
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            env=ENV,
            timeout=180,
        )
    except subprocess.TimeoutExpired as exc:
        print(f"[M2] TIMEOUT {name}", flush=True)
        return {
            "name": name,
            "command": command,
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "passed": False,
            "timeout": True,
        }
    print(f"[M2] END {name} rc={completed.returncode}", flush=True)
    return {
        "name": name,
        "command": command,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "passed": completed.returncode == 0,
    }


def write_execution(path: Path, run_id: str, results: list[dict[str, object]]) -> dict[str, object]:
    execution = {
        "run_id": run_id,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in results) else "FAIL",
        "results": results,
    }
    path.write_text(json.dumps(execution, indent=2) + "\n", encoding="utf-8")
    return execution


def phase_a_commands() -> list[tuple[str, list[str]]]:
    return [
        ("schemas", [sys.executable, "-m", "tapsec", "schemas", "validate", "schemas", "--output", "evidence/schema_validation.json"]),
        ("registries", [sys.executable, "-m", "tapsec", "registries", "validate", "registry", "--output", "evidence/registry_validation.json"]),
        ("m0_safe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/safe", "--output", "evidence/fixture_results.json"]),
        ("m0_unsafe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/unsafe", "--expect-failure", "--output", "evidence/unsafe_fixture_results.json"]),
        ("m1_persistence_fixtures", [sys.executable, "tools/run_m1_fixtures.py", "--root", ".", "--fixtures", "fixtures/m1/safe", "--output", "evidence/m1_fixture_results.json"]),
        ("m2_process_fixtures", [sys.executable, "tools/run_m2_fixtures.py", "--root", ".", "--fixtures", "fixtures/m2/safe", "--output", "evidence/m2_fixture_results.json"]),
    ]


def phase_b_commands() -> list[tuple[str, list[str]]]:
    pytest_command = [
        sys.executable, "-m", "pytest", "-q", "tests",
        "--ignore=tests/test_m2_process_boundaries.py",
        "--ignore=tests/test_m2_witness_ipc.py",
        "--ignore=tests/test_m2_state_service.py",
        "--ignore=tests/test_m2_authority_memory.py",
        "--junitxml=evidence/pytest_core.xml",
    ]
    return [
        ("pytest_core", pytest_command),
        ("kernel_implementation", [sys.executable, "tools/check_kernel_implementation.py"]),
        ("type_separation", [sys.executable, "tools/check_type_separation.py"]),
        ("scope_lint", [sys.executable, "tools/check_scope_lint.py"]),
        ("persistence_contract", [sys.executable, "tools/check_persistence_contract.py"]),
        ("sqlite_schema", [sys.executable, "tools/check_sqlite_schema.py"]),
        ("m2_contract", [sys.executable, "tools/check_m2_contract.py"]),
        ("m2_formal_explorer", [sys.executable, "tools/explore_m2_formal.py", "--output", "evidence/m2_formal_explorer.json"]),
        ("energy_probe", [sys.executable, "tools/probe_energy.py"]),
        ("tlc_attempt", [sys.executable, "tools/run_tlc.py", "--formal-dir", "formal", "--output", "evidence/tlc_gate_result.json"]),
        ("compileall", [sys.executable, "-m", "compileall", "-q", "src", "tools"]),
    ]


def run_phase(name: str, commands: list[tuple[str, list[str]]]) -> int:
    results = [execute(check, command) for check, command in commands]
    path = ROOT / "evidence" / f"M2_PHASE_{name.upper()}_RESULTS.json"
    record = write_execution(path, f"M2-PHASE-{name.upper()}", results)
    print(json.dumps({"phase": name, "status": record["status"], "checks": len(results)}, indent=2))
    return 0 if record["status"] == "PASS" else 1


def finalize() -> int:
    phase_paths = [
        ROOT / "evidence/M2_PHASE_A_RESULTS.json",
        ROOT / "evidence/M2_PHASE_B_RESULTS.json",
    ]
    if not all(path.exists() for path in phase_paths):
        missing = [str(path) for path in phase_paths if not path.exists()]
        raise SystemExit(f"missing phase results: {missing}")
    phase_records = [json.loads(path.read_text(encoding="utf-8")) for path in phase_paths]
    base_results = [row for record in phase_records for row in record["results"]]
    base_path = ROOT / "evidence/M2_BASE_EXECUTION_RESULTS.json"
    base = write_execution(base_path, "M2-MULTIPROCESS-BASE-EXECUTION", base_results)
    if base["status"] != "PASS":
        print(json.dumps({"status": "FAIL", "reason": "base phase failure"}, indent=2))
        return 1

    qa_result = execute("qa_report", [sys.executable, "tools/build_qa_report.py"])
    final_results = [*base_results, qa_result]
    final_path = ROOT / "evidence/M2_EXECUTION_RESULTS.json"
    write_execution(final_path, "M2-MULTIPROCESS-REFERENCE-EXECUTION", final_results)

    evidence_result = execute(
        "release_evidence",
        [sys.executable, "-m", "tapsec", "evidence", "build", "--root", ".", "--output", "evidence/RELEASE_EVIDENCE.json"],
    )
    verification_result = execute(
        "release_evidence_verification",
        [sys.executable, "tools/verify_release_evidence.py", "--root", ".", "--evidence", "evidence/RELEASE_EVIDENCE.json", "--output", "evidence/RELEASE_EVIDENCE_VERIFICATION.json"],
    )
    all_results = [*final_results, evidence_result, verification_result]
    report = {
        "run_id": "M2-MULTIPROCESS-REFERENCE-RUN",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in all_results) else "FAIL",
        "checks": len(all_results),
        "results": all_results,
        "execution_binding": {
            "phase_a": "evidence/M2_PHASE_A_RESULTS.json",
            "phase_b": "evidence/M2_PHASE_B_RESULTS.json",
            "base_execution": "evidence/M2_BASE_EXECUTION_RESULTS.json",
            "final_execution": "evidence/M2_EXECUTION_RESULTS.json",
            "policy": "Phase, base and final execution records are immutable inputs to RELEASE_EVIDENCE.",
        },
        "m2_scope": [
            "four separate trusted service processes",
            "four distinct writable SQLite domains",
            "Ed25519 client request signatures",
            "Ed25519 service response signatures",
            "durable replay and exact-retry handling",
            "out-of-process witnessed commit protocol",
            "persistent ten-dimensional CState",
            "inter-service crash recovery holds",
        ],
        "formal_gate_closed": False,
        "formal_gate_reason": "TLC remains blocked unless the checksum-verified external tool binary is available.",
        "direct_joule_gate_closed": False,
        "separate_os_identity_gate_closed": False,
        "hardware_key_custody_gate_closed": False,
        "external_witness_audit_closed": False,
        "normative_claim": False,
        "production_claim": False,
    }
    (ROOT / "evidence/M2_RUN_REPORT.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": report["status"],
        "checks": [{"name": r["name"], "passed": r["passed"]} for r in all_results],
    }, indent=2))
    return 0 if report["status"] == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("a", "b", "finalize", "all"), default="all")
    args = parser.parse_args()
    if args.phase == "a":
        return run_phase("a", phase_a_commands())
    if args.phase == "b":
        return run_phase("b", phase_b_commands())
    if args.phase == "finalize":
        return finalize()
    if run_phase("a", phase_a_commands()) != 0:
        return 1
    if run_phase("b", phase_b_commands()) != 0:
        return 1
    return finalize()


if __name__ == "__main__":
    raise SystemExit(main())
