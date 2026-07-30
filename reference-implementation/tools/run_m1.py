#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONPATH": str(ROOT / "src")}


def execute(name: str, command: list[str]) -> dict[str, object]:
    completed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, env=ENV)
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


def main() -> int:
    base_commands = [
        ("schemas", [sys.executable, "-m", "tapsec", "schemas", "validate", "schemas", "--output", "evidence/schema_validation.json"]),
        ("registries", [sys.executable, "-m", "tapsec", "registries", "validate", "registry", "--output", "evidence/registry_validation.json"]),
        ("m0_safe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/safe", "--output", "evidence/fixture_results.json"]),
        ("m0_unsafe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/unsafe", "--expect-failure", "--output", "evidence/unsafe_fixture_results.json"]),
        ("m1_persistence_fixtures", [sys.executable, "tools/run_m1_fixtures.py", "--root", ".", "--fixtures", "fixtures/m1/safe", "--output", "evidence/m1_fixture_results.json"]),
        ("pytest", [sys.executable, "-m", "pytest", "-q", "--junitxml=evidence/pytest.xml"]),
        ("kernel_implementation", [sys.executable, "tools/check_kernel_implementation.py"]),
        ("type_separation", [sys.executable, "tools/check_type_separation.py"]),
        ("scope_lint", [sys.executable, "tools/check_scope_lint.py"]),
        ("persistence_contract", [sys.executable, "tools/check_persistence_contract.py"]),
        ("sqlite_schema", [sys.executable, "tools/check_sqlite_schema.py"]),
        ("energy_probe", [sys.executable, "tools/probe_energy.py"]),
        ("tlc_attempt", [sys.executable, "tools/run_tlc.py", "--formal-dir", "formal", "--output", "evidence/tlc_gate_result.json"]),
        ("compileall", [sys.executable, "-m", "compileall", "-q", "src", "tools"]),
    ]
    base_results = [execute(name, command) for name, command in base_commands]
    base_path = ROOT / "evidence" / "M1_BASE_EXECUTION_RESULTS.json"
    write_execution(base_path, "M1-DURABLE-BASE-EXECUTION", base_results)

    # QA binds the immutable base execution, not stored PASS files alone.
    qa_result = execute("qa_report", [sys.executable, "tools/build_qa_report.py"])
    final_execution_results = [*base_results, qa_result]
    final_execution_path = ROOT / "evidence" / "M1_EXECUTION_RESULTS.json"
    write_execution(
        final_execution_path,
        "M1-DURABLE-REFERENCE-EXECUTION",
        final_execution_results,
    )

    # Release evidence binds the now-frozen base/final execution and QA artefacts.
    evidence_result = execute(
        "release_evidence",
        [sys.executable, "-m", "tapsec", "evidence", "build", "--root", ".", "--output", "evidence/RELEASE_EVIDENCE.json"],
    )
    verification_result = execute(
        "release_evidence_verification",
        [sys.executable, "tools/verify_release_evidence.py", "--root", ".", "--evidence", "evidence/RELEASE_EVIDENCE.json", "--output", "evidence/RELEASE_EVIDENCE_VERIFICATION.json"],
    )
    all_results = [*final_execution_results, evidence_result, verification_result]

    report = {
        "run_id": "M1-DURABLE-REFERENCE-RUN",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in all_results) else "FAIL",
        "checks": len(all_results),
        "results": all_results,
        "execution_binding": {
            "base_execution": "evidence/M1_BASE_EXECUTION_RESULTS.json",
            "final_execution": "evidence/M1_EXECUTION_RESULTS.json",
            "policy": "Neither execution file is modified after RELEASE_EVIDENCE is built.",
        },
        "m1_scope": [
            "transactional SQLite/WAL trusted-kernel state",
            "durable capability revocation",
            "persistent reduction-only emergency restrictions",
            "append-only persistent witness",
            "atomic memory admission",
            "unclean-boot recovery",
            "checkpoint continuity gate",
        ],
        "stale_result_policy": "Current base-execution return codes dominate stored result files.",
        "formal_gate_closed": False,
        "formal_gate_reason": "TLC remains blocked unless the checksum-verified external tool binary is available.",
        "direct_joule_gate_closed": False,
        "external_witness_audit_closed": False,
        "normative_claim": False,
        "production_claim": False,
    }
    (ROOT / "evidence" / "M1_RUN_REPORT.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "status": report["status"],
        "checks": [{"name": r["name"], "passed": r["passed"]} for r in all_results],
    }, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
