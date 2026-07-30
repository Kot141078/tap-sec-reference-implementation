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


def main() -> int:
    commands = [
        ("schemas", [sys.executable, "-m", "tapsec", "schemas", "validate", "schemas", "--output", "evidence/schema_validation.json"]),
        ("registries", [sys.executable, "-m", "tapsec", "registries", "validate", "registry", "--output", "evidence/registry_validation.json"]),
        ("safe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/safe", "--output", "evidence/fixture_results.json"]),
        ("unsafe_fixtures", [sys.executable, "-m", "tapsec", "fixtures", "run", "fixtures/unsafe", "--expect-failure", "--output", "evidence/unsafe_fixture_results.json"]),
        ("pytest", [sys.executable, "-m", "pytest", "-q", "--junitxml=evidence/pytest.xml"]),
        ("kernel_implementation", [sys.executable, "tools/check_kernel_implementation.py"]),
        ("type_separation", [sys.executable, "tools/check_type_separation.py"]),
        ("scope_lint", [sys.executable, "tools/check_scope_lint.py"]),
        ("energy_probe", [sys.executable, "tools/probe_energy.py"]),
        ("tlc_attempt", [sys.executable, "tools/run_tlc.py", "--formal-dir", "formal", "--output", "evidence/tlc_gate_result.json"]),
    ]
    results = [execute(name, command) for name, command in commands]
    execution = {
        "run_id": "M0-REFERENCE-EXECUTION",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in results) else "FAIL",
        "results": results,
    }
    execution_path = ROOT / "evidence" / "M0_EXECUTION_RESULTS.json"
    execution_path.write_text(json.dumps(execution, indent=2) + "\n")

    evidence_result = execute(
        "release_evidence",
        [sys.executable, "-m", "tapsec", "evidence", "build", "--root", ".", "--output", "evidence/RELEASE_EVIDENCE.json"],
    )
    verification_result = execute(
        "release_evidence_verification",
        [sys.executable, "tools/verify_release_evidence.py", "--root", ".", "--evidence", "evidence/RELEASE_EVIDENCE.json", "--output", "evidence/RELEASE_EVIDENCE_VERIFICATION.json"],
    )
    all_results = [*results, evidence_result, verification_result]
    report = {
        "run_id": "M0-REFERENCE-RUN",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(r["passed"] for r in all_results) else "FAIL",
        "results": all_results,
        "formal_gate_closed": False,
        "formal_gate_reason": "TLC remains blocked unless the checksum-verified external tool binary is available.",
        "normative_claim": False,
        "production_claim": False,
    }
    (ROOT / "evidence" / "M0_RUN_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "checks": [{"name": r["name"], "passed": r["passed"]} for r in all_results]}, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
