#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def pytest_count(path: Path) -> tuple[int, int]:
    root = ET.parse(path).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        return 0, 1
    tests = int(float(suite.attrib.get("tests", 0)))
    failures = int(float(suite.attrib.get("failures", 0))) + int(float(suite.attrib.get("errors", 0)))
    return tests, failures


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    ev = root / "evidence"
    schemas = load(ev / "schema_validation.json")
    registry = load(ev / "registry_validation.json")
    safe = load(ev / "fixture_results.json")
    unsafe = load(ev / "unsafe_fixture_results.json")
    m1 = load(ev / "m1_fixture_results.json")
    m2 = load(ev / "m2_fixture_results.json")
    m3 = load(ev / "m3_fixture_results.json")
    kernel = load(ev / "kernel_implementation_check.json")
    type_sep = load(ev / "type_separation_check.json")
    scope = load(ev / "scope_lint.json")
    persistence = load(ev / "persistence_contract_check.json")
    sqlite = load(ev / "sqlite_schema_check.json")
    m2_contract = load(ev / "m2_contract_check.json")
    m3_contract = load(ev / "m3_contract_check.json")
    m2_formal = load(ev / "m2_formal_explorer.json")
    m3_formal = load(ev / "m3_formal_explorer.json")
    systemd = load(ev / "systemd_profile_check.json")
    host = load(ev / "host_feature_probe.json")
    energy = load(ev / "energy_probe.json")
    tlc = load(ev / "tlc_gate_result.json")
    tests, test_failures = pytest_count(ev / "pytest_core.xml")
    execution_path = ev / "M3_BASE_EXECUTION_RESULTS.json"
    execution = load(execution_path)
    current_return_codes = {row["name"]: bool(row["passed"]) for row in execution.get("results", [])}
    execution_sha256 = hashlib.sha256(execution_path.read_bytes()).hexdigest()

    required_pass = {
        "schemas": schemas["status"] == "PASS",
        "registries": registry["status"] == "PASS",
        "m0_safe_fixtures": safe["status"] == "PASS",
        "m0_unsafe_expectations": unsafe["status"] == "PASS",
        "m1_fixtures": m1["status"] == "PASS",
        "m2_fixtures": m2["status"] == "PASS",
        "m3_fixtures": m3["status"] == "PASS",
        "pytest_core": test_failures == 0,
        "kernel_implementation": kernel["status"] == "PASS",
        "type_separation": type_sep["status"] == "PASS",
        "scope_lint": scope["status"] == "PASS",
        "persistence_contract": persistence["status"] == "PASS",
        "sqlite_schema": sqlite["status"] == "PASS",
        "m2_contract": m2_contract["status"] == "PASS",
        "m3_contract": m3_contract["status"] == "PASS",
        "m2_formal_explorer": m2_formal["status"] == "PASS",
        "m3_formal_explorer": m3_formal["status"] == "PASS",
        "systemd_profiles_static": systemd["status"] == "PASS",
        "host_feature_probe": host["status"] == "PASS",
    }
    expected_current = {
        "schemas", "registries", "m0_safe_fixtures", "m0_unsafe_fixtures",
        "m1_persistence_fixtures", "m2_process_fixtures", "m3_host_fixtures",
        "pytest_core", "kernel_implementation", "type_separation", "scope_lint",
        "persistence_contract", "sqlite_schema", "m2_contract", "m3_contract",
        "m2_formal_explorer", "m3_formal_explorer", "systemd_profiles",
        "host_feature_probe", "energy_probe", "tlc_attempt", "compileall",
    }
    required_pass["current_execution_complete"] = expected_current.issubset(current_return_codes)
    required_pass["current_execution_return_codes"] = all(current_return_codes.get(name, False) for name in expected_current)

    gates = {
        "GATE-M3-DISTINCT-OS-IDENTITIES": "PASS_E2_REFERENCE_HOST",
        "GATE-M3-SO-PEERCRED": "PASS_E2_REFERENCE_HOST",
        "GATE-M3-SECCOMP-NNP": "PASS_E2_REFERENCE_HOST",
        "GATE-M3-HOST-ROLLBACK-ANCHOR": "PASS_E2_SAME_HOST_ONLY",
        "GATE-NR-TLC": tlc["status"],
        "GATE-NR-DIRECT-ENERGY": energy["status"],
        "GATE-NR-SYSTEMD-RUNTIME-ACTIVATION": "BLOCKED_SYSTEMD_NOT_PID1",
        "GATE-NR-CGROUP-DELEGATION": "BLOCKED_OR_NOT_ENFORCED",
        "GATE-NR-LANDLOCK": "NOT_ENFORCED",
        "GATE-NR-HARDWARE-KEY-CUSTODY": "OPEN",
        "GATE-NR-A3A4-EXTERNAL-AUDIT": "OPEN",
        "GATE-NR-HUMAN-REVIEW": "OPEN",
        "GATE-NR-OWNER-SIGNATURE-TIMESTAMP": "OPEN",
    }
    status = "PASS" if all(required_pass.values()) else "FAIL"
    report = {
        "release_id": root.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "reference_implementation_status": status,
        "normative_status": "NOT_NORMATIVE",
        "production_status": "NOT_PRODUCTION_READY",
        "counts": {
            "schemas": schemas["schema_count"],
            "threats": registry["threats"],
            "controls": registry["controls"],
            "hard_invariants": registry["invariants"],
            "fixture_registry": registry["fixtures"],
            "trusted_components": registry["trusted_components"],
            "m0_safe_fixtures": safe["fixture_count"],
            "unsafe_expectation_fixtures": unsafe["fixture_count"],
            "m1_durable_fixtures": m1["fixture_count"],
            "m2_multi_process_fixtures": m2["fixture_count"],
            "m3_host_boundary_fixtures": m3["fixture_count"],
            "python_core_tests": tests,
        },
        "required_checks": required_pass,
        "current_execution": {
            "path": "evidence/M3_BASE_EXECUTION_RESULTS.json",
            "sha256": execution_sha256,
            "status": execution.get("status"),
            "return_codes": current_return_codes,
        },
        "blocked_external_gates": gates,
        "evidence_class": "E2_SYNTHETIC_DISTINCT_UID_HOST_BOUNDARY_EXECUTION",
        "limitations": [
            "Distinct UIDs on one owned Linux host remain under one kernel, root administrator, storage, power and physical failure domain.",
            "The host rollback anchor is separately owned on the same host; it is not an external A3/A4 witness.",
            "File-permission key custody is not TPM/HSM-backed and does not resist a hostile root administrator.",
            "Seccomp is a denylist reference profile, not a complete syscall allowlist or proof of kernel isolation.",
            "Landlock was not enforced in this environment; cgroup v2 service delegation was unavailable or read-only.",
            "Systemd unit files were statically checked but not activated because systemd was not PID 1.",
            "The bounded Python explorers are not TLC semantic execution.",
            "Direct physical energy was not measured when no sensor was exposed.",
            "No independent human or organizational audit is represented.",
        ],
    }
    (root / "QA_REPORT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# QA Report — TAP-SEC M3 v0.1", "",
        f"**Reference implementation:** `{status}`  ",
        "**Normative status:** `NOT_NORMATIVE`  ",
        "**Production status:** `NOT_PRODUCTION_READY`", "",
        "## Counts", "",
    ]
    for key, value in report["counts"].items():
        lines.append(f"- `{key}`: **{value}**")
    lines += ["", "## Executed checks", ""]
    for key, value in required_pass.items():
        lines.append(f"- `{key}`: **{'PASS' if value else 'FAIL'}**")
    lines += ["", "## External and assurance gates", ""]
    for key, value in gates.items():
        lines.append(f"- `{key}`: **{value}**")
    lines += ["", "## Claim boundary", ""]
    lines += [f"- {item}" for item in report["limitations"]]
    (root / "QA_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"status": status, "counts": report["counts"], "gates": gates}, indent=2))
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
