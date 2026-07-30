#!/usr/bin/env python3
"""M4 local orchestrator with explicit BLOCKED semantics and no network fetches."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
EXPECTED_TLA2TOOLS_SHA1 = "bee4a54f3ee3d4afc347c3240ec2d9e93b075104"
BLOCKED_EXIT_CODE = 3


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_file(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def execute(
    name: str,
    command: list[str],
    *,
    timeout: int = 300,
    output_path: Path | None = None,
) -> dict[str, Any]:
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src"),
        "TAPSEC_LINEAGE_ID": LINEAGE_ID,
    }
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        result = {
            "name": name,
            "command": command,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "status": "PASS" if completed.returncode == 0 else "FAIL",
        }
    except subprocess.TimeoutExpired as exc:
        result = {
            "name": name,
            "command": command,
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "status": "FAIL",
            "reason": "TIMEOUT",
        }
    if output_path and output_path.is_file():
        try:
            payload = json.loads(output_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            verdict = str(
                payload.get(
                    "gate_verdict",
                    payload.get("overall_verdict", payload.get("status", "")),
                )
            ).upper()
            if (
                verdict.startswith("BLOCKED")
                or verdict == "INCOMPLETE"
                or verdict == "M4_PARTIAL_PASS_WITH_BLOCKED_GATES"
            ):
                result["status"] = "BLOCKED"
            elif verdict == "FAIL":
                result["status"] = "FAIL"
            result["reported_verdict"] = verdict
    return result


def write_phase(name: str, rows: list[dict[str, Any]], evidence_dir: Path) -> int:
    status = (
        "FAIL"
        if any(row["status"] == "FAIL" for row in rows)
        else "BLOCKED"
        if any(row["status"] == "BLOCKED" for row in rows)
        else "PASS"
    )
    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "phase": name,
        "executed_at": utc_now(),
        "status": status,
        "results": rows,
    }
    path = evidence_dir / f"M4_PHASE_{name.upper()}_RESULTS.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"phase": name, "status": status, "checks": len(rows)}))
    if status == "FAIL":
        return 1
    if status == "BLOCKED":
        return BLOCKED_EXIT_CODE
    return 0


def run_static(evidence_dir: Path) -> int:
    schema_output = evidence_dir / "m4_schema_validation.json"
    registry_output = evidence_dir / "m4_registry_validation.json"
    rows = [
        execute(
            "schemas",
            [
                sys.executable,
                "-m",
                "tapsec",
                "schemas",
                "validate",
                "schemas",
                "--output",
                str(schema_output),
            ],
            output_path=schema_output,
        ),
        execute(
            "registries",
            [
                sys.executable,
                "-m",
                "tapsec",
                "registries",
                "validate",
                "registry",
                "--output",
                str(registry_output),
            ],
            output_path=registry_output,
        ),
        execute(
            "compile_m4_tools",
            [
                sys.executable,
                "-m",
                "py_compile",
                "tools/probe_m4_host.py",
                "tools/probe_tpm.py",
                "tools/probe_cgroups.py",
                "tools/run_m4_fixtures.py",
                "tools/run_m4.py",
                "tools/build_m4_report.py",
            ],
        ),
    ]
    return write_phase("static", rows, evidence_dir)


def run_probes(args: argparse.Namespace, evidence_dir: Path) -> int:
    host_output = evidence_dir / "m4_host_probe.json"
    tpm_output = evidence_dir / "tpm_probe.json"
    cgroup_output = evidence_dir / "cgroup_profile.json"
    marker_args = (
        ["--katy-marker", str(args.katy_target_marker)]
        if args.katy_target_marker
        else []
    )
    tpm_command = [
        sys.executable,
        "tools/probe_tpm.py",
        "--scope",
        args.tpm_scope,
        "--declared-origin",
        args.tpm_origin,
        "--run-id",
        args.run_id,
        "--output",
        str(tpm_output),
    ]
    if args.key_evidence:
        tpm_command.extend(["--key-evidence", str(args.key_evidence)])
    cgroup_command = [
        sys.executable,
        "tools/probe_cgroups.py",
        "--run-id",
        args.run_id,
        "--output",
        str(cgroup_output),
    ]
    if args.katy_target_marker:
        cgroup_command.extend(["--katy-marker", str(args.katy_target_marker)])
    if args.negative_cgroup_results:
        cgroup_command.extend(
            ["--negative-results", str(args.negative_cgroup_results)]
        )
    rows = [
        execute(
            "m4_host_probe",
            [
                sys.executable,
                "tools/probe_m4_host.py",
                "--scope",
                args.host_probe_scope,
                "--run-id",
                args.run_id,
                "--output",
                str(host_output),
                *marker_args,
            ],
            output_path=host_output,
        ),
        execute("tpm_probe", tpm_command, output_path=tpm_output),
        execute("cgroup_probe", cgroup_command, output_path=cgroup_output),
    ]
    return write_phase("probes", rows, evidence_dir)


def run_tlc_gate(
    jar: Path,
    evidence_dir: Path,
    run_id: str | None = None,
) -> int:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    output = evidence_dir / "tlc_execution.json"
    safe_output = evidence_dir / "tlc_safe_output.txt"
    unsafe_output = evidence_dir / "tlc_unsafe_output.txt"
    formal = ROOT / "formal"
    inputs = [
        formal / "M4_ExternalAnchoredCommit.tla",
        formal / "M4_Safe.cfg",
        formal / "M4_Unsafe.cfg",
    ]
    record: dict[str, Any] = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id or f"M4-TLC-{utc_now()}",
        "gate_id": "M4-G12",
        "attempted_at": utc_now(),
        "tool_version": "1.7.4",
        "expected_sha1": EXPECTED_TLA2TOOLS_SHA1,
        "formal_inputs": [str(path) for path in inputs],
        "actual_tlc": False,
    }
    missing = [str(path) for path in inputs if not path.is_file()]
    if missing:
        record.update(
            {
                "status": "FAIL",
                "gate_verdict": "FAIL",
                "reason": "MISSING_FORMAL_INPUT",
                "missing": missing,
            }
        )
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return 1
    if not jar.is_file():
        record.update(
            {
                "status": "BLOCKED_MISSING_TOOL_BINARY",
                "gate_verdict": "BLOCKED",
                "reason": "CHECKSUM_PINNED_TLA2TOOLS_UNAVAILABLE",
                "jar": str(jar),
            }
        )
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        safe_output.write_text("BLOCKED: checksum-pinned tla2tools.jar unavailable\n")
        unsafe_output.write_text("BLOCKED: checksum-pinned tla2tools.jar unavailable\n")
        record["evidence"] = [
            {"path": str(safe_output), "sha256": hash_file(safe_output, "sha256")},
            {
                "path": str(unsafe_output),
                "sha256": hash_file(unsafe_output, "sha256"),
            },
        ]
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"gate": "M4-G12", "gate_verdict": "BLOCKED"}))
        return 0
    actual_sha1 = hash_file(jar, "sha1")
    record.update(
        {
            "jar": str(jar),
            "actual_sha1": actual_sha1,
            "actual_sha256": hash_file(jar, "sha256"),
        }
    )
    if actual_sha1 != EXPECTED_TLA2TOOLS_SHA1:
        record.update(
            {
                "status": "FAIL",
                "gate_verdict": "FAIL",
                "reason": "TLA2TOOLS_CHECKSUM_MISMATCH",
            }
        )
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return 1
    java = shutil.which("java")
    if java is None:
        record.update(
            {
                "status": "BLOCKED_JAVA_UNAVAILABLE",
                "gate_verdict": "BLOCKED",
                "reason": "JAVA_RUNTIME_UNAVAILABLE",
            }
        )
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        safe_output.write_text("BLOCKED: Java runtime unavailable\n")
        unsafe_output.write_text("BLOCKED: Java runtime unavailable\n")
        record["evidence"] = [
            {"path": str(safe_output), "sha256": hash_file(safe_output, "sha256")},
            {
                "path": str(unsafe_output),
                "sha256": hash_file(unsafe_output, "sha256"),
            },
        ]
        output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return 0

    def invoke(arguments: list[str], timeout: int = 300) -> dict[str, Any]:
        try:
            completed = subprocess.run(
                [java, "-XX:+UseParallelGC", "-cp", str(jar), *arguments],
                cwd=formal,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                },
            )
            return {
                "command": arguments,
                "returncode": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "command": arguments,
                "returncode": 124,
                "stdout": exc.stdout or "",
                "stderr": exc.stderr or "",
            }

    sany = invoke(["tla2sany.SANY", "M4_ExternalAnchoredCommit.tla"])
    safe = invoke(
        [
            "tlc2.TLC",
            "-workers",
            "1",
            "-fp",
            "0",
            "-seed",
            "1",
            "-config",
            "M4_Safe.cfg",
            "M4_ExternalAnchoredCommit.tla",
        ]
    )
    unsafe = invoke(
        [
            "tlc2.TLC",
            "-workers",
            "1",
            "-fp",
            "0",
            "-seed",
            "1",
            "-config",
            "M4_Unsafe.cfg",
            "M4_ExternalAnchoredCommit.tla",
        ]
    )
    safe_text = f"{safe['stdout']}\n{safe['stderr']}"
    unsafe_text = f"{unsafe['stdout']}\n{unsafe['stderr']}"
    safe_output.write_text(safe_text, encoding="utf-8")
    unsafe_output.write_text(unsafe_text, encoding="utf-8")
    safe_pass = safe["returncode"] == 0 and "Error:" not in safe_text
    expected_unsafe_invariant = (
        "CommitRequiresValidLocalAndRequiredRemoteWitness"
    )
    unsafe_counterexample = (
        unsafe["returncode"] == 12
        and (
            f"Invariant {expected_unsafe_invariant} is violated."
            in unsafe_text
        )
        and "<UnsafeCommitWithoutWitness" in unsafe_text
        and '/\\ phase = "LOCALLY_COMMITTED"' in unsafe_text
        and "/\\ committed = TRUE" in unsafe_text
        and "/\\ remoteRequired = TRUE" in unsafe_text
        and "/\\ remoteReceiptValid = FALSE" in unsafe_text
    )
    passed = sany["returncode"] == 0 and safe_pass and unsafe_counterexample
    record.update(
        {
            "status": "PASS" if passed else "FAIL",
            "gate_verdict": "PASS" if passed else "FAIL",
            "actual_tlc": True,
            "sany": sany,
            "safe": {
                "returncode": safe["returncode"],
                "pass": safe_pass,
                "output": str(safe_output),
            },
            "unsafe": {
                "returncode": unsafe["returncode"],
                "expected_counterexample_observed": unsafe_counterexample,
                "expected_returncode": 12,
                "expected_invariant": expected_unsafe_invariant,
                "expected_action": "UnsafeCommitWithoutWitness",
                "output": str(unsafe_output),
            },
            "evidence": [
                {
                    "path": str(safe_output),
                    "sha256": hash_file(safe_output, "sha256"),
                },
                {
                    "path": str(unsafe_output),
                    "sha256": hash_file(unsafe_output, "sha256"),
                },
            ],
        }
    )
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"gate": "M4-G12", "gate_verdict": record["gate_verdict"]}))
    return 0 if passed else 1


def run_formal(args: argparse.Namespace, evidence_dir: Path) -> int:
    rc = run_tlc_gate(args.tla_jar.resolve(), evidence_dir, args.run_id)
    row = {
        "name": "m4_tlc",
        "command": ["internal", "run_tlc_gate", str(args.tla_jar)],
        "returncode": rc,
        "stdout": "",
        "stderr": "",
        "status": "FAIL" if rc else "PASS",
    }
    payload_path = evidence_dir / "tlc_execution.json"
    if payload_path.is_file():
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        row["reported_verdict"] = payload.get("gate_verdict")
        if payload.get("gate_verdict") == "BLOCKED":
            row["status"] = "BLOCKED"
    return write_phase("formal", [row], evidence_dir)


def run_fixtures(args: argparse.Namespace, evidence_dir: Path) -> int:
    output = evidence_dir / "m4_fixture_results.json"
    command = [
        sys.executable,
        "tools/run_m4_fixtures.py",
        "--scope",
        args.fixture_scope,
        "--backend-module",
        args.fixture_backend,
        "--run-id",
        args.run_id,
        "--evidence-dir",
        str(evidence_dir / "m4-fixtures"),
        "--output",
        str(output),
    ]
    if args.allow_destructive:
        command.append("--allow-destructive")
    if args.katy_target_marker:
        command.extend(["--katy-target-marker", str(args.katy_target_marker)])
    if args.guest_runtime_evidence:
        command.extend(
            ["--guest-runtime-evidence", str(args.guest_runtime_evidence)]
        )
    if args.capabilities:
        command.extend(["--capabilities", str(args.capabilities)])
    if getattr(args, "fixture_backend_config", None):
        command.extend(["--backend-config", str(args.fixture_backend_config)])
    for batch in getattr(args, "fixture_batch", None) or []:
        command.extend(["--batch", batch])
    row = execute("m4_fixtures", command, timeout=1800, output_path=output)
    return write_phase("fixtures", [row], evidence_dir)


def run_report(args: argparse.Namespace, evidence_dir: Path) -> int:
    output = evidence_dir / "M4_RUN_REPORT.json"
    markdown = evidence_dir / "M4_GATE_STATUS.md"
    command = [
        sys.executable,
        "tools/build_m4_report.py",
        "--evidence-root",
        str(evidence_dir),
        "--fixture-results",
        str(evidence_dir / "m4_fixture_results.json"),
        "--run-id",
        args.run_id,
        "--output",
        str(output),
        "--markdown",
        str(markdown),
    ]
    row = execute("m4_report", command, output_path=output)
    return write_phase("report", [row], evidence_dir)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phase",
        choices=("static", "probes", "formal", "fixtures", "report", "all"),
        default="all",
    )
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "evidence")
    parser.add_argument("--run-id")
    parser.add_argument(
        "--tla-jar",
        type=Path,
        default=ROOT / "tools/cache/tla2tools-v1.7.4.jar",
    )
    parser.add_argument(
        "--host-probe-scope",
        choices=("physical-host", "katy-guest"),
        default="physical-host",
    )
    parser.add_argument(
        "--tpm-scope",
        choices=("physical-host", "katy-guest", "owned-hsm"),
        default="physical-host",
    )
    parser.add_argument(
        "--tpm-origin",
        choices=("UNKNOWN", "GUEST_VTPM", "PHYSICAL_TPM", "PHYSICAL_HSM"),
        default="UNKNOWN",
    )
    parser.add_argument("--key-evidence", type=Path)
    parser.add_argument("--negative-cgroup-results", type=Path)
    parser.add_argument(
        "--fixture-scope",
        choices=("static", "katy-guest", "katy-vm-controller"),
        default="static",
    )
    parser.add_argument("--fixture-backend", default="tapsec.m4.fixtures")
    parser.add_argument("--fixture-backend-config", type=Path)
    parser.add_argument("--fixture-batch", action="append", default=[])
    parser.add_argument("--capabilities", type=Path)
    parser.add_argument("--katy-target-marker", type=Path)
    parser.add_argument("--guest-runtime-evidence", type=Path)
    parser.add_argument("--allow-destructive", action="store_true")
    args = parser.parse_args()
    args.run_id = args.run_id or f"M4-RUN-{utc_now()}"
    args.evidence_dir.mkdir(parents=True, exist_ok=True)

    phases = {
        "static": lambda: run_static(args.evidence_dir),
        "probes": lambda: run_probes(args, args.evidence_dir),
        "formal": lambda: run_formal(args, args.evidence_dir),
        "fixtures": lambda: run_fixtures(args, args.evidence_dir),
        "report": lambda: run_report(args, args.evidence_dir),
    }
    if args.phase != "all":
        return phases[args.phase]()
    blocked = False
    for name in ("static", "probes", "formal", "fixtures", "report"):
        result = phases[name]()
        if result not in {0, BLOCKED_EXIT_CODE}:
            return 1
        blocked = blocked or result == BLOCKED_EXIT_CODE
    return BLOCKED_EXIT_CODE if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
