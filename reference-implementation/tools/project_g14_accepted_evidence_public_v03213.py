#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import re
from pathlib import Path
from typing import Any, Mapping

from g14_common_v03210 import LINEAGE_ID, RELEASE_ID, atomic_json, load_json, sha256_file

SCHEMA_VERSION = 2
EXPECTED_GATES = [
    "M4-G02",
    "M4-G03",
    "M4-G04",
    "M4-G08",
    "M4-G09",
    "M4-G10",
    "M4-G11",
    "M4-G12",
]
EXPECTED_BOUNDARY = {
    "capsules_are_predecessor": False,
    "physical_gates_closed": False,
    "wrong_tpm_context_closed_here": False,
}
EXPECTED_MANIFESTS = ("g08", "g09", "current", "baseline")
FORBIDDEN_KEYS = {
    "command",
    "argv",
    "cwd",
    "workdir",
    "working_directory",
    "env",
    "environment",
    "stdout",
    "stderr",
    "source_path",
    "output_path",
    "evidence_dir",
    "host_path",
    "pid",
    "qemu_pid",
    "start_ticks",
}
HOST_PATH_PATTERNS = [
    re.compile(r"/(?:home|root|media|mnt|tmp|var/tmp)/", re.I),
    re.compile("_codex" + "_runs/", re.I),
    re.compile(r"STEAM_2TB/", re.I),
    re.compile(r"(?:^|[^A-Za-z])[A-Z]:[\\/](?:Users|tmp|Windows|ProgramData)[\\/]", re.I),
    re.compile(r"file://", re.I),
]
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PublicProjectionError(ValueError):
    pass


def _hex64(value: Any, label: str) -> str:
    text = str(value or "").strip().lower()
    if not HEX64.fullmatch(text):
        raise PublicProjectionError(f"{label}:invalid_sha256")
    return text


def _parse_validator_stdout(record: Mapping[str, Any], label: str) -> dict[str, Any]:
    if int(record.get("returncode", -1)) != 0:
        raise PublicProjectionError(f"{label}:returncode_nonzero")
    if str(record.get("stderr") or ""):
        raise PublicProjectionError(f"{label}:stderr_nonempty")
    raw = record.get("stdout")
    if not isinstance(raw, str) or not raw.strip():
        raise PublicProjectionError(f"{label}:stdout_missing")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PublicProjectionError(f"{label}:stdout_not_json") from exc
    if not isinstance(parsed, dict):
        raise PublicProjectionError(f"{label}:stdout_not_object")
    if parsed.get("status") != "PASS" or parsed.get("errors") not in ([], None):
        raise PublicProjectionError(f"{label}:semantic_nonpass")
    allowed: dict[str, Any] = {
        "status": "PASS",
        "returncode": 0,
        "schema_version": parsed.get("schema_version"),
        "direct_evidence_sha256": _hex64(parsed.get("direct_evidence_sha256"), label),
    }
    if label == "g08":
        controller = parsed.get("controller_cases")
        rollback = parsed.get("rollback_cases")
        if not isinstance(controller, dict) or set(controller) != {"M4-FX-24", "M4-FX-25"} or not all(controller.values()):
            raise PublicProjectionError("g08:controller_cases_invalid")
        if not isinstance(rollback, dict) or set(rollback) != {"M4-FX-26", "M4-FX-27", "M4-FX-28"} or not all(rollback.values()):
            raise PublicProjectionError("g08:rollback_cases_invalid")
        allowed["gate_id"] = "M4-G08"
        allowed["controller_cases"] = dict(sorted(controller.items()))
        allowed["rollback_cases"] = dict(sorted(rollback.items()))
    elif label == "g09":
        branches = parsed.get("branches")
        expected = {
            "baseline",
            "familiar_replay",
            "fork_new_node",
            "normal_reboot",
            "service_only_missing_evidence",
            "split_brain_clone",
            "split_brain_original",
            "wall_clock_rollback",
        }
        if not isinstance(branches, dict) or set(branches) != expected or not all(branches.values()):
            raise PublicProjectionError("g09:branches_invalid")
        allowed["gate_id"] = "M4-G09"
        allowed["branches"] = dict(sorted(branches.items()))
    elif label == "g10_g11":
        gate_ids = parsed.get("gate_ids")
        if gate_ids != ["M4-G10", "M4-G11"]:
            raise PublicProjectionError("g10_g11:gate_ids_invalid")
        allowed["gate_ids"] = list(gate_ids)
    else:
        raise PublicProjectionError(f"unsupported_validator:{label}")
    return allowed


def _walk_public(value: Any, location: str = "root") -> list[str]:
    errors: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                errors.append(f"forbidden_public_key:{location}/{key}")
            errors.extend(_walk_public(item, f"{location}/{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            errors.extend(_walk_public(item, f"{location}/{index}"))
    elif isinstance(value, str):
        for pattern in HOST_PATH_PATTERNS:
            if pattern.search(value):
                errors.append(f"forbidden_public_host_path:{location}:{pattern.pattern}")
    return errors


def build_public_projection(
    *,
    internal_validation: Path,
    source: Path,
    g08_capsule: Path,
    g09_capsule: Path,
    current_capsule: Path,
    baseline_capsule: Path,
    run_id: str,
) -> dict[str, Any]:
    internal = load_json(internal_validation)
    if internal.get("status") != "PASS" or internal.get("errors") not in ([], None):
        raise PublicProjectionError("internal_accepted_validation_nonpass")
    if internal.get("release_id") != RELEASE_ID:
        raise PublicProjectionError("release_id_mismatch")
    if internal.get("run_id") != run_id:
        raise PublicProjectionError("run_id_mismatch")
    if internal.get("lineage_id") != LINEAGE_ID:
        raise PublicProjectionError("lineage_mismatch")
    if internal.get("accepted_gates") != EXPECTED_GATES:
        raise PublicProjectionError("accepted_gate_set_mismatch")
    if internal.get("claim_boundary") != EXPECTED_BOUNDARY:
        raise PublicProjectionError("claim_boundary_mismatch")
    if internal.get("public_copy_allowed") is not False:
        raise PublicProjectionError("internal_public_copy_boundary_missing")

    checks = internal.get("checks")
    if not isinstance(checks, dict):
        raise PublicProjectionError("checks_missing")
    capsule_manifest_status: dict[str, str] = {}
    for key in EXPECTED_MANIFESTS:
        record = checks.get(f"{key}_manifest")
        if not isinstance(record, dict) or record.get("status") != "PASS" or record.get("errors") not in ([], None):
            raise PublicProjectionError(f"{key}_manifest_nonpass")
        capsule_manifest_status[key] = "PASS"

    validators = {
        "g08": _parse_validator_stdout(checks.get("g08_validator") or {}, "g08"),
        "g09": _parse_validator_stdout(checks.get("g09_validator") or {}, "g09"),
        "g10_g11": _parse_validator_stdout(checks.get("g10_g11_validator") or {}, "g10_g11"),
    }

    validator_files = {
        "g08": source / "tools/validate_g08_direct_v0327.py",
        "g09": source / "tools/validate_g09_direct_v0328.py",
        "g10_g11": source / "tools/validate_g10_g11_direct_v0329.py",
    }
    validator_source_sha256: dict[str, str] = {}
    for key, path in validator_files.items():
        if not path.is_file():
            raise PublicProjectionError(f"validator_source_missing:{key}")
        validator_source_sha256[key] = sha256_file(path)

    capsules = {
        "g08": g08_capsule,
        "g09": g09_capsule,
        "current": current_capsule,
        "baseline": baseline_capsule,
    }
    capsule_sha256: dict[str, str] = {}
    for key, path in capsules.items():
        if not path.is_file():
            raise PublicProjectionError(f"capsule_missing:{key}")
        capsule_sha256[key] = sha256_file(path)

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "release_id": RELEASE_ID,
        "run_id": run_id,
        "lineage_id": LINEAGE_ID,
        "status": "PASS_PUBLIC_PROJECTION",
        "errors": [],
        "public_projection": True,
        "accepted_gates": list(EXPECTED_GATES),
        "claim_boundary": dict(EXPECTED_BOUNDARY),
        "internal_validation_sha256": sha256_file(internal_validation),
        "capsule_sha256": capsule_sha256,
        "capsule_manifest_status": capsule_manifest_status,
        "validators": validators,
        "validator_source_sha256": validator_source_sha256,
        "disclosure_boundary": {
            "raw_commands_included": False,
            "stdout_included": False,
            "stderr_included": False,
            "absolute_host_paths_included": False,
            "raw_pids_included": False,
            "private_keys_included": False,
            "capsules_embedded": False,
        },
    }
    projection_errors = _walk_public(result)
    if projection_errors:
        raise PublicProjectionError(";".join(projection_errors))
    return result


def write_public_projection(**kwargs: Any) -> dict[str, Any]:
    output = Path(kwargs.pop("output"))
    result = build_public_projection(**kwargs)
    atomic_json(output, result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--internal-validation", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--g08-capsule", type=Path, required=True)
    parser.add_argument("--g09-capsule", type=Path, required=True)
    parser.add_argument("--current-capsule", type=Path, required=True)
    parser.add_argument("--baseline-capsule", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = write_public_projection(
            internal_validation=args.internal_validation,
            source=args.source,
            g08_capsule=args.g08_capsule,
            g09_capsule=args.g09_capsule,
            current_capsule=args.current_capsule,
            baseline_capsule=args.baseline_capsule,
            run_id=args.run_id,
            output=args.output,
        )
    except Exception as exc:
        failure = {
            "schema_version": SCHEMA_VERSION,
            "release_id": RELEASE_ID,
            "run_id": args.run_id,
            "status": "FAIL_PUBLIC_PROJECTION",
            "errors": [f"{type(exc).__name__}:{exc}"],
            "public_projection": False,
        }
        atomic_json(args.output, failure)
        print(json.dumps(failure, indent=2, ensure_ascii=False))
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
