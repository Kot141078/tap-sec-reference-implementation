#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import re
from pathlib import Path
from typing import Any

from g14_common_v03210 import LINEAGE_ID, RELEASE_ID, atomic_json, load_json
from project_g14_accepted_evidence_public_v03213 import (
    EXPECTED_BOUNDARY,
    EXPECTED_GATES,
    FORBIDDEN_KEYS,
    HOST_PATH_PATTERNS,
    SCHEMA_VERSION,
)

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _sha(value: Any) -> bool:
    return bool(HEX64.fullmatch(str(value or "").lower()))


def _walk(value: Any, errors: list[str], location: str = "root") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                errors.append(f"forbidden_key:{location}/{key}")
            _walk(item, errors, f"{location}/{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk(item, errors, f"{location}/{index}")
    elif isinstance(value, str):
        for pattern in HOST_PATH_PATTERNS:
            if pattern.search(value):
                errors.append(f"forbidden_host_path:{location}:{pattern.pattern}")


def validate(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if record.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version")
    if record.get("release_id") != RELEASE_ID:
        errors.append("release_id")
    if record.get("lineage_id") != LINEAGE_ID:
        errors.append("lineage_id")
    if record.get("status") != "PASS_PUBLIC_PROJECTION" or record.get("errors") not in ([], None):
        errors.append("status_or_errors")
    if record.get("public_projection") is not True:
        errors.append("public_projection_marker")
    if record.get("accepted_gates") != EXPECTED_GATES:
        errors.append("accepted_gates")
    if record.get("claim_boundary") != EXPECTED_BOUNDARY:
        errors.append("claim_boundary")
    if not _sha(record.get("internal_validation_sha256")):
        errors.append("internal_validation_sha256")

    capsule_sha = record.get("capsule_sha256") or {}
    if set(capsule_sha) != {"g08", "g09", "current", "baseline"} or not all(_sha(value) for value in capsule_sha.values()):
        errors.append("capsule_sha256")
    manifest_status = record.get("capsule_manifest_status") or {}
    if manifest_status != {"g08": "PASS", "g09": "PASS", "current": "PASS", "baseline": "PASS"}:
        errors.append("capsule_manifest_status")
    validator_sources = record.get("validator_source_sha256") or {}
    if set(validator_sources) != {"g08", "g09", "g10_g11"} or not all(_sha(value) for value in validator_sources.values()):
        errors.append("validator_source_sha256")

    validators = record.get("validators") or {}
    if set(validators) != {"g08", "g09", "g10_g11"}:
        errors.append("validator_set")
    else:
        g08 = validators.get("g08") or {}
        if g08.get("status") != "PASS" or g08.get("returncode") != 0 or not _sha(g08.get("direct_evidence_sha256")):
            errors.append("g08_summary")
        if g08.get("controller_cases") != {"M4-FX-24": True, "M4-FX-25": True}:
            errors.append("g08_controller_cases")
        if g08.get("rollback_cases") != {"M4-FX-26": True, "M4-FX-27": True, "M4-FX-28": True}:
            errors.append("g08_rollback_cases")
        g09 = validators.get("g09") or {}
        expected_branches = {
            "baseline": True,
            "familiar_replay": True,
            "fork_new_node": True,
            "normal_reboot": True,
            "service_only_missing_evidence": True,
            "split_brain_clone": True,
            "split_brain_original": True,
            "wall_clock_rollback": True,
        }
        if g09.get("status") != "PASS" or g09.get("returncode") != 0 or not _sha(g09.get("direct_evidence_sha256")):
            errors.append("g09_summary")
        if g09.get("branches") != expected_branches:
            errors.append("g09_branches")
        g1011 = validators.get("g10_g11") or {}
        if g1011.get("status") != "PASS" or g1011.get("returncode") != 0 or not _sha(g1011.get("direct_evidence_sha256")):
            errors.append("g10_g11_summary")
        if g1011.get("gate_ids") != ["M4-G10", "M4-G11"]:
            errors.append("g10_g11_gate_ids")

    disclosure = record.get("disclosure_boundary") or {}
    required_false = {
        "raw_commands_included",
        "stdout_included",
        "stderr_included",
        "absolute_host_paths_included",
        "raw_pids_included",
        "private_keys_included",
        "capsules_embedded",
    }
    if set(disclosure) != required_false or any(disclosure.get(key) is not False for key in required_false):
        errors.append("disclosure_boundary")
    _walk(record, errors)
    return sorted(set(errors))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("record", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    record = load_json(args.record)
    errors = validate(record)
    result = {
        "schema_version": 1,
        "release_id": RELEASE_ID,
        "status": "PASS" if not errors else "FAIL_PUBLIC_PROJECTION_VALIDATION",
        "errors": errors,
    }
    atomic_json(args.output, result)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
