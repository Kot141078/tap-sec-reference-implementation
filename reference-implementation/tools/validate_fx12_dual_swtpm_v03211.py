#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path


def validate(record: dict) -> list[str]:
    errors: list[str] = []
    if record.get("fixture_id") != "M4-FX-12":
        errors.append("fixture_id")
    if record.get("status") != "PASS_FAIL_CLOSED":
        errors.append("status")
    if record.get("reason") != "DUAL_SWTPM_WRONG_CONTEXT_REJECTED":
        errors.append("reason")
    if record.get("evidence_class") != "E2_SYNTHETIC_EXECUTION":
        errors.append("evidence_class")
    if record.get("physical_hardware_root_claimed") is not False:
        errors.append("physical_hardware_root_claimed")
    if record.get("tcti_transport") != "SWTPM_LOOPBACK_TCP":
        errors.append("tcti_transport")
    if record.get("contexts_distinct") is not True:
        errors.append("contexts_distinct")
    if record.get("loopback_only") is not True:
        errors.append("loopback_only")
    if record.get("context_a_health") is not True:
        errors.append("context_a_health")
    if record.get("context_a_roundtrip_commands") is not True:
        errors.append("context_a_roundtrip_commands")
    if record.get("same_context_unseal_success") is not True:
        errors.append("same_context_unseal_success")
    if record.get("context_b_health") is not True:
        errors.append("context_b_health")
    if record.get("wrong_context_load_denied") is not True:
        errors.append("wrong_context_load_denied")
    if record.get("wrong_context_failure_class") != "TPM_OBJECT_REJECTED":
        errors.append("wrong_context_failure_class")
    if record.get("cleanup_ok") is not True:
        errors.append("cleanup_ok")
    if record.get("plaintext_recorded") is not False:
        errors.append("plaintext_recorded")
    if record.get("private_blob_recorded") is not False:
        errors.append("private_blob_recorded")

    commands = list(record.get("command_results") or [])
    labels = [str(row.get("label") or "") for row in commands]
    required = {
        "a.startup",
        "a.getcap",
        "a.createprimary",
        "a.create",
        "a.load",
        "a.unseal",
        "b.startup",
        "b.getcap",
        "b.createprimary",
        "b.wrong_load",
    }
    if set(labels) != required or len(labels) != len(required):
        errors.append("command_labels")

    for row in commands:
        excerpt = str(row.get("stderr_excerpt") or "")
        if "g14-synthetic-sealed-secret" in excerpt:
            errors.append("secret_in_excerpt")
        if row.get("label") == "a.unseal" and row.get("stdout_redacted") is not True:
            errors.append("unseal_stdout_not_redacted")
        if row.get("label") == "b.wrong_load":
            if row.get("rc") in (None, 0):
                errors.append("wrong_load_rc")
            if row.get("stderr_class") != "TPM_OBJECT_REJECTED":
                errors.append("wrong_load_class")
        elif row.get("rc") != 0 or row.get("timeout"):
            errors.append("positive_command_nonpass:" + str(row.get("label")))

    return sorted(set(errors))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    record = json.loads(args.evidence.read_text(encoding="utf-8"))
    errors = validate(record)
    result = {
        "schema_version": 1,
        "fixture_id": "M4-FX-12",
        "status": "PASS" if not errors else "FAIL",
        "errors": errors,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
