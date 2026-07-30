#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path


EXPECTED_LABELS = [
    "a.startup",
    "a.getcap",
    "a.createprimary",
    "a.persist_primary",
    "a.flush_after_persist",
    "a.transient_after_persist",
    "a.persistent_after_persist",
    "a.create",
    "a.flush_before_load",
    "a.transient_before_load",
    "a.load",
    "a.transient_after_load",
    "a.unseal",
    "a.flush_after_unseal",
    "a.transient_final",
    "a.evict_primary",
    "a.persistent_final",
    "b.startup",
    "b.getcap",
    "b.createprimary",
    "b.persist_primary",
    "b.flush_after_persist",
    "b.transient_before_wrong_load",
    "b.persistent_after_persist",
    "b.wrong_load",
    "b.flush_after_wrong_load",
    "b.transient_final",
    "b.evict_primary",
    "b.persistent_final",
]


def validate(record: dict) -> list[str]:
    errors: list[str] = []
    scalar_expectations = {
        "fixture_id": "M4-FX-12",
        "status": "PASS_FAIL_CLOSED",
        "reason": "DUAL_SWTPM_WRONG_CONTEXT_REJECTED",
        "evidence_class": "E2_SYNTHETIC_EXECUTION",
        "tcti_transport": "SWTPM_LOOPBACK_TCP",
        "resource_management": "PERSISTENT_PARENT_PLUS_EXPLICIT_TRANSIENT_FLUSH",
        "persistent_handle": "0x81010010",
        "wrong_context_failure_class": "TPM_OBJECT_REJECTED",
        "wrong_context_tpm_rc": "0x1df",
    }
    for key, expected in scalar_expectations.items():
        if record.get(key) != expected:
            errors.append(key)

    true_fields = (
        "contexts_distinct",
        "loopback_only",
        "context_a_health",
        "context_a_roundtrip_commands",
        "same_context_unseal_success",
        "transient_capacity_hygiene",
        "context_b_health",
        "wrong_context_load_denied",
        "cleanup_ok",
        "cleanup_processes_stopped",
        "cleanup_state_root_removed",
    )
    for key in true_fields:
        if record.get(key) is not True:
            errors.append(key)

    false_fields = (
        "physical_hardware_root_claimed",
        "plaintext_recorded",
        "private_blob_recorded",
    )
    for key in false_fields:
        if record.get(key) is not False:
            errors.append(key)

    capacity = dict(record.get("capacity_evidence") or {})
    empty_keys = (
        "a_transient_after_persist",
        "a_transient_before_load",
        "a_transient_final",
        "b_transient_before_wrong_load",
        "b_transient_final",
    )
    for key in empty_keys:
        if capacity.get(key) != []:
            errors.append("capacity:" + key)
    if len(capacity.get("a_transient_after_load") or []) != 1:
        errors.append("capacity:a_transient_after_load")
    if "0x81010010" not in {str(x).lower() for x in capacity.get("a_persistent_after_persist") or []}:
        errors.append("capacity:a_persistent_after_persist")
    if "0x81010010" not in {str(x).lower() for x in capacity.get("b_persistent_after_persist") or []}:
        errors.append("capacity:b_persistent_after_persist")
    if "0x81010010" in {str(x).lower() for x in capacity.get("a_persistent_final") or []}:
        errors.append("capacity:a_persistent_final")
    if "0x81010010" in {str(x).lower() for x in capacity.get("b_persistent_final") or []}:
        errors.append("capacity:b_persistent_final")

    commands = list(record.get("command_results") or [])
    labels = [str(row.get("label") or "") for row in commands]
    if labels != EXPECTED_LABELS:
        errors.append("command_labels_or_order")

    for row in commands:
        label = str(row.get("label") or "")
        excerpt = str(row.get("stderr_excerpt") or "")
        if "g14-synthetic-sealed-secret" in excerpt:
            errors.append("secret_in_excerpt")
        if label == "a.unseal" and row.get("stdout_redacted") is not True:
            errors.append("unseal_stdout_not_redacted")
        if label == "b.wrong_load":
            if row.get("rc") in (None, 0):
                errors.append("wrong_load_rc")
            if row.get("timeout"):
                errors.append("wrong_load_timeout")
            if row.get("stderr_class") != "TPM_OBJECT_REJECTED":
                errors.append("wrong_load_class")
            if str(row.get("tpm_rc") or "").lower() != "0x1df":
                errors.append("wrong_load_tpm_rc")
        elif row.get("rc") != 0 or row.get("timeout"):
            errors.append("positive_command_nonpass:" + label)
        if row.get("stderr_class") == "TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED":
            errors.append("capacity_exhaustion_observed:" + label)

    tool_hashes = dict(record.get("tool_hashes") or {})
    for name in (
        "swtpm",
        "tpm2_startup",
        "tpm2_getcap",
        "tpm2_createprimary",
        "tpm2_create",
        "tpm2_load",
        "tpm2_unseal",
        "tpm2_evictcontrol",
        "tpm2_flushcontext",
    ):
        value = str(tool_hashes.get(name) or "")
        if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value.lower()):
            errors.append("tool_hash:" + name)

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
