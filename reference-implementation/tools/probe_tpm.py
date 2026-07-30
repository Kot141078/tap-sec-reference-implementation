#!/usr/bin/env python3
"""Read-only TPM inventory and exact key-custody claim classifier."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
REQUIRED_NON_EXPORTABLE_ATTRIBUTES = {
    "fixedTPM",
    "fixedParent",
    "sensitiveDataOrigin",
    "sign",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_metadata(command: list[str]) -> dict[str, Any]:
    executable = shutil.which(command[0])
    if executable is None:
        return {
            "available": False,
            "returncode": None,
            "stdout": "",
            "stderr": "command unavailable",
        }
    try:
        completed = subprocess.run(
            [executable, *command[1:]],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "available": True,
            "returncode": 124,
            "stdout": "",
            "stderr": type(exc).__name__,
        }
    return {
        "available": True,
        "returncode": completed.returncode,
        "stdout": completed.stdout[:32768],
        "stderr": completed.stderr[:8192],
    }


def load_key_evidence(path: Path | None) -> tuple[dict[str, Any] | None, str | None]:
    if path is None:
        return None, None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"INVALID_KEY_EVIDENCE:{type(exc).__name__}"
    if not isinstance(payload, dict):
        return None, "INVALID_KEY_EVIDENCE:NOT_OBJECT"
    return payload, None


def classify(
    scope: str,
    device_present: bool,
    declared_origin: str,
    key_evidence: dict[str, Any] | None,
) -> tuple[str, str, str | None]:
    if key_evidence:
        origin = key_evidence.get("device_origin")
        attributes = set(key_evidence.get("object_attributes", []))
        origin_bound_to_live_scope = (
            origin == "PHYSICAL_TPM"
            and scope == "physical-host"
            and device_present
            and declared_origin == "PHYSICAL_TPM"
        ) or (
            origin == "PHYSICAL_HSM"
            and scope == "owned-hsm"
            and declared_origin == "PHYSICAL_HSM"
        )
        non_exportable = (
            origin_bound_to_live_scope
            and REQUIRED_NON_EXPORTABLE_ATTRIBUTES.issubset(attributes)
            and key_evidence.get("sign_verify_demonstrated") is True
            and key_evidence.get("export_attempt_result") == "DENIED"
            and isinstance(key_evidence.get("object_name"), str)
            and isinstance(key_evidence.get("public_area_hash"), str)
        )
        if non_exportable:
            return "TPM_NON_EXPORTABLE_SIGNING", "PASS", None
        sealed = (
            origin in {"PHYSICAL_TPM", "PHYSICAL_HSM", "GUEST_VTPM"}
            and key_evidence.get("sealed_credential_demonstrated") is True
            and key_evidence.get("software_secret_released_to_service_memory") is True
        )
        if sealed:
            return (
                "TPM_SEALED_CREDENTIAL",
                "BLOCKED",
                "SEALED_CREDENTIAL_IS_NOT_NON_EXPORTABLE_PHYSICAL_SIGNING",
            )
    if scope == "katy-guest" and device_present and declared_origin == "GUEST_VTPM":
        return (
            "VTPM_EMULATED",
            "BLOCKED",
            "BLOCKED_NO_PHYSICAL_HARDWARE_ROOT",
        )
    if device_present:
        return (
            "SOFTWARE_KEY",
            "BLOCKED",
            "BLOCKED_TPM_PRESENT_WITHOUT_KEY_CUSTODY_EVIDENCE",
        )
    return "SOFTWARE_KEY", "BLOCKED", "BLOCKED_NO_PHYSICAL_HARDWARE_ROOT"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scope",
        choices=("physical-host", "katy-guest", "owned-hsm"),
        required=True,
    )
    parser.add_argument(
        "--declared-origin",
        choices=("UNKNOWN", "GUEST_VTPM", "PHYSICAL_TPM", "PHYSICAL_HSM"),
        default="UNKNOWN",
        help="Explicit topology evidence; device presence alone never selects a physical claim.",
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--key-evidence", type=Path)
    parser.add_argument("--output", type=Path, default=Path("evidence/tpm_probe.json"))
    args = parser.parse_args()

    devices = [path for path in (Path("/dev/tpmrm0"), Path("/dev/tpm0")) if path.exists()]
    sysfs_devices = sorted(str(path) for path in Path("/sys/class/tpm").glob("tpm*"))
    key_evidence, evidence_error = load_key_evidence(args.key_evidence)
    if key_evidence and (
        key_evidence.get("lineage_id") != LINEAGE_ID
        or key_evidence.get("run_id") != args.run_id
    ):
        evidence_error = "KEY_EVIDENCE_RUN_OR_LINEAGE_BINDING_MISMATCH"
    claim, verdict, reason = classify(
        args.scope, bool(devices or sysfs_devices), args.declared_origin, key_evidence
    )
    if evidence_error:
        verdict = "FAIL"
        reason = evidence_error

    capabilities = run_metadata(["tpm2_getcap", "properties-fixed"])
    algorithms = run_metadata(["tpm2_getcap", "algorithms"])
    evidence_refs: list[dict[str, str]] = []
    if args.key_evidence and args.key_evidence.is_file():
        evidence_refs.append(
            {
                "kind": "key-custody-evidence",
                "path": str(args.key_evidence),
                "sha256": sha256_file(args.key_evidence),
            }
        )
    safe_key_evidence = key_evidence or {}
    effective_origin = str(
        safe_key_evidence.get("device_origin", args.declared_origin)
    )
    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": args.run_id,
        "observed_at": utc_now(),
        "probe_scope": {
            "physical-host": "LIYA_PHYSICAL_HOST_METADATA_ONLY",
            "katy-guest": "KATY_GUEST",
            "owned-hsm": "OWNED_HSM",
        }[args.scope],
        "probe_status": "COMPLETE" if verdict != "FAIL" else "FAIL",
        "gate_id": "M4-G07",
        "gate_verdict": verdict,
        "verdict": verdict,
        "blocked_reason": reason,
        "claim_class": claim,
        "device_origin": effective_origin,
        "device_inventory": {
            "character_devices": [str(path) for path in devices],
            "sysfs_devices": sysfs_devices,
            "tpm2_tools_available": shutil.which("tpm2_getcap") is not None,
            "properties_fixed": capabilities,
            "algorithms": algorithms,
        },
        "key_evidence": {
            "provided": key_evidence is not None,
            "source_refs": evidence_refs,
            "private_material_recorded": False,
            "meets_non_exportable_signing_requirements": claim
            == "TPM_NON_EXPORTABLE_SIGNING",
        },
        "object_name": safe_key_evidence.get("object_name"),
        "public_area_hash": safe_key_evidence.get("public_area_hash"),
        "object_attributes": safe_key_evidence.get("object_attributes", []),
        "sign_verify_demonstrated": bool(
            safe_key_evidence.get("sign_verify_demonstrated", False)
        ),
        "private_material_exported": False,
        "export_attempt_result": safe_key_evidence.get(
            "export_attempt_result", "NOT_ATTEMPTED"
        ),
        "pcr_policy_negative_result": safe_key_evidence.get(
            "pcr_policy_negative_result", "NOT_APPLICABLE"
        ),
        "evidence": evidence_refs,
        "claim_boundary": {
            "vtpm_is_physical_hardware_root": False,
            "sealed_credential_is_non_exportable_signing": False,
            "device_presence_is_key_custody_proof": False,
            "physical_host_probe_is_guest_tpm_probe": False,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "gate_verdict": verdict,
                "claim_class": claim,
                "blocked_reason": reason,
            }
        )
    )
    return 1 if verdict == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
