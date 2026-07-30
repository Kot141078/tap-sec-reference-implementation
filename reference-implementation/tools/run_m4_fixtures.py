#!/usr/bin/env python3
"""Dispatch the complete M4 fixture catalog with a Katy-only destructive gate."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import inspect
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import UUID

import yaml

ROOT = Path(__file__).resolve().parents[1]
LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
VALID_STATUSES = {
    "PASS",
    "PASS_FAIL_CLOSED",
    "FAIL",
    "BLOCKED",
    "SKIP_NOT_APPLICABLE",
}
POSITIVE_STATUSES = {"PASS", "PASS_FAIL_CLOSED"}
VALID_EVIDENCE_CLASSES = {
    "E0_DECLARATION",
    "E1_STATIC_INSPECTION",
    "E2_SYNTHETIC_EXECUTION",
    "E3_KATY_GUEST_EXECUTION",
    "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN",
}
VALID_CLAIM_CLASSES = {
    "SOFTWARE",
    "VTPM_EMULATED",
    "TPM_SEALED_CREDENTIAL",
    "TPM_NON_EXPORTABLE_SIGNING",
}
VALID_FAILURE_DOMAIN_CLAIMS = {
    "REMOTE_WITNESS_SAME_PHYSICAL_HOST",
    "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST",
    "REMOTE_WITNESS_FAILURE_DOMAIN_UNRESOLVED",
}
SUPPORTED_VM_TOPOLOGIES = {
    "KVM_LIBVIRT_GUEST": {"kvm"},
    "QEMU_TCG": {"qemu"},
}
ALLOWED_DESTRUCTIVE_TARGETS = {
    "KATY_VM_ONLY",
    "KATY_VM",
    "KATY_VM_DISKS",
    "KATY_VTPM_STATE",
    "KATY_ISOLATED_NETWORK",
    "OWNED_REMOTE_WITNESS_STORE",
}
BLOCKED_EXIT_CODE = 3
EXTERNAL_BLOCKED_FIXTURES = {"M4-FX-14", "M4-FX-38"}
FIXTURE_BATCH = {
    **{f"M4-FX-{index:02d}": "guest-runtime" for index in range(1, 22)},
    **{f"M4-FX-{index:02d}": "controller-destructive" for index in range(22, 32)},
    **{f"M4-FX-{index:02d}": "guest-runtime" for index in range(32, 40)},
    "M4-FX-40": "formal-clean-room",
    "M4-FX-41": "formal-clean-room",
    "M4-FX-42": "formal-clean-room",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def valid_uuid(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        UUID(value)
    except (ValueError, AttributeError):
        return False
    return True


def valid_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def path_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=False))
    except ValueError:
        return False
    return True


def load_catalog(path: Path) -> list[dict[str, Any]]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    rows = payload.get("fixtures", []) if isinstance(payload, dict) else []
    if not isinstance(rows, list):
        raise ValueError("fixture catalog fixtures must be a list")
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("fixture catalog rows must be objects")
    expected = {f"M4-FX-{index:02d}" for index in range(1, 43)}
    ids = [str(row.get("id")) for row in rows]
    observed = set(ids)
    if observed != expected or len(rows) != 42 or len(ids) != len(observed):
        raise ValueError(
            f"fixture catalog must contain exactly M4-FX-01..42; "
            f"missing={sorted(expected - observed)} extra={sorted(observed - expected)}"
        )
    for row in rows:
        if row.get("required") is not True:
            raise ValueError(f"{row['id']} must remain a required M4 fixture")
        if not isinstance(row.get("destructive"), bool):
            raise ValueError(f"{row['id']} destructive must be boolean")
        if not isinstance(row.get("requires"), list):
            raise ValueError(f"{row['id']} requires must be a list")
    return sorted(rows, key=lambda row: str(row["id"]))


def load_json_object(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return payload


def capability_states(payload: dict[str, Any]) -> dict[str, str]:
    source = payload.get("capabilities", payload)
    if not isinstance(source, dict):
        return {}
    states: dict[str, str] = {}
    for name, value in source.items():
        if isinstance(value, str):
            state = value
        elif isinstance(value, bool):
            state = "AVAILABLE" if value else "UNAVAILABLE"
        elif isinstance(value, dict):
            state = str(
                value.get("state", value.get("status", value.get("verdict", "UNKNOWN")))
            )
        else:
            state = "UNKNOWN"
        states[str(name).strip().casefold()] = state.upper()
    return states


def requirement_is_available(requirement: str, states: dict[str, str]) -> bool:
    state = states.get(requirement.strip().casefold(), "UNAVAILABLE")
    return state in {"AVAILABLE", "PASS", "ENFORCED", "TRUE"}


def validate_target_marker(path: Path | None) -> tuple[bool, dict[str, Any], str]:
    if path is None or not path.is_file():
        return False, {}, "KATY_TARGET_MARKER_MISSING"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, {}, f"KATY_TARGET_MARKER_INVALID:{type(exc).__name__}"
    if not isinstance(payload, dict):
        return False, {}, "KATY_TARGET_MARKER_NOT_OBJECT"
    required = (
        payload.get("lineage_id") == LINEAGE_ID,
        payload.get("entity_name") == "Katy",
        payload.get("destructive_test_subject") is True,
        payload.get("topology") in SUPPORTED_VM_TOPOLOGIES,
        valid_uuid(payload.get("node_id")),
        valid_uuid(payload.get("guest_disk_uuid")),
    )
    if not all(required):
        return False, payload, "KATY_TARGET_MARKER_BINDING_MISMATCH"
    return True, payload, ""


def validate_controller_runtime_evidence(
    path: Path | None,
    marker: dict[str, Any],
) -> tuple[bool, dict[str, Any], str]:
    """Bind controller execution to a guest-generated runtime observation.

    A controller cannot inspect guest PID 1 through its own /proc.  It therefore
    requires a copied JSON observation whose digest is pinned in the target
    marker and whose identity/topology fields exactly match that marker.
    """

    if path is None or not path.is_file():
        return False, {}, "KATY_GUEST_RUNTIME_EVIDENCE_MISSING"
    expected_hash = marker.get("guest_runtime_evidence_sha256")
    if not valid_sha256(expected_hash):
        return False, {}, "KATY_MARKER_RUNTIME_EVIDENCE_HASH_MISSING"
    if sha256_file(path) != expected_hash:
        return False, {}, "KATY_GUEST_RUNTIME_EVIDENCE_HASH_MISMATCH"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, {}, f"KATY_GUEST_RUNTIME_EVIDENCE_INVALID:{type(exc).__name__}"
    if not isinstance(payload, dict):
        return False, {}, "KATY_GUEST_RUNTIME_EVIDENCE_NOT_OBJECT"
    topology = marker.get("topology")
    allowed_virtualization = SUPPORTED_VM_TOPOLOGIES.get(str(topology), set())
    required = (
        payload.get("lineage_id") == LINEAGE_ID,
        payload.get("node_id") == marker.get("node_id"),
        payload.get("guest_disk_uuid") == marker.get("guest_disk_uuid"),
        payload.get("topology") == topology,
        payload.get("pid1_comm") == "systemd",
        payload.get("systemd_pid1") is True,
        str(payload.get("virtualization", "")).casefold()
        in allowed_virtualization,
    )
    if not all(required):
        return False, payload, "KATY_GUEST_RUNTIME_EVIDENCE_BINDING_MISMATCH"
    return True, payload, ""


def detect_virtualization() -> str:
    executable = shutil.which("systemd-detect-virt")
    if executable is None:
        return "unknown"
    try:
        completed = subprocess.run(
            [executable],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return completed.stdout.strip() or "none"


def detect_pid1_comm() -> str:
    try:
        return Path("/proc/1/comm").read_text().strip()
    except OSError:
        return ""


def validate_execution_environment(
    *,
    scope: str,
    marker_ok: bool,
    marker: dict[str, Any],
    controller_runtime_ok: bool,
) -> tuple[bool, str | None]:
    if scope == "static":
        return True, None
    if scope not in {"katy-guest", "katy-vm-controller"}:
        return False, "EXECUTION_REQUIRES_KATY_VM_SCOPE"
    if not marker_ok:
        return False, "KATY_TARGET_MARKER_NOT_VERIFIED"
    if scope == "katy-vm-controller":
        if not controller_runtime_ok:
            return False, "KATY_CONTROLLER_GUEST_RUNTIME_NOT_VERIFIED"
        return True, None
    pid1 = detect_pid1_comm()
    if pid1 != "systemd":
        return False, "SYSTEMD_NOT_PID1_IN_KATY_GUEST"
    topology = str(marker.get("topology", ""))
    observed_virtualization = detect_virtualization().casefold()
    if observed_virtualization not in SUPPORTED_VM_TOPOLOGIES.get(topology, set()):
        return (
            False,
            f"KATY_GUEST_VIRTUALIZATION_MISMATCH:{topology}:{observed_virtualization}",
        )
    return True, None


def destructive_gate(
    *,
    allow_destructive: bool,
    scope: str,
    marker_ok: bool,
    marker: dict[str, Any] | None = None,
    controller_runtime_ok: bool = False,
) -> tuple[bool, str | None]:
    if not allow_destructive:
        return False, "DESTRUCTIVE_EXECUTION_NOT_REQUESTED"
    if scope == "static":
        return False, "DESTRUCTIVE_EXECUTION_REQUIRES_KATY_SCOPE"
    environment_ok, reason = validate_execution_environment(
        scope=scope,
        marker_ok=marker_ok,
        marker=marker or {},
        controller_runtime_ok=controller_runtime_ok,
    )
    if not environment_ok:
        return False, reason or "DESTRUCTIVE_EXECUTION_REQUIRES_KATY_SCOPE"
    return True, None


def load_backend(module_name: str) -> tuple[Callable[..., Any] | None, str | None]:
    try:
        module = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError) as exc:
        return None, f"BACKEND_UNAVAILABLE:{type(exc).__name__}"
    candidate = getattr(module, "run_fixture", None)
    if callable(candidate):
        return candidate, None
    runner_type = getattr(module, "M4FixtureRunner", None)
    if runner_type is not None:
        try:
            runner = runner_type()
        except Exception as exc:  # backend construction is evidence, not trusted success
            return None, f"BACKEND_INIT_FAILED:{type(exc).__name__}"
        candidate = getattr(runner, "run_fixture", None)
        if callable(candidate):
            return candidate, None
    return None, "BACKEND_HAS_NO_RUN_FIXTURE"


def call_backend(
    handler: Callable[..., Any],
    fixture_id: str,
    context: dict[str, Any],
) -> Any:
    signature = inspect.signature(handler)
    parameters = signature.parameters
    if "fixture_id" in parameters and "context" in parameters:
        result = handler(fixture_id=fixture_id, context=context)
    elif len(parameters) >= 2:
        result = handler(fixture_id, context)
    else:
        result = handler(fixture_id)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def persist_backend_evidence(
    evidence_dir: Path,
    fixture_id: str,
    payload: dict[str, Any],
) -> dict[str, str]:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / f"{fixture_id.lower()}_raw.json"
    path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    return {"path": str(path), "sha256": sha256_file(path)}


def validate_backend_evidence(
    items: Any,
    *,
    evidence_dir: Path,
) -> tuple[list[dict[str, str]], str | None]:
    if not isinstance(items, list) or not items:
        return [], "POSITIVE_RESULT_REQUIRES_RAW_EVIDENCE"
    validated: list[dict[str, str]] = []
    seen: set[Path] = set()
    for item in items:
        if not isinstance(item, dict):
            return [], "BACKEND_EVIDENCE_ITEM_NOT_OBJECT"
        raw_path = item.get("path")
        expected_hash = item.get("sha256")
        if not isinstance(raw_path, str) or not valid_sha256(expected_hash):
            return [], "BACKEND_EVIDENCE_REFERENCE_INVALID"
        path = Path(raw_path)
        if not path.is_absolute():
            path = evidence_dir / path
        path = path.resolve(strict=False)
        if not path_within(path, evidence_dir):
            return [], "BACKEND_EVIDENCE_OUTSIDE_FIXTURE_EVIDENCE_ROOT"
        if not path.is_file():
            return [], "BACKEND_EVIDENCE_FILE_MISSING"
        if path in seen:
            return [], "BACKEND_EVIDENCE_DUPLICATE_PATH"
        if sha256_file(path) != expected_hash:
            return [], "BACKEND_EVIDENCE_SHA256_MISMATCH"
        seen.add(path)
        validated.append({"path": str(path), "sha256": expected_hash})
    return validated, None


def blocked_result(row: dict[str, Any], reason: str) -> dict[str, Any]:
    now = utc_now()
    return {
        "id": row["id"],
        "status": "BLOCKED",
        "destructive": bool(row.get("destructive", False)),
        "executed": False,
        "evidence_class": "E0_DECLARATION",
        "started_at": now,
        "finished_at": now,
        "reason": reason,
        "evidence": [],
    }


def execute_fixture(
    row: dict[str, Any],
    *,
    handler: Callable[..., Any] | None,
    backend_error: str | None,
    states: dict[str, str],
    destructive_allowed: bool,
    destructive_reason: str | None,
    execution_environment_ok: bool,
    execution_environment_reason: str | None,
    context: dict[str, Any],
    evidence_dir: Path,
) -> dict[str, Any]:
    started = utc_now()
    fixture_id = str(row["id"])
    destructive = bool(row.get("destructive", False))
    missing = [
        str(requirement)
        for requirement in row.get("requires", [])
        if not requirement_is_available(str(requirement), states)
    ]
    if missing and fixture_id not in EXTERNAL_BLOCKED_FIXTURES:
        return blocked_result(row, f"REQUIRED_MECHANISM_UNAVAILABLE:{','.join(missing)}")
    if destructive and not destructive_allowed:
        return blocked_result(row, destructive_reason or "DESTRUCTIVE_GATE_CLOSED")
    if handler is None:
        return blocked_result(row, backend_error or "M4_FIXTURE_BACKEND_UNAVAILABLE")
    try:
        raw = call_backend(handler, fixture_id, context)
    except Exception as exc:
        raw = {
            "status": "FAIL",
            "reason": f"BACKEND_EXCEPTION:{type(exc).__name__}",
        }
    if not isinstance(raw, dict):
        raw = {
            "status": "FAIL",
            "reason": f"INVALID_BACKEND_RESULT:{type(raw).__name__}",
        }
    status = str(raw.get("status", "")).upper()
    if status not in VALID_STATUSES:
        status = "FAIL"
        raw["reason"] = "BACKEND_RESULT_MISSING_VALID_STATUS"
    if status == "SKIP_NOT_APPLICABLE":
        status = "FAIL"
        raw["reason"] = "REQUIRED_FIXTURE_CANNOT_BE_SKIPPED"

    raw_evidence: list[dict[str, str]] = []
    evidence_class = str(raw.get("evidence_class", "E0_DECLARATION")).upper()
    executed = raw.get("executed") is True
    claim_class = raw.get("claim_class")
    failure_domain_claim = raw.get("failure_domain_claim")
    if status in POSITIVE_STATUSES:
        positive_checks = (
            raw.get("fixture_id") == fixture_id,
            raw.get("lineage_id") == context["lineage_id"],
            raw.get("run_id") == context["run_id"],
            raw.get("target_marker_sha256")
            == context["target_marker"].get("sha256"),
            executed,
            evidence_class in VALID_EVIDENCE_CLASSES
            - {"E0_DECLARATION", "E1_STATIC_INSPECTION"},
            execution_environment_ok,
        )
        if not all(positive_checks):
            status = "FAIL"
            raw["reason"] = (
                execution_environment_reason
                if not execution_environment_ok
                else "POSITIVE_BACKEND_RESULT_BINDING_INVALID"
            )
        else:
            raw_evidence, evidence_error = validate_backend_evidence(
                raw.get("evidence"),
                evidence_dir=evidence_dir,
            )
            if evidence_error:
                status = "FAIL"
                raw["reason"] = evidence_error
        if status in POSITIVE_STATUSES:
            if claim_class is not None and claim_class not in VALID_CLAIM_CLASSES:
                status = "FAIL"
                raw["reason"] = "BACKEND_CLAIM_CLASS_INVALID"
            elif (
                failure_domain_claim is not None
                and failure_domain_claim not in VALID_FAILURE_DOMAIN_CLAIMS
            ):
                status = "FAIL"
                raw["reason"] = "BACKEND_FAILURE_DOMAIN_CLAIM_INVALID"
            elif (
                evidence_class == "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
                and failure_domain_claim
                != "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST"
            ):
                status = "FAIL"
                raw["reason"] = "E4_REQUIRES_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
            elif (
                failure_domain_claim == "REMOTE_WITNESS_SAME_PHYSICAL_HOST"
                and evidence_class != "E2_SYNTHETIC_EXECUTION"
            ):
                status = "FAIL"
                raw["reason"] = "SAME_HOST_REMOTE_CLAIM_REQUIRES_E2"
    if destructive and status in POSITIVE_STATUSES:
        if raw.get("target_scope") not in ALLOWED_DESTRUCTIVE_TARGETS:
            status = "FAIL"
            raw["reason"] = "DESTRUCTIVE_PASS_MISSING_KATY_TARGET_BINDING"
    if status == "BLOCKED":
        if not isinstance(raw.get("reason"), str) or not raw["reason"].strip():
            status = "FAIL"
            raw["reason"] = "BLOCKED_BACKEND_RESULT_REQUIRES_REASON"
        executed = False
        evidence_class = "E0_DECLARATION"
    if status == "FAIL" and not isinstance(raw.get("reason"), str):
        raw["reason"] = "BACKEND_REPORTED_FAILURE"
    raw_record = {
        "fixture_id": fixture_id,
        "lineage_id": context["lineage_id"],
        "run_id": context["run_id"],
        "catalog_destructive": destructive,
        "runner_scope": context["execution_scope"],
        "backend_result": raw,
    }
    evidence = [
        *raw_evidence,
        persist_backend_evidence(evidence_dir, fixture_id, raw_record),
    ]
    result = {
        "id": fixture_id,
        "status": status,
        "destructive": destructive,
        "executed": executed,
        "evidence_class": evidence_class,
        "started_at": started,
        "finished_at": utc_now(),
        "reason": raw.get("reason"),
        "evidence": evidence,
    }
    if claim_class in VALID_CLAIM_CLASSES:
        result["claim_class"] = claim_class
    if failure_domain_claim in VALID_FAILURE_DOMAIN_CLAIMS:
        result["failure_domain_claim"] = failure_domain_claim
    if isinstance(raw.get("block_class"), str):
        result["block_class"] = raw["block_class"]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--catalog",
        type=Path,
        default=ROOT / "registry/m4_fixture_catalog.yaml",
    )
    parser.add_argument(
        "--scope",
        choices=("static", "katy-guest", "katy-vm-controller"),
        default="static",
    )
    parser.add_argument("--allow-destructive", action="store_true")
    parser.add_argument("--katy-target-marker", type=Path)
    parser.add_argument(
        "--guest-runtime-evidence",
        type=Path,
        help=(
            "Required for controller execution; SHA-256 must be pinned in the "
            "Katy target marker."
        ),
    )
    parser.add_argument("--capabilities", type=Path)
    parser.add_argument("--backend-config", type=Path)
    parser.add_argument(
        "--backend-module", default="tapsec.m4.fixtures"
    )
    parser.add_argument("--batch", action="append", default=[])
    parser.add_argument("--fixture", action="append", default=[])
    parser.add_argument(
        "--evidence-dir", type=Path, default=ROOT / "evidence/m4-fixtures"
    )
    parser.add_argument(
        "--output", type=Path, default=ROOT / "evidence/m4_fixture_results.json"
    )
    parser.add_argument("--run-id")
    args = parser.parse_args()

    started = utc_now()
    run_id = args.run_id or f"M4-FIXTURES-{started}"
    try:
        catalog = load_catalog(args.catalog)
        capabilities = load_json_object(args.capabilities)
        backend_config = load_json_object(args.backend_config)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
        print(json.dumps({"status": "FAIL", "reason": f"{type(exc).__name__}:{exc}"}))
        return 2
    states = capability_states(capabilities)
    marker_ok, marker, marker_reason = validate_target_marker(args.katy_target_marker)
    controller_runtime_ok = False
    controller_runtime: dict[str, Any] = {}
    controller_runtime_reason = "NOT_REQUIRED_FOR_SCOPE"
    if args.scope == "katy-vm-controller":
        (
            controller_runtime_ok,
            controller_runtime,
            controller_runtime_reason,
        ) = validate_controller_runtime_evidence(args.guest_runtime_evidence, marker)
    execution_environment_ok, execution_environment_reason = (
        validate_execution_environment(
            scope=args.scope,
            marker_ok=marker_ok,
            marker=marker,
            controller_runtime_ok=controller_runtime_ok,
        )
    )
    destructive_allowed, destructive_reason = destructive_gate(
        allow_destructive=args.allow_destructive,
        scope=args.scope,
        marker_ok=marker_ok,
        marker=marker,
        controller_runtime_ok=controller_runtime_ok,
    )
    if args.allow_destructive and not destructive_allowed:
        destructive_reason = destructive_reason or marker_reason
    handler, backend_error = load_backend(args.backend_module)
    selected = set(args.fixture)
    unknown = selected - {str(row["id"]) for row in catalog}
    if unknown:
        print(json.dumps({"status": "FAIL", "reason": f"UNKNOWN_FIXTURES:{sorted(unknown)}"}))
        return 2

    context = {
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "execution_scope": args.scope,
        "destructive_target": "KATY_VM_ONLY",
        "destructive_allowed": destructive_allowed,
        "target_marker": {
            "verified": marker_ok,
            "node_id": marker.get("node_id"),
            "guest_disk_uuid": marker.get("guest_disk_uuid"),
            "topology": marker.get("topology"),
            "sha256": (
                sha256_file(args.katy_target_marker)
                if args.katy_target_marker and args.katy_target_marker.is_file()
                else None
            ),
        },
        "guest_runtime_evidence": {
            "verified": controller_runtime_ok,
            "reason": controller_runtime_reason,
            "sha256": (
                sha256_file(args.guest_runtime_evidence)
                if args.guest_runtime_evidence
                and args.guest_runtime_evidence.is_file()
                else None
            ),
            "virtualization": controller_runtime.get("virtualization"),
            "systemd_pid1": controller_runtime.get("systemd_pid1"),
        },
        "capabilities": states,
        "backend_config": backend_config,
        "evidence_dir": str(args.evidence_dir.resolve(strict=False)),
        "network_scanning_allowed": False,
        "external_publication_allowed": False,
    }
    for runtime_key in ("v032_runtime_evidence", "v031_runtime_evidence"):
        if isinstance(backend_config.get(runtime_key), dict):
            context[runtime_key] = backend_config[runtime_key]
    results: list[dict[str, Any]] = []
    selected_batches = set(args.batch)
    for row in catalog:
        if selected and row["id"] not in selected:
            continue
        if selected_batches and FIXTURE_BATCH.get(str(row["id"])) not in selected_batches:
            continue
        results.append(
            execute_fixture(
                row,
                handler=handler,
                backend_error=backend_error,
                states=states,
                destructive_allowed=destructive_allowed,
                destructive_reason=destructive_reason,
                execution_environment_ok=execution_environment_ok,
                execution_environment_reason=execution_environment_reason,
                context=context,
                evidence_dir=args.evidence_dir,
            )
        )

    counts = {
        status: sum(result["status"] == status for result in results)
        for status in VALID_STATUSES
    }
    overall_status = (
        "FAIL"
        if counts["FAIL"]
        else "BLOCKED"
        if counts["BLOCKED"] or counts["SKIP_NOT_APPLICABLE"]
        else "PASS"
    )
    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "started_at": started,
        "finished_at": utc_now(),
        "status": overall_status,
        "backend_available": handler is not None,
        "execution_scope": {
            "static": "STATIC_ONLY",
            "katy-guest": (
                "KATY_GUEST_DESTRUCTIVE"
                if destructive_allowed
                else "KATY_GUEST_NON_DESTRUCTIVE"
            ),
            "katy-vm-controller": (
                "KATY_VM_CONTROLLER_DESTRUCTIVE"
                if destructive_allowed
                else "KATY_VM_CONTROLLER_NON_DESTRUCTIVE"
            ),
        }[args.scope],
        "katy_guest_marker_verified": marker_ok,
        "target_marker_sha256": context["target_marker"]["sha256"],
        "guest_runtime_evidence_verified": (
            controller_runtime_ok if args.scope == "katy-vm-controller" else None
        ),
        "fixtures": results,
        "summary": {
            "total": len(results),
            "pass": counts["PASS"],
            "pass_fail_closed": counts["PASS_FAIL_CLOSED"],
            "fail": counts["FAIL"],
            "blocked": counts["BLOCKED"],
            "skip_not_applicable": counts["SKIP_NOT_APPLICABLE"],
        },
        "claim_boundary": {
            "blocked_is_pass": False,
            "backend_absence_is_pass": False,
            "destructive_host_execution_permitted": False,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": overall_status, **record["summary"]}))
    if overall_status == "FAIL":
        return 1
    if overall_status == "BLOCKED":
        return BLOCKED_EXIT_CODE
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    raise SystemExit(main())
