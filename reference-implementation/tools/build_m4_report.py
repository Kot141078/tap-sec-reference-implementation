#!/usr/bin/env python3
"""Build a conservative M4 gate report from explicit local evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
RELEASE_ID = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"
VERDICTS = {"PASS", "FAIL", "BLOCKED", "PASS_FAIL_CLOSED", "NOT_APPLICABLE"}
FIXTURE_STATUSES = {
    "PASS",
    "PASS_FAIL_CLOSED",
    "FAIL",
    "BLOCKED",
    "SKIP_NOT_APPLICABLE",
}
POSITIVE_FIXTURE_STATUSES = {"PASS", "PASS_FAIL_CLOSED"}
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
VALID_EXECUTION_SCOPES = {
    "STATIC_ONLY",
    "KATY_GUEST_NON_DESTRUCTIVE",
    "KATY_GUEST_DESTRUCTIVE",
    "KATY_VM_CONTROLLER_NON_DESTRUCTIVE",
    "KATY_VM_CONTROLLER_DESTRUCTIVE",
}
EXPECTED_GATE_IDS = tuple(f"M4-G{index:02d}" for index in range(15))
EXPECTED_FIXTURE_IDS = tuple(f"M4-FX-{index:02d}" for index in range(1, 43))
EXPECTED_G07_CLAIM_SEPARATION = (
    "SOFTWARE",
    "VTPM_EMULATED",
    "TPM_SEALED_CREDENTIAL",
    "TPM_NON_EXPORTABLE_SIGNING",
)
BLOCKED_EXIT_CODE = 3


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def valid_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def path_within_roots(path: Path, roots: list[Path]) -> bool:
    candidate = path.resolve(strict=False)
    for root in roots:
        try:
            candidate.relative_to(root.resolve(strict=False))
        except ValueError:
            continue
        return True
    return False


def load_registry(path: Path) -> list[dict[str, Any]]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    rows = payload.get("gates", []) if isinstance(payload, dict) else []
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("gate registry gates must be a list of objects")
    ids = [str(row.get("id")) for row in rows]
    if tuple(ids) != EXPECTED_GATE_IDS or len(ids) != len(set(ids)):
        raise ValueError(
            "gate registry must contain unique ordered M4-G00..M4-G14"
        )
    aggregate = payload.get("aggregate_verdicts", {}).get("M4_FULL_PASS", [])
    if tuple(aggregate) != EXPECTED_GATE_IDS:
        raise ValueError("M4_FULL_PASS must require every gate M4-G00..M4-G14")
    g07 = rows[7]
    if tuple(g07.get("claim_separation", ())) != EXPECTED_G07_CLAIM_SEPARATION:
        raise ValueError("M4-G07 controlling claim_separation must be preserved")
    return rows


def find_evidence_matches(name: str, roots: list[Path]) -> list[Path]:
    target = name.casefold()
    matches: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        direct = root / name
        if direct.is_file():
            matches.append(direct)
        for path in root.rglob("*"):
            if path.is_file() and path.name.casefold() == target:
                matches.append(path)
    return sorted(set(matches), key=lambda path: (len(path.parts), str(path)))


def find_evidence(name: str, roots: list[Path]) -> Path | None:
    matches = find_evidence_matches(name, roots)
    return matches[0] if len(matches) == 1 else None


def load_json(path: Path) -> dict[str, Any] | None:
    if path.suffix.casefold() != ".json":
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"status": "FAIL", "reason": "INVALID_JSON_EVIDENCE"}
    return payload if isinstance(payload, dict) else {
        "status": "FAIL",
        "reason": "JSON_EVIDENCE_NOT_OBJECT",
    }


def explicit_verdict(
    payload: dict[str, Any] | None,
    gate_id: str,
    *,
    expected_run_id: str | None = None,
) -> str | None:
    if payload is None:
        return None
    if payload.get("lineage_id") != LINEAGE_ID:
        return None
    if not expected_run_id or payload.get("run_id") != expected_run_id:
        return None
    rows = payload.get("gates")
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and row.get("id") == gate_id:
                value = str(row.get("verdict", "")).upper()
                return value if value in VERDICTS else None
    if payload.get("gate_id") == gate_id:
        value = str(payload.get("gate_verdict", payload.get("verdict", ""))).upper()
        return value if value in VERDICTS else None
    return None


def evaluate_gate(
    gate: dict[str, Any],
    roots: list[Path],
    *,
    expected_run_id: str | None = None,
) -> tuple[dict[str, Any], bool]:
    gate_id = str(gate["id"])
    evidence_names = [str(name) for name in gate.get("evidence", [])]
    found: list[Path] = []
    missing: list[str] = []
    observed_verdicts: list[str] = []
    invalid: list[str] = []
    bound_paths: set[Path] = set()
    non_json_paths: list[Path] = []
    controlling_claim_class: str | None = None
    controlling_failure_domain_claim: str | None = None
    for name in evidence_names:
        matches = find_evidence_matches(name, roots)
        if not matches:
            missing.append(name)
            continue
        if len(matches) != 1:
            found.extend(matches)
            invalid.append(f"DUPLICATE_EVIDENCE_BASENAME:{name}")
            continue
        path = matches[0]
        found.append(path)
        payload = load_json(path)
        if payload is None:
            non_json_paths.append(path.resolve(strict=False))
            continue
        if payload and payload.get("reason") in {
            "INVALID_JSON_EVIDENCE",
            "JSON_EVIDENCE_NOT_OBJECT",
        }:
            invalid.append(str(path))
            continue
        if payload.get("lineage_id") != LINEAGE_ID:
            invalid.append(f"LINEAGE_BINDING_MISMATCH:{path}")
            continue
        if not expected_run_id or payload.get("run_id") != expected_run_id:
            invalid.append(f"RUN_BINDING_MISMATCH:{path}")
            continue
        is_fixture_document = path.name.casefold() == "m4_fixture_results.json"
        verdict = explicit_verdict(
            payload,
            gate_id,
            expected_run_id=expected_run_id,
        )
        if verdict is None and not is_fixture_document:
            invalid.append(f"GATE_ID_OR_VERDICT_BINDING_MISSING:{path}")
            continue
        if gate_id == "M4-G07" and path.name.casefold() == "tpm_probe.json":
            claim_class = payload.get("claim_class")
            if claim_class not in {
                "SOFTWARE_KEY",
                "VTPM_EMULATED",
                "TPM_SEALED_CREDENTIAL",
                "TPM_NON_EXPORTABLE_SIGNING",
            }:
                invalid.append(f"G07_CLAIM_CLASS_MISSING_OR_INVALID:{path}")
                continue
            if verdict == "PASS":
                if claim_class != "TPM_NON_EXPORTABLE_SIGNING":
                    invalid.append(f"G07_PASS_WITHOUT_NON_EXPORTABLE_SIGNING:{path}")
                    continue
                controlling_claim_class = claim_class
        if (
            gate_id == "M4-G06"
            and path.name.casefold() == "failure_domain_evidence.json"
        ):
            failure_domain_claim = payload.get("failure_domain_claim")
            if failure_domain_claim not in VALID_FAILURE_DOMAIN_CLAIMS:
                invalid.append(f"G06_FAILURE_DOMAIN_CLAIM_MISSING_OR_INVALID:{path}")
                continue
            if verdict == "PASS":
                if (
                    failure_domain_claim
                    != "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST"
                    or payload.get("evidence_class")
                    != "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
                ):
                    invalid.append(f"G06_PASS_WITHOUT_DISTINCT_E4_EVIDENCE:{path}")
                    continue
                controlling_failure_domain_claim = failure_domain_claim
        if verdict:
            observed_verdicts.append(verdict)
        refs = payload.get("evidence", [])
        if refs is None:
            refs = []
        if not isinstance(refs, list):
            invalid.append(f"EVIDENCE_REFS_NOT_LIST:{path}")
            continue
        for ref in refs:
            if not isinstance(ref, dict):
                invalid.append(f"EVIDENCE_REF_NOT_OBJECT:{path}")
                continue
            raw_path = ref.get("path")
            expected_hash = ref.get("sha256")
            if not isinstance(raw_path, str) or not valid_sha256(expected_hash):
                invalid.append(f"EVIDENCE_REF_INVALID:{path}")
                continue
            referenced = Path(raw_path)
            if not referenced.is_absolute():
                referenced = path.parent / referenced
            referenced = referenced.resolve(strict=False)
            if not path_within_roots(referenced, roots):
                invalid.append(f"EVIDENCE_REF_OUTSIDE_ROOT:{referenced}")
                continue
            if not referenced.is_file():
                invalid.append(f"EVIDENCE_REF_MISSING:{referenced}")
                continue
            if sha256_file(referenced) != expected_hash:
                invalid.append(f"EVIDENCE_REF_SHA256_MISMATCH:{referenced}")
                continue
            bound_paths.add(referenced)

    for path in non_json_paths:
        if path not in bound_paths:
            invalid.append(f"NON_JSON_EVIDENCE_NOT_HASH_BOUND:{path}")

    missing_or_invalid = bool(missing or invalid)
    if "FAIL" in observed_verdicts or invalid:
        verdict = "FAIL"
        reason = (
            f"INVALID_OR_FAILED_EVIDENCE:{','.join(invalid)}"
            if invalid
            else "EXPLICIT_FAILURE_IN_REQUIRED_EVIDENCE"
        )
    elif missing:
        verdict = "BLOCKED"
        reason = f"REQUIRED_EVIDENCE_MISSING:{','.join(missing)}"
    elif "BLOCKED" in observed_verdicts:
        verdict = "BLOCKED"
        reason = "REQUIRED_MECHANISM_OR_EVIDENCE_EXPLICITLY_BLOCKED"
    elif observed_verdicts and all(value == "PASS" for value in observed_verdicts):
        verdict = "PASS"
        reason = None
    elif observed_verdicts and all(
        value in {"PASS", "PASS_FAIL_CLOSED"} for value in observed_verdicts
    ):
        verdict = "PASS_FAIL_CLOSED"
        reason = "FAIL_CLOSED_BEHAVIOR_DEMONSTRATED_WITHOUT_FULL_POSITIVE_GATE"
    elif observed_verdicts and all(
        value in {"PASS", "NOT_APPLICABLE"} for value in observed_verdicts
    ):
        verdict = "NOT_APPLICABLE"
        reason = "GATE_HAS_EXPLICIT_NOT_APPLICABLE_EVIDENCE"
    else:
        verdict = "BLOCKED"
        reason = "EVIDENCE_PRESENT_WITHOUT_EXPLICIT_GATE_VERDICT"
        missing_or_invalid = True

    result = {
        "id": gate_id,
        "verdict": verdict,
        "reason": reason,
        "evidence": [
            {"path": str(path), "sha256": sha256_file(path)}
            for path in found
            if path.is_file()
        ],
    }
    if verdict == "PASS" and controlling_claim_class:
        result["claim_class"] = controlling_claim_class
    if verdict == "PASS" and controlling_failure_domain_claim:
        result["failure_domain_claim"] = controlling_failure_domain_claim
        result["evidence_class"] = "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
    return result, missing_or_invalid


def load_fixture_catalog(path: Path) -> dict[str, dict[str, Any]]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    rows = payload.get("fixtures", []) if isinstance(payload, dict) else []
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("fixture catalog must contain object rows")
    ids = tuple(str(row.get("id")) for row in rows)
    if ids != EXPECTED_FIXTURE_IDS or len(ids) != len(set(ids)):
        raise ValueError("fixture catalog must contain unique ordered M4-FX-01..42")
    return {str(row["id"]): row for row in rows}


def default_fixtures(
    reason: str,
    fixture_catalog: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    return [
        {
            "id": fixture_id,
            "status": "BLOCKED",
            "destructive": bool(
                (fixture_catalog or {}).get(fixture_id, {}).get("destructive", False)
            ),
            "executed": False,
            "evidence_class": "E0_DECLARATION",
            "evidence": [],
            "notes": reason,
        }
        for fixture_id in EXPECTED_FIXTURE_IDS
    ]


def validate_fixture_evidence(
    items: Any,
    *,
    document_path: Path,
    allowed_roots: list[Path],
) -> tuple[list[dict[str, str]], list[str]]:
    if not isinstance(items, list):
        return [], ["FIXTURE_EVIDENCE_NOT_LIST"]
    validated: list[dict[str, str]] = []
    errors: list[str] = []
    seen: set[Path] = set()
    for item in items:
        if not isinstance(item, dict):
            errors.append("FIXTURE_EVIDENCE_ITEM_NOT_OBJECT")
            continue
        raw_path = item.get("path")
        expected_hash = item.get("sha256")
        if not isinstance(raw_path, str) or not valid_sha256(expected_hash):
            errors.append("FIXTURE_EVIDENCE_REFERENCE_INVALID")
            continue
        evidence_path = Path(raw_path)
        if not evidence_path.is_absolute():
            evidence_path = document_path.parent / evidence_path
        evidence_path = evidence_path.resolve(strict=False)
        if not path_within_roots(evidence_path, allowed_roots):
            errors.append(f"FIXTURE_EVIDENCE_OUTSIDE_ROOT:{evidence_path}")
            continue
        if not evidence_path.is_file():
            errors.append(f"FIXTURE_EVIDENCE_MISSING:{evidence_path}")
            continue
        if evidence_path in seen:
            errors.append(f"FIXTURE_EVIDENCE_DUPLICATE:{evidence_path}")
            continue
        if sha256_file(evidence_path) != expected_hash:
            errors.append(f"FIXTURE_EVIDENCE_SHA256_MISMATCH:{evidence_path}")
            continue
        seen.add(evidence_path)
        validated.append({"path": str(evidence_path), "sha256": expected_hash})
    return validated, errors


def load_fixture_document(
    path: Path | None,
    *,
    allowed_roots: list[Path],
    fixture_catalog: dict[str, dict[str, Any]],
    expected_run_id: str | None = None,
) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    if path is None or not path.is_file():
        return (
            default_fixtures("M4_FIXTURE_RESULTS_MISSING", fixture_catalog),
            expected_run_id,
            ["M4_FIXTURE_RESULTS_MISSING"],
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return (
            default_fixtures("M4_FIXTURE_RESULTS_INVALID", fixture_catalog),
            expected_run_id,
            ["M4_FIXTURE_RESULTS_INVALID"],
        )
    if not isinstance(payload, dict):
        return (
            default_fixtures("M4_FIXTURE_RESULTS_NOT_OBJECT", fixture_catalog),
            expected_run_id,
            ["M4_FIXTURE_RESULTS_NOT_OBJECT"],
        )
    errors: list[str] = []
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        errors.append("FIXTURE_RUN_ID_MISSING")
        run_id = expected_run_id
    if expected_run_id and run_id != expected_run_id:
        errors.append("FIXTURE_RUN_ID_MISMATCH")
    if payload.get("lineage_id") != LINEAGE_ID:
        errors.append("FIXTURE_LINEAGE_ID_MISMATCH")
    if payload.get("schema_version") != 1:
        errors.append("FIXTURE_SCHEMA_VERSION_INVALID")
    if not isinstance(payload.get("backend_available"), bool):
        errors.append("FIXTURE_BACKEND_AVAILABILITY_INVALID")
    execution_scope = payload.get("execution_scope")
    if execution_scope not in VALID_EXECUTION_SCOPES:
        errors.append("FIXTURE_EXECUTION_SCOPE_INVALID")
    rows = payload.get("fixtures", [])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        errors.append("FIXTURE_ROWS_NOT_OBJECT_LIST")
        rows = []
    ids = tuple(str(row.get("id")) for row in rows)
    if ids != EXPECTED_FIXTURE_IDS or len(ids) != len(set(ids)):
        errors.append("FIXTURE_IDS_NOT_EXACT_UNIQUE_ORDERED_42")

    normalized: list[dict[str, Any]] = []
    for expected_id, row in zip(EXPECTED_FIXTURE_IDS, rows, strict=False):
        fixture_id = str(row.get("id", ""))
        if fixture_id != expected_id:
            continue
        status = str(row.get("status", "BLOCKED")).upper()
        if status not in FIXTURE_STATUSES:
            errors.append(f"{fixture_id}:FIXTURE_STATUS_INVALID")
            status = "FAIL"
        destructive = row.get("destructive")
        expected_destructive = bool(fixture_catalog[fixture_id].get("destructive"))
        if destructive is not expected_destructive:
            errors.append(f"{fixture_id}:DESTRUCTIVE_FLAG_MISMATCH")
        executed = row.get("executed") is True
        evidence_class = str(row.get("evidence_class", ""))
        if evidence_class not in VALID_EVIDENCE_CLASSES:
            errors.append(f"{fixture_id}:EVIDENCE_CLASS_INVALID")
            evidence_class = "E0_DECLARATION"
        evidence, evidence_errors = validate_fixture_evidence(
            row.get("evidence", []),
            document_path=path,
            allowed_roots=allowed_roots,
        )
        errors.extend(f"{fixture_id}:{error}" for error in evidence_errors)
        reason = row.get("reason", row.get("notes"))
        if status in POSITIVE_FIXTURE_STATUSES:
            if not executed:
                errors.append(f"{fixture_id}:POSITIVE_FIXTURE_NOT_EXECUTED")
            if evidence_class in {"E0_DECLARATION", "E1_STATIC_INSPECTION"}:
                errors.append(f"{fixture_id}:POSITIVE_FIXTURE_EVIDENCE_CLASS_TOO_LOW")
            if not evidence:
                errors.append(f"{fixture_id}:POSITIVE_FIXTURE_EVIDENCE_MISSING")
        elif status == "FAIL":
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"{fixture_id}:FAILED_FIXTURE_REASON_MISSING")
            if not evidence:
                errors.append(f"{fixture_id}:FAILED_FIXTURE_EVIDENCE_MISSING")
        elif status == "BLOCKED":
            if executed:
                errors.append(f"{fixture_id}:BLOCKED_FIXTURE_MARKED_EXECUTED")
            if evidence_class != "E0_DECLARATION":
                errors.append(f"{fixture_id}:BLOCKED_FIXTURE_EVIDENCE_CLASS_INVALID")
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"{fixture_id}:BLOCKED_FIXTURE_REASON_MISSING")
        elif status == "SKIP_NOT_APPLICABLE":
            errors.append(f"{fixture_id}:REQUIRED_FIXTURE_CANNOT_BE_SKIPPED")
        claim_class = row.get("claim_class")
        failure_domain_claim = row.get("failure_domain_claim")
        if claim_class is not None and claim_class not in VALID_CLAIM_CLASSES:
            errors.append(f"{fixture_id}:CLAIM_CLASS_INVALID")
        if (
            failure_domain_claim is not None
            and failure_domain_claim not in VALID_FAILURE_DOMAIN_CLAIMS
        ):
            errors.append(f"{fixture_id}:FAILURE_DOMAIN_CLAIM_INVALID")
        if (
            evidence_class == "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
            and failure_domain_claim
            != "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST"
        ):
            errors.append(f"{fixture_id}:E4_REQUIRES_DISTINCT_PHYSICAL_HOST")
        if (
            failure_domain_claim == "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST"
            and evidence_class != "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"
        ):
            errors.append(f"{fixture_id}:DISTINCT_PHYSICAL_HOST_REQUIRES_E4")
        if (
            failure_domain_claim == "REMOTE_WITNESS_SAME_PHYSICAL_HOST"
            and evidence_class != "E2_SYNTHETIC_EXECUTION"
        ):
            errors.append(f"{fixture_id}:SAME_PHYSICAL_HOST_REQUIRES_E2")
        if (
            failure_domain_claim == "REMOTE_WITNESS_FAILURE_DOMAIN_UNRESOLVED"
            and (
                status != "BLOCKED"
                or executed
                or evidence_class != "E0_DECLARATION"
            )
        ):
            errors.append(f"{fixture_id}:UNRESOLVED_FAILURE_DOMAIN_MUST_BLOCK")
        normalized_row: dict[str, Any] = {
            "id": fixture_id,
            "status": status,
            "destructive": expected_destructive,
            "executed": executed,
            "evidence_class": evidence_class,
            "evidence": evidence,
            "notes": reason,
        }
        if claim_class in VALID_CLAIM_CLASSES:
            normalized_row["claim_class"] = claim_class
        if failure_domain_claim in VALID_FAILURE_DOMAIN_CLAIMS:
            normalized_row["failure_domain_claim"] = failure_domain_claim
        normalized.append(normalized_row)

    expected_counts = {
        "total": 42,
        "pass": sum(row["status"] == "PASS" for row in normalized),
        "pass_fail_closed": sum(
            row["status"] == "PASS_FAIL_CLOSED" for row in normalized
        ),
        "fail": sum(row["status"] == "FAIL" for row in normalized),
        "blocked": sum(row["status"] == "BLOCKED" for row in normalized),
        "skip_not_applicable": sum(
            row["status"] == "SKIP_NOT_APPLICABLE" for row in normalized
        ),
    }
    if payload.get("summary") != expected_counts:
        errors.append("FIXTURE_SUMMARY_MISMATCH")
    expected_status = (
        "FAIL"
        if expected_counts["fail"]
        else "BLOCKED"
        if expected_counts["blocked"] or expected_counts["skip_not_applicable"]
        else "PASS"
    )
    if payload.get("status") != expected_status:
        errors.append("FIXTURE_TOP_LEVEL_STATUS_MISMATCH")
    if expected_counts["pass"] or expected_counts["pass_fail_closed"]:
        if payload.get("backend_available") is not True:
            errors.append("POSITIVE_FIXTURES_WITHOUT_BACKEND")
        if payload.get("katy_guest_marker_verified") is not True:
            errors.append("POSITIVE_FIXTURES_WITHOUT_VERIFIED_KATY_MARKER")
        if not valid_sha256(payload.get("target_marker_sha256")):
            errors.append("POSITIVE_FIXTURES_WITHOUT_HASHED_KATY_MARKER")
        if execution_scope in {
            "KATY_VM_CONTROLLER_NON_DESTRUCTIVE",
            "KATY_VM_CONTROLLER_DESTRUCTIVE",
        } and payload.get("guest_runtime_evidence_verified") is not True:
            errors.append("CONTROLLER_FIXTURES_WITHOUT_GUEST_RUNTIME_EVIDENCE")
    if any(
        row["destructive"] and row["status"] in POSITIVE_FIXTURE_STATUSES
        for row in normalized
    ) and execution_scope not in {
        "KATY_GUEST_DESTRUCTIVE",
        "KATY_VM_CONTROLLER_DESTRUCTIVE",
    }:
        errors.append("DESTRUCTIVE_FIXTURE_POSITIVE_OUTSIDE_KATY_VM_SCOPE")
    claim_boundary = payload.get("claim_boundary")
    if not isinstance(claim_boundary, dict) or any(
        claim_boundary.get(key) is not False
        for key in (
            "blocked_is_pass",
            "backend_absence_is_pass",
            "destructive_host_execution_permitted",
        )
    ):
        errors.append("FIXTURE_CLAIM_BOUNDARY_INVALID")

    if errors:
        return (
            default_fixtures(
                "M4_FIXTURE_RESULTS_FAILED_VALIDATION:" + ";".join(errors),
                fixture_catalog,
            ),
            run_id if isinstance(run_id, str) else expected_run_id,
            errors,
        )
    return normalized, run_id, []


def load_fixtures(path: Path | None) -> list[dict[str, Any]]:
    """Compatibility wrapper used by callers that do not supply run context."""

    fixture_catalog = load_fixture_catalog(
        ROOT / "registry/m4_fixture_catalog.yaml"
    )
    roots = [path.parent] if path is not None else [ROOT / "evidence"]
    rows, _, _ = load_fixture_document(
        path,
        allowed_roots=roots,
        fixture_catalog=fixture_catalog,
    )
    return rows


def artifact_rows(paths: list[Path]) -> list[dict[str, str]]:
    rows = []
    for path in sorted(set(paths), key=str):
        if path.is_file():
            rows.append({"path": str(path), "sha256": sha256_file(path)})
    return rows


def overall_verdict(
    gates: list[dict[str, Any]], fixtures: list[dict[str, Any]], incomplete: bool
) -> str:
    if any(row["verdict"] == "FAIL" for row in gates):
        return "FAIL"
    if any(row["status"] == "FAIL" for row in fixtures):
        return "FAIL"
    if incomplete:
        return "INCOMPLETE"
    gates_full = (
        tuple(row["id"] for row in gates) == EXPECTED_GATE_IDS
        and all(row["verdict"] == "PASS" for row in gates)
    )
    fixtures_full = (
        tuple(row["id"] for row in fixtures) == EXPECTED_FIXTURE_IDS
        and all(row["status"] in POSITIVE_FIXTURE_STATUSES for row in fixtures)
    )
    if gates_full and fixtures_full:
        return "M4_FULL_PASS"
    return "M4_PARTIAL_PASS_WITH_BLOCKED_GATES"


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Katy M4 gate status",
        "",
        f"- Overall verdict: `{report['overall_verdict']}`",
        f"- Lineage: `{report['lineage_id']}`",
        "- Normative status: `NOT_NORMATIVE`",
        "- Production status: `NOT_PRODUCTION_READY`",
        "",
        "| Gate | Verdict | Reason |",
        "|---|---|---|",
    ]
    for gate in report["gates"]:
        lines.append(
            f"| {gate['id']} | {gate['verdict']} | {gate.get('reason') or ''} |"
        )
    counts = {
        status: sum(row["status"] == status for row in report["fixtures"])
        for status in (
            "PASS",
            "PASS_FAIL_CLOSED",
            "FAIL",
            "BLOCKED",
            "SKIP_NOT_APPLICABLE",
        )
    }
    lines.extend(
        [
            "",
            "## Fixtures",
            "",
            f"PASS={counts['PASS']}, "
            f"PASS_FAIL_CLOSED={counts['PASS_FAIL_CLOSED']}, "
            f"FAIL={counts['FAIL']}, "
            f"BLOCKED={counts['BLOCKED']}, "
            f"SKIP_NOT_APPLICABLE={counts['SKIP_NOT_APPLICABLE']}.",
            "",
            "Blocked mechanisms are not counted as passed.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--gate-registry",
        type=Path,
        default=ROOT / "registry/m4_acceptance_gates.yaml",
    )
    parser.add_argument(
        "--fixture-catalog",
        type=Path,
        default=ROOT / "registry/m4_fixture_catalog.yaml",
    )
    parser.add_argument(
        "--evidence-root",
        type=Path,
        action="append",
        default=[],
        help="May be repeated. No evidence is fetched from a network.",
    )
    parser.add_argument("--fixture-results", type=Path)
    parser.add_argument("--run-id", default=None)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "evidence/M4_RUN_REPORT.json"
    )
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()

    roots = [
        path.resolve(strict=False)
        for path in (args.evidence_root or [ROOT / "evidence"])
    ]
    try:
        gate_defs = load_registry(args.gate_registry)
        fixture_catalog = load_fixture_catalog(args.fixture_catalog)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(json.dumps({"status": "FAIL", "reason": f"{type(exc).__name__}:{exc}"}))
        return 2

    fixture_path = args.fixture_results
    if fixture_path is None:
        fixture_matches = find_evidence_matches("m4_fixture_results.json", roots)
        fixture_path = fixture_matches[0] if len(fixture_matches) == 1 else None
    fixture_allowed_roots = list(roots)
    if fixture_path is not None:
        fixture_allowed_roots.append(fixture_path.parent.resolve(strict=False))
    fixtures, fixture_run_id, fixture_errors = load_fixture_document(
        fixture_path,
        allowed_roots=fixture_allowed_roots,
        fixture_catalog=fixture_catalog,
        expected_run_id=args.run_id,
    )
    started = utc_now()
    run_id = args.run_id or fixture_run_id or f"M4-REPORT-{started}"

    gates: list[dict[str, Any]] = []
    incomplete = bool(fixture_errors)
    for gate in gate_defs:
        row, row_incomplete = evaluate_gate(
            gate,
            roots,
            expected_run_id=run_id,
        )
        gates.append(row)
        # BLOCKED is an aggregate partial result only for gates whose
        # controlling definition explicitly allows an unavailable external
        # mechanism. A blocked local/non-blockable gate leaves the milestone
        # incomplete even when the blocker is honestly documented.
        nonblockable_gate_blocked = (
            row["verdict"] == "BLOCKED"
            and gate.get("block_if_unavailable") is not True
        )
        incomplete = (
            incomplete or row_incomplete or nonblockable_gate_blocked
        )

    if fixture_path is None:
        incomplete = True
    used_paths = [
        Path(item["path"])
        for gate in gates
        for item in gate["evidence"]
        if Path(item["path"]).is_file()
    ]
    used_paths.extend(
        Path(item["path"])
        for fixture in fixtures
        for item in fixture["evidence"]
        if Path(item["path"]).is_file()
    )
    if fixture_path and fixture_path.is_file():
        used_paths.append(fixture_path)
    verdict = overall_verdict(gates, fixtures, incomplete)
    gate_map = {row["id"]: row["verdict"] for row in gates}
    report = {
        "release_id": RELEASE_ID,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "started_at": started,
        "finished_at": utc_now(),
        "overall_verdict": verdict,
        "gates": gates,
        "fixtures": fixtures,
        "claim_boundary": {
            "production_ready": False,
            "normative": False,
            "hostile_root_resistance": False,
            "physical_hardware_root": gate_map.get("M4-G07") == "PASS",
            "remote_physical_witness": gate_map.get("M4-G06") == "PASS",
            "direct_energy_joules": gate_map.get("M4-G13") == "PASS",
            "actual_tlc": gate_map.get("M4-G12") == "PASS",
            "blocked_is_pass": False,
            "service_availability_implies_continuity": False,
        },
        "artifacts": artifact_rows(used_paths),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps({"overall_verdict": verdict, "report": str(args.output)}))
    if verdict == "FAIL":
        return 1
    if verdict != "M4_FULL_PASS":
        return BLOCKED_EXIT_CODE
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
