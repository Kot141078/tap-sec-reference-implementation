from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_PDFS = {
    "TAP_SEC_M4_v0_3_2_ACADEMIC_TECHNICAL_REPORT.pdf": "d6fe00180f63d5abac843d140b5ed6d54690370e67397f05af67cbacffc56736",
    "TAP_SEC_M4_v0_3_2_EXECUTIVE_SUMMARY.pdf": "04e5ffe527fd34d80c1e68555de5a19d7c578dfc1828b12756c4ccabb6107557",
    "TAP_SEC_M4_v0_3_2_LICENSE_CITATION_AND_REUSE_GUIDE.pdf": "ab12b78aed189831fc4faff1734f388c71bd24662bed42693e18ab9715c58f6b",
    "TAP_SEC_M4_v0_3_2_PUBLICATION_READINESS_REVIEW.pdf": "d029edcfd8041ce763197f7d0eeeced5f995b211f9f79b1cef36688e1e1888db",
    "TAP_SEC_M4_v0_3_2_VALIDATION_AND_EVIDENCE_REPORT.pdf": "7b9753905168eaf5de5306cf42d9f39d6b487769aab2d8009a4664b4ff3eca80",
}
SOFTWARE = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip"
SOFTWARE_SHA = "6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942"
REQUIRED = [
    "README.md",
    "CITATION.cff",
    ".zenodo.json",
    "codemeta.json",
    "ro-crate-metadata.json",
    "LICENSE_MAPPING.json",
    "PUBLICATION_LICENSE_DECLARATION_M4_v0_3_2.md",
    "PUBLICATION_STATUS.json",
    "release-artifacts/" + SOFTWARE,
]
TEXT_SUFFIXES = {".md", ".json", ".yaml", ".yml", ".cff", ".txt", ".xml", ".bib", ".ris", ".html", ".csv"}

# A path-like _codex_runs occurrence is allowed in public data only in this exact
# synthetic placeholder file, under this exact immutable hash and exact line.
SANITIZED_PLACEHOLDER = {
    "path": "reference-implementation/docs/history/m4-v0.1/reports/NON_INTERFERENCE_PLAN.md",
    "sha256": "cf08a26b462d76a666e5685dffdeba808f20a67bacd4a0e9556ac39e4bb0ec95",
    "exact": "`/PUBLIC_SAFE_LOCAL_PATH/Загрузки/_codex_runs/katy_m4_20260725_162031`",
    "pathlike_count": 1,
}

# This exact document names marker vocabulary but does not contain a concrete
# path-like _codex_runs/ value. Its hash/context are still verified explicitly.
POLICY_VOCABULARY = {
    "path": "reference-implementation/docs/G14_PUBLIC_EVIDENCE_PROJECTION_AND_HOST_PATH_REPAIR_v0_3_2_13.md",
    "sha256": "aa6c72e89df3774a40a56012854f99d8fafe5d25b5d25e7c24299b49cfb009d5",
    "exact": "- `_codex_runs`, `STEAM_2TB`, Windows user/workspace paths and `file://` URIs;",
}

CONCRETE_PATH_PATTERNS = [
    ("windows_user_profile", re.compile(r"(?i)(?:^|[^A-Za-z0-9])(?:[A-Z]:[\\/])Users[\\/][^\\/\r\n`\"']+[\\/]")),
    ("posix_home_or_media", re.compile(r"(?i)/(?:home|media)/[A-Za-z0-9._-]+/")),
    ("file_uri_private_root", re.compile(r"(?i)file://(?:/[A-Z]:[\\/]|/(?:home|media)/[A-Za-z0-9._-]+/)")),
]
PATHLIKE_CODEX_RUNS = re.compile(r"_codex_runs[\\/]", re.I)
PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|BEGIN PRIVATE KEY", re.I)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def locate_reference_root() -> Path | None:
    base = ROOT / "reference-implementation"
    if (base / "PACKAGE_MANIFEST.json").is_file():
        return base
    candidates = [child for child in base.iterdir() if child.is_dir() and (child / "PACKAGE_MANIFEST.json").is_file()] if base.is_dir() else []
    return candidates[0] if len(candidates) == 1 else None


def validate_reference_manifest(ref: Path, errors: list[str]) -> None:
    manifest_path = ref / "PACKAGE_MANIFEST.json"
    sums_path = ref / "SHA256SUMS.txt"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"reference_manifest_parse:{exc}")
        return
    records = manifest.get("files") or []
    if manifest.get("file_count") != len(records):
        errors.append("reference_manifest_count")
    for record in records:
        rel = str(record.get("path") or "")
        path = ref / rel
        if not path.is_file():
            errors.append("reference_missing:" + rel)
            continue
        if path.stat().st_size != int(record["bytes"]) if "bytes" in record else -1:
            errors.append("reference_size:" + rel)
        if sha256(path) != str(record.get("sha256") or "").lower():
            errors.append("reference_hash:" + rel)
    try:
        sum_records = []
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            sum_records.append((digest.lower(), rel))
        for digest, rel in sum_records:
            path = ref / rel
            if not path.is_file() or sha256(path) != digest:
                errors.append("reference_sum:" + rel)
    except Exception as exc:
        errors.append(f"reference_sums_parse:{exc}")


def validate_exact_context(spec: dict[str, object], errors: list[str]) -> None:
    path = ROOT / str(spec["path"])
    rel = str(spec["path"])
    if not path.is_file():
        errors.append("context_missing:" + rel)
        return
    if sha256(path) != str(spec["sha256"]):
        errors.append("context_hash:" + rel)
        return
    text = path.read_text(encoding="utf-8")
    if str(spec["exact"]) not in text:
        errors.append("context_text:" + rel)
    expected_count = spec.get("pathlike_count")
    if expected_count is not None and len(PATHLIKE_CODEX_RUNS.findall(text)) != int(expected_count):
        errors.append("context_marker_count:" + rel)


def validate_public_text_paths(errors: list[str]) -> dict[str, object]:
    findings: list[dict[str, str]] = []
    allowed_pathlike_seen = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if PRIVATE_KEY_PATTERN.search(text):
            findings.append({"path": rel, "class": "private_key_marker"})
            errors.append("private_key_marker:" + rel)
        for name, pattern in CONCRETE_PATH_PATTERNS:
            if pattern.search(text):
                findings.append({"path": rel, "class": name})
                errors.append("concrete_private_path:" + rel + ":" + name)
        pathlike_count = len(PATHLIKE_CODEX_RUNS.findall(text))
        if pathlike_count:
            if rel == SANITIZED_PLACEHOLDER["path"]:
                if sha256(path) != SANITIZED_PLACEHOLDER["sha256"]:
                    errors.append("sanitized_placeholder_hash:" + rel)
                elif SANITIZED_PLACEHOLDER["exact"] not in text:
                    errors.append("sanitized_placeholder_text:" + rel)
                elif pathlike_count != SANITIZED_PLACEHOLDER["pathlike_count"]:
                    errors.append("sanitized_placeholder_count:" + rel)
                else:
                    allowed_pathlike_seen += pathlike_count
            else:
                findings.append({"path": rel, "class": "unexpected_pathlike_codex_runs"})
                errors.append("unexpected_pathlike_codex_runs:" + rel)
    if allowed_pathlike_seen != 1:
        errors.append("sanitized_placeholder_not_observed_exactly_once")
    return {
        "status": "PASS" if not any(item.startswith(("concrete_private_path:", "unexpected_pathlike_codex_runs:", "sanitized_placeholder_", "private_key_marker:")) for item in errors) else "FAIL",
        "allowed_sanitized_pathlike_occurrences": allowed_pathlike_seen,
        "findings": findings,
    }


def run_nested_public_safety(ref: Path, errors: list[str]) -> dict[str, object]:
    scanner = ref / "tools" / "public_safety_scan_v03210.py"
    if not scanner.is_file():
        errors.append("nested_public_safety_scanner_missing")
        return {"status": "MISSING"}
    with tempfile.TemporaryDirectory() as temp_dir:
        output = Path(temp_dir) / "nested-public-safety.json"
        completed = subprocess.run(
            [sys.executable, str(scanner), str(ref), "--output", str(output)],
            cwd=str(scanner.parent),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=180,
            check=False,
        )
        try:
            result = json.loads(output.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"nested_public_safety_result:{exc}")
            return {"status": "INVALID", "returncode": completed.returncode}
        if completed.returncode != 0 or result.get("status") != "PASS":
            errors.append("nested_public_safety_nonpass")
        return {
            "status": result.get("status"),
            "returncode": completed.returncode,
            "errors": result.get("errors") or [],
        }


def policy_self_test() -> list[str]:
    failures: list[str] = []
    allowed_policy = "- `_codex_runs`, `STEAM_2TB`, Windows user/workspace paths and `file://` URIs;"
    if PATHLIKE_CODEX_RUNS.search(allowed_policy):
        failures.append("policy_vocabulary_misclassified")
    sanitized = "/PUBLIC_SAFE_LOCAL_PATH/Загрузки/_codex_runs/example"
    if not PATHLIKE_CODEX_RUNS.search(sanitized):
        failures.append("sanitized_marker_not_detected_for_allowlist")
    concrete = [
        r"C:\Users\private-user\Downloads\_codex_runs\run",
        "/home/private-user/Downloads/_codex_runs/run",
        "/media/private-user/STEAM_2TB/run",
    ]
    for sample in concrete:
        if not any(pattern.search(sample) for _, pattern in CONCRETE_PATH_PATTERNS):
            failures.append("concrete_path_not_detected:" + sample)
    return failures


def main() -> int:
    errors: list[str] = []
    for rel in REQUIRED:
        if not (ROOT / rel).exists():
            errors.append("missing:" + rel)

    for name, expected in EXPECTED_PDFS.items():
        path = ROOT / "academic" / name
        if not path.exists():
            errors.append("missing_pdf:" + name)
        elif sha256(path) != expected:
            errors.append("pdf_hash:" + name)

    software = ROOT / "release-artifacts" / SOFTWARE
    if software.exists() and sha256(software) != SOFTWARE_SHA:
        errors.append("software_hash")

    for path in ROOT.rglob("*.json"):
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append("json:" + str(path.relative_to(ROOT)) + ":" + str(exc))

    try:
        ET.parse(ROOT / "metadata" / "datacite.xml")
    except Exception as exc:
        errors.append("xml:metadata/datacite.xml:" + str(exc))

    status = ROOT / "PUBLICATION_STATUS.json"
    if status.exists():
        data = json.loads(status.read_text(encoding="utf-8"))
        if data.get("M4_FULL_PASS") is not False:
            errors.append("M4_FULL_PASS_not_false")
        if data.get("overall") != "M4_PARTIAL_PASS_WITH_BLOCKED_GATES":
            errors.append("overall")
        if data.get("blocked_external_gates") != ["M4-G05", "M4-G06", "M4-G07", "M4-G13"]:
            errors.append("blocked_gates")

    ref = locate_reference_root()
    nested = {"status": "NOT_RUN"}
    if ref is None:
        errors.append("reference_root")
    else:
        validate_reference_manifest(ref, errors)
        nested = run_nested_public_safety(ref, errors)

    validate_exact_context(POLICY_VOCABULARY, errors)
    validate_exact_context(SANITIZED_PLACEHOLDER, errors)
    path_policy = validate_public_text_paths(errors)

    for failure in policy_self_test():
        errors.append("path_policy_selftest:" + failure)

    summary = {
        "status": "PASS" if not errors else "FAIL",
        "approved_pdfs": "5/5" if not any(item.startswith(("missing_pdf:", "pdf_hash:")) for item in errors) else "NONPASS",
        "software_sha256": SOFTWARE_SHA,
        "context_aware_private_path_validation": path_policy,
        "nested_software_public_safety": nested,
        "errors": errors,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
