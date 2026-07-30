#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any
import re

from g14_common_v03210 import RELEASE_ID, atomic_json, load_json, sha256_file, verify_manifest
from validate_g14_public_evidence_projection_v03213 import validate as validate_public_projection

LOCAL = {
    "M4-G00",
    "M4-G01",
    "M4-G02",
    "M4-G03",
    "M4-G04",
    "M4-G08",
    "M4-G09",
    "M4-G10",
    "M4-G11",
    "M4-G12",
    "M4-G14",
}
EXTERNAL = {"M4-G05", "M4-G06", "M4-G07", "M4-G13"}
EXPECTED_ACCEPTED_GATES = [
    "M4-G02",
    "M4-G03",
    "M4-G04",
    "M4-G08",
    "M4-G09",
    "M4-G10",
    "M4-G11",
    "M4-G12",
]
HOST_PATH_PATTERNS = [
    re.compile(r"/(?:home|root|media|mnt|tmp|var/tmp)/", re.I),
    re.compile("_codex" + "_runs/", re.I),
    re.compile(r"STEAM_2TB/", re.I),
    re.compile(r"(?:^|[^A-Za-z])[A-Z]:[\\/](?:Users|tmp|Windows|ProgramData)[\\/]", re.I),
    re.compile(r"file://", re.I),
]
FORBIDDEN_PUBLIC_KEYS = {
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


def _walk_forbidden_keys(value: Any, location: str, errors: list[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_PUBLIC_KEYS:
                errors.append(f"public_summary_forbidden_key:{location}/{key}")
            _walk_forbidden_keys(item, f"{location}/{key}", errors)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_forbidden_keys(item, f"{location}/{index}", errors)
    elif isinstance(value, str):
        for pattern in HOST_PATH_PATTERNS:
            if pattern.search(value):
                errors.append(f"public_summary_host_path:{location}:{pattern.pattern}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--preliminary", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []

    if (root / "RELEASE_ID").read_text().strip() != RELEASE_ID:
        errors.append("release_id")
    release_root = load_json(root / "RELEASE_ROOT.json")
    qa = load_json(root / "QA_REPORT.json")
    gates = load_json(root / "evidence/public/M4_GATE_STATUS.json")
    fixtures = load_json(root / "evidence/public/M4_FIXTURE_RESULTS.json")
    for record, name in ((release_root, "release_root"), (qa, "qa"), (gates, "gates")):
        if record.get("overall") != "M4_PARTIAL_PASS_WITH_BLOCKED_GATES":
            errors.append(name + "_overall")
    if not release_root.get("M4_LOCAL_HOST_BOUNDARY_PASS") or release_root.get("M4_FULL_PASS"):
        errors.append("root_boolean")
    if release_root.get("source_revision") != "v0.3.2.14":
        errors.append("source_revision")

    gate_map = {item["gate_id"]: item for item in gates.get("gates", [])}
    if set(gate_map) != LOCAL | EXTERNAL:
        errors.append("gate_coverage")
    for gate_id in LOCAL:
        if gate_map.get(gate_id, {}).get("status") != "PASS":
            errors.append("local_gate_nonpass:" + gate_id)
    for gate_id in EXTERNAL:
        item = gate_map.get(gate_id, {})
        if item.get("status") != "BLOCKED" or item.get("block_class") != "EXTERNAL":
            errors.append("external_gate_bad:" + gate_id)

    if fixtures.get("summary") != {"total": 42, "pass": 16, "pass_fail_closed": 24, "blocked": 2, "fail": 0}:
        errors.append("fixture_summary")
    fixture_ids = [item["id"] for item in fixtures.get("fixtures", [])]
    if len(fixture_ids) != 42 or len(set(fixture_ids)) != 42:
        errors.append("fixture_coverage")
    for item in fixtures.get("fixtures", []):
        fixture_id = item["id"]
        if fixture_id in {"M4-FX-14", "M4-FX-38"}:
            if item.get("status") != "BLOCKED" or item.get("block_class") != "EXTERNAL":
                errors.append("blocked_fixture:" + fixture_id)
            continue
        if item.get("status") not in {"PASS", "PASS_FAIL_CLOSED"} or not item.get("evidence"):
            errors.append("fixture_nonpass:" + fixture_id)
            continue
        if fixture_id == "M4-FX-42" and not args.preliminary and (not item.get("executed") or item.get("reason")):
            errors.append("fx42_not_final")
        for evidence in item.get("evidence", []):
            rel = str(evidence.get("path") or "")
            path = (root / rel).resolve()
            try:
                path.relative_to(root)
            except ValueError:
                errors.append("evidence_path_escape:" + fixture_id)
                continue
            if not path.is_file():
                errors.append("evidence_missing:" + fixture_id + ":" + rel)
                continue
            if sha256_file(path) != evidence.get("sha256"):
                errors.append("evidence_sha:" + fixture_id + ":" + rel)

    raw_internal = root / "evidence/public/G14_ACCEPTED_EVIDENCE_VALIDATION.json"
    if raw_internal.exists():
        errors.append("raw_internal_accepted_validation_present")
    public_summary_path = root / "evidence/public/G14_ACCEPTED_EVIDENCE_PUBLIC_SUMMARY.json"
    if not public_summary_path.is_file():
        errors.append("public_accepted_summary_missing")
    else:
        public_summary = load_json(public_summary_path)
        errors.extend("public_projection:" + item for item in validate_public_projection(public_summary))

    if not args.preliminary:
        clean = root / "evidence/public/CLEAN_EXTRACTION_VALIDATION.json"
        if not clean.is_file() or load_json(clean).get("status") != "PASS":
            errors.append("clean_extraction_validation_missing_or_nonpass")

    errors += ["manifest:" + item for item in verify_manifest(root, "PACKAGE_MANIFEST.json")]
    package_manifest = load_json(root / "PACKAGE_MANIFEST.json")
    listed = {item["path"] for item in package_manifest["files"]} | {"PACKAGE_MANIFEST.json", "SHA256SUMS.txt"}
    actual = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
    if listed != actual:
        errors.append("manifest_coverage")

    for rel in [
        "README.md",
        "PUBLIC_PACKAGE_STATUS.md",
        "RELEASE_ROOT.json",
        "QA_REPORT.json",
        "QA_REPORT.md",
        ".katy-public-staging-marker.json",
    ]:
        text = (root / rel).read_text(encoding="utf-8")
        if "UNEXECUTED_G10_G11" in text or "overall: INCOMPLETE" in text:
            errors.append("active_surface_contradiction:" + rel)

    # A final public tree must also satisfy the source-surface validator in
    # release mode.  Candidate-only metadata checks are not applicable after
    # finalization, but active runtime/provenance checks remain mandatory.
    with tempfile.TemporaryDirectory(prefix="m4-v03214-release-surface-") as tmp_dir:
        surface_output = Path(tmp_dir) / "release_source_surface.json"
        completed = subprocess.run(
            [
                sys.executable,
                str(root / "tools/validate_v032_source_surface.py"),
                str(root),
                "--mode",
                "release",
                "--output",
                str(surface_output),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = ""
            try:
                surface_record = load_json(surface_output)
                detail = ",".join(str(item) for item in surface_record.get("errors", [])[:8])
            except Exception:
                detail = (completed.stdout + completed.stderr).strip()[:800]
            errors.append("release_source_surface_nonpass:" + detail)

    result = {
        "schema_version": 2,
        "release_id": RELEASE_ID,
        "status": "PASS" if not errors else "FAIL_RELEASE_COHERENCE",
        "errors": errors,
        "preliminary": args.preliminary,
        "M4_LOCAL_HOST_BOUNDARY_PASS": not errors,
        "M4_FULL_PASS": False,
    }
    atomic_json(args.output, result)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
