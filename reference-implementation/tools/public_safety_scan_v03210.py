#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import re
from pathlib import Path
from typing import Any

from g14_common_v03210 import atomic_json

FORBIDDEN_GLOBAL = [
    re.compile(r"/home/liah", re.I),
    re.compile(r"STEAM_2TB/KATY_M4_RUNTIME_WORK", re.I),
    re.compile(r"_codex_runs/", re.I),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(r"BEGIN PRIVATE KEY", re.I),
]

FORBIDDEN_GENERATED = [
    re.compile(r"/(?:home|root|media|mnt|tmp|var/tmp)/", re.I),
    re.compile(r"_codex_runs/", re.I),
    re.compile(r"STEAM_2TB/", re.I),
    re.compile(r"(?:^|[^A-Za-z])[A-Z]:[\\/](?:Users|tmp|Windows|ProgramData)[\\/]", re.I),
    re.compile(r"file://", re.I),
]

FORBIDDEN_GENERATED_JSON_KEYS = {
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

ALLOWED_PATHS = {
    "docs/history/m4-v0.1/reports/NON_INTERFERENCE_PLAN.md",
    "tools/public_safety_scan_v03210.py",
}

GENERATED_ROOT_FILES = {
    ".katy-public-staging-marker.json",
    "RELEASE_ROOT.json",
    "QA_REPORT.json",
    "QA_REPORT.md",
    "PUBLIC_PACKAGE_STATUS.md",
    "SOURCE_PIN.json",
    "SOURCE_REPAIR_REVISION.json",
}


def _is_generated_public_surface(rel: str) -> bool:
    return rel.startswith("evidence/public/") or rel in GENERATED_ROOT_FILES


def _walk_json(value: Any, rel: str, location: str, errors: list[str], findings: list[dict[str, str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_GENERATED_JSON_KEYS:
                findings.append({"path": rel, "pattern": f"forbidden_json_key:{key}", "location": location})
                errors.append(f"forbidden_public_json_key:{rel}:{location}/{key}")
            _walk_json(item, rel, f"{location}/{key}", errors, findings)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_json(item, rel, f"{location}/{index}", errors, findings)
    elif isinstance(value, str):
        for pattern in FORBIDDEN_GENERATED:
            if pattern.search(value):
                findings.append({"path": rel, "pattern": pattern.pattern, "location": location})
                errors.append(f"forbidden_public_host_path:{rel}:{location}:{pattern.pattern}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    errors: list[str] = []
    findings: list[dict[str, str]] = []
    raw_internal_name = "evidence/public/G14_ACCEPTED_EVIDENCE_VALIDATION.json"
    if (args.root / raw_internal_name).exists():
        findings.append({"path": raw_internal_name, "pattern": "raw_internal_validation_file"})
        errors.append("raw_internal_accepted_validation_in_public_tree")

    summary_path = args.root / "evidence/public/G14_ACCEPTED_EVIDENCE_PUBLIC_SUMMARY.json"
    if not summary_path.is_file():
        errors.append("public_accepted_evidence_summary_missing")

    for path in sorted(args.root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(args.root).as_posix()
        if rel in ALLOWED_PATHS:
            continue
        if path.suffix.lower() == ".qcow2":
            findings.append({"path": rel, "pattern": "qcow2_file"})
            errors.append("forbidden_public_qcow2:" + rel)
            continue
        if path.suffix.lower() in {".zip", ".gz", ".png", ".jpg", ".jpeg", ".pdf", ".pyc"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        for pattern in FORBIDDEN_GLOBAL:
            if pattern.search(text):
                findings.append({"path": rel, "pattern": pattern.pattern})
                errors.append(f"forbidden_public_marker:{rel}:{pattern.pattern}")
        if _is_generated_public_surface(rel):
            for pattern in FORBIDDEN_GENERATED:
                if pattern.search(text):
                    findings.append({"path": rel, "pattern": pattern.pattern})
                    errors.append(f"forbidden_generated_public_path:{rel}:{pattern.pattern}")
            if path.suffix.lower() == ".json":
                try:
                    parsed = json.loads(text)
                except Exception:
                    errors.append("generated_public_json_parse:" + rel)
                else:
                    _walk_json(parsed, rel, "root", errors, findings)

    result = {
        "schema_version": 2,
        "status": "PASS" if not errors else "FAIL_PUBLIC_SAFETY",
        "errors": sorted(set(errors)),
        "findings": findings,
        "scope": {
            "private_keys": False,
            "qcow2": False,
            "raw_internal_paths": False,
            "raw_execution_streams": False,
            "publication_performed": False,
        },
    }
    atomic_json(args.output, result)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
