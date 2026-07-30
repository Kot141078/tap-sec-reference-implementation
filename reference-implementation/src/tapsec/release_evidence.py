from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .hashing import sha256_file, sha256_json
from .schema import SchemaCatalog


def _iter_files(root: Path, prefixes: Iterable[str]) -> list[Path]:
    files: list[Path] = []
    for prefix in prefixes:
        base = root / prefix
        if not base.exists():
            continue
        if base.is_file():
            files.append(base)
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {".git", ".pytest_cache", "__pycache__", "build", "dist"} or part.endswith(".egg-info") for part in path.parts):
                continue
            if path.suffix in {".pyc", ".pyo", ".jar"}:
                continue
            files.append(path)
    return sorted(set(files))


def _refs(root: Path, files: Iterable[Path]) -> list[dict[str, str]]:
    return [
        {"path": path.relative_to(root).as_posix(), "sha256": sha256_file(path)}
        for path in sorted(files)
    ]


def environment_fingerprint() -> dict[str, Any]:
    packages = {}
    for name in ("pydantic", "PyYAML", "jsonschema", "pytest"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {
        "python": sys.version,
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "implementation": platform.python_implementation(),
        "packages": packages,
        "cwd": os.getcwd(),
        "sqlite_version": __import__("sqlite3").sqlite_version,
    }


def build_release_evidence(root: Path, output: Path) -> dict[str, Any]:
    root = root.resolve()
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    release_id_path = root / "RELEASE_ID"
    release_id = (
        release_id_path.read_text(encoding="ascii").strip()
        if release_id_path.exists()
        else root.name
    )

    checker_files = _iter_files(root, ["src/tapsec", "tools", "tests"])
    input_files = _iter_files(
        root,
        [
            "schemas", "registry", "fixtures", "formal", "deploy", ".github/workflows",
            "SOURCE_PIN.json", "SECURITY_SCOPE.md", "README.md", "Makefile",
            "pyproject.toml", "LICENSE_NOTICE.md", "requirements.lock", "RELEASE_ID",
            "RELEASE_NOTES.md", "QA_REPORT.md", "QA_REPORT.json", "docs",
        ],
    )
    detached_names = {
        "MANIFEST.json", "RELEASE_EVIDENCE.json", "RELEASE_EVIDENCE_VERIFICATION.json",
        "M0_RUN_REPORT.json", "M1_RUN_REPORT.json", "M2_RUN_REPORT.json",
        "M3_RUN_REPORT.json", "M4_RUN_REPORT.json", "RELEASE_ROOT.json",
    }
    result_files = [
        path for path in _iter_files(root, ["evidence"])
        if path.resolve() != output and path.name not in detached_names
    ]

    manifest = {
        "release_id": release_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": _refs(root, [*checker_files, *input_files, *result_files]),
    }
    manifest_path = output.parent / "MANIFEST.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    env = environment_fingerprint()
    source_pin = json.loads((root / "SOURCE_PIN.json").read_text(encoding="utf-8"))
    formal_result_path = root / "evidence" / "m4_tlc_gate_result.json"
    if not formal_result_path.exists():
        formal_result_path = root / "evidence" / "tlc_gate_result.json"
    formal_gate = (
        json.loads(formal_result_path.read_text(encoding="utf-8"))
        if formal_result_path.exists()
        else {
            "status": "NOT_EXECUTED",
            "claim": "No TLC result is claimed without an executed, checksum-verified tool run.",
        }
    )
    evidence = {
        "kind": "release-evidence",
        "release_id": release_id,
        "source_pin": source_pin,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "environment": {"fingerprint": env, "sha256": sha256_json(env)},
        "checker_sources": _refs(root, checker_files),
        "inputs": _refs(root, input_files),
        "results": _refs(root, result_files),
        "formal_gate": formal_gate,
        "limitations": [
            "NON_NORMATIVE_REFERENCE_M4",
            "No production safety claim.",
            "The Katy VM, distinct guest UIDs and SQLite/WAL evidence do not resist a hostile physical-host kernel, administrator, firmware or raw-storage administrator.",
            "VTPM_EMULATED and software Ed25519 custody are not physical TPM/HSM non-exportable signing.",
            "Same-physical-host witness simulation is protocol evidence only and does not satisfy the second-physical-node A3/A4 gate.",
            "No independent human review is represented by this execution.",
            "Direct Joule telemetry remains unavailable when no physical sensor is exposed.",
            "Release root is unsigned and not externally timestamped.",
        ],
        "manifest_sha256": sha256_file(manifest_path),
    }
    SchemaCatalog(root / "schemas").validate("release-evidence", evidence)
    output.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return evidence
