#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from tapsec.hashing import sha256_file

EXCLUDED_DIRS = {".git", ".pytest_cache", "__pycache__", "build", "dist"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".jar"}
DETACHED_NAMES = {"PACKAGE_MANIFEST.json", "RELEASE_ROOT.json"}
FIXED_ZIP_TIME = (2026, 7, 24, 0, 0, 0)


def included_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if path.suffix in EXCLUDED_SUFFIXES or path.name in DETACHED_NAMES:
            continue
        files.append(path)
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build(root: Path, zip_path: Path, detached_root_path: Path) -> dict:
    root = root.resolve()
    zip_path = zip_path.resolve()
    detached_root_path = detached_root_path.resolve()
    release_id_file = root / "RELEASE_ID"
    release_id = (
        release_id_file.read_text(encoding="ascii").strip()
        if release_id_file.exists()
        else root.name
    )
    files = included_files(root)
    manifest = {
        "release_id": release_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "file_count": len(files),
        "files": [
            {"path": path.relative_to(root).as_posix(), "bytes": path.stat().st_size, "sha256": sha256_file(path)}
            for path in files
        ],
    }
    manifest_path = root / "PACKAGE_MANIFEST.json"
    write_json(manifest_path, manifest)

    release_evidence = root / "evidence/RELEASE_EVIDENCE.json"
    verification = root / "evidence/RELEASE_EVIDENCE_VERIFICATION.json"
    run_report = root / "evidence/M4_RUN_REPORT.json"
    source_pin = root / "SOURCE_PIN.json"
    internal_root = {
        "release_id": release_id,
        "status": "NON_NORMATIVE_REFERENCE_M4",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_pin_sha256": sha256_file(source_pin),
        "package_manifest_sha256": sha256_file(manifest_path),
        "release_evidence_sha256": sha256_file(release_evidence),
        "release_evidence_verification_sha256": sha256_file(verification),
        "m4_run_report_sha256": sha256_file(run_report),
        "signature_status": "UNSIGNED",
        "timestamp_status": "NOT_EXTERNALLY_TIMESTAMPED",
        "normative_status": "NOT_NORMATIVE",
        "production_status": "NOT_PRODUCTION_READY",
    }
    internal_root_path = root / "RELEASE_ROOT.json"
    write_json(internal_root_path, internal_root)

    archive_files = [*files, manifest_path, internal_root_path]
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(archive_files, key=lambda p: p.relative_to(root).as_posix()):
            rel = Path(release_id) / path.relative_to(root)
            info = zipfile.ZipInfo(rel.as_posix(), date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = path.stat().st_mode
            perms = 0o755 if mode & stat.S_IXUSR else 0o644
            info.external_attr = (perms & 0xFFFF) << 16
            archive.writestr(info, path.read_bytes())

    detached = {
        "release_id": root.name,
        "zip_path": zip_path.name,
        "zip_bytes": zip_path.stat().st_size,
        "zip_sha256": sha256_file(zip_path),
        "internal_release_root_sha256": sha256_file(internal_root_path),
        "package_manifest_sha256": sha256_file(manifest_path),
        "signature_status": "UNSIGNED",
        "timestamp_status": "NOT_EXTERNALLY_TIMESTAMPED",
    }
    write_json(detached_root_path, detached)
    (zip_path.parent / f"{zip_path.name}.sha256").write_text(f"{detached['zip_sha256']}  {zip_path.name}\n")
    return {"manifest": manifest, "internal_root": internal_root, "detached_root": detached}


def verify_zip(zip_path: Path, manifest_path: Path, output: Path) -> dict:
    manifest = json.loads(manifest_path.read_text())
    expected = {row["path"]: row for row in manifest["files"]}
    prefix = manifest["release_id"] + "/"
    errors = []
    with zipfile.ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        for rel, row in expected.items():
            name = prefix + rel
            if name not in names:
                errors.append(f"missing archive entry {name}")
                continue
            import hashlib
            data = archive.read(name)
            if len(data) != row["bytes"]:
                errors.append(f"size mismatch {name}")
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                errors.append(f"hash mismatch {name}")
        for required in (prefix + "PACKAGE_MANIFEST.json", prefix + "RELEASE_ROOT.json"):
            if required not in names:
                errors.append(f"missing required release entry {required}")
    record = {"status": "PASS" if not errors else "FAIL", "zip": zip_path.name, "manifest_records": len(expected), "errors": errors}
    write_json(output, record)
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--zip", required=True)
    parser.add_argument("--detached-root", required=True)
    parser.add_argument("--verification", required=True)
    args = parser.parse_args()
    root = Path(args.root)
    result = build(root, Path(args.zip), Path(args.detached_root))
    verification = verify_zip(Path(args.zip), root / "PACKAGE_MANIFEST.json", Path(args.verification))
    summary = {"status": verification["status"], "file_count": result["manifest"]["file_count"], **result["detached_root"]}
    print(json.dumps(summary, indent=2))
    return 0 if verification["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
