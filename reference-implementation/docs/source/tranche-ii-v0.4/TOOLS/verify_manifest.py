#!/usr/bin/env python3
"""Verify MANIFEST.json without modifying package files."""
from __future__ import annotations
from pathlib import Path
import hashlib
import json
import sys

BASE = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    manifest_path = BASE / "MANIFEST.json"
    if not manifest_path.exists():
        print("MANIFEST.json missing", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    seen: set[str] = set()
    for row in manifest.get("files", []):
        name = row.get("name")
        if not name or name in seen:
            errors.append(f"invalid or duplicate manifest name: {name!r}")
            continue
        seen.add(name)
        path = BASE / name
        if not path.is_file():
            errors.append(f"missing: {name}")
            continue
        if path.stat().st_size != row.get("bytes"):
            errors.append(f"size mismatch: {name}")
        if sha256(path) != row.get("sha256"):
            errors.append(f"hash mismatch: {name}")
    actual = {
        p.relative_to(BASE).as_posix()
        for p in BASE.rglob("*")
        if p.is_file()
        and p.name != "MANIFEST.json"
        and "__pycache__" not in p.parts
        and p.suffix not in {".pyc", ".pyo"}
    }
    missing_from_manifest = sorted(actual - seen)
    extra_in_manifest = sorted(seen - actual)
    errors += [f"unlisted file: {x}" for x in missing_from_manifest]
    errors += [f"manifest-only file: {x}" for x in extra_in_manifest]
    result = {
        "status": "PASS" if not errors else "FAIL",
        "package": manifest.get("package"),
        "version": manifest.get("version"),
        "records": len(seen),
        "errors": errors,
        "authentication": manifest.get("manifest_authentication"),
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
