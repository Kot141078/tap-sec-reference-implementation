#!/usr/bin/env python3
from __future__ import annotations

import importlib
import json
from pathlib import Path

import yaml


def resolve(name: str):
    module_name, attr = name.rsplit(".", 1)
    return getattr(importlib.import_module(module_name), attr)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    source_registry = yaml.safe_load((root / "registry/trusted_components.yaml").read_text())
    implementation = yaml.safe_load((root / "registry/kernel_implementation_map.yaml").read_text())
    source_ids = {row["id"] for row in source_registry["components"]}
    rows = implementation["components"]
    errors: list[str] = []
    mapped_ids = {row["id"] for row in rows}
    if mapped_ids != source_ids:
        errors.append(f"implementation IDs differ from source registry: missing={sorted(source_ids-mapped_ids)}, extra={sorted(mapped_ids-source_ids)}")
    results = []
    for row in rows:
        source = root / row["source"]
        tests = [root / path for path in row["primary_tests"]]
        try:
            cls = resolve(row["class"])
            class_id = getattr(cls, "component_id", None)
        except Exception as exc:
            cls = None
            class_id = None
            errors.append(f"{row['id']}: import failed: {exc}")
        if class_id != row["id"]:
            errors.append(f"{row['id']}: class component_id is {class_id!r}")
        if not source.exists():
            errors.append(f"{row['id']}: source missing {row['source']}")
        missing_tests = [path.relative_to(root).as_posix() for path in tests if not path.exists()]
        if missing_tests:
            errors.append(f"{row['id']}: missing tests {missing_tests}")
        m2_result = None
        if row.get("m2_class"):
            m2_source = root / row["m2_source"]
            m2_tests = [root / path for path in row.get("m2_primary_tests", [])]
            try:
                m2_cls = resolve(row["m2_class"])
            except Exception as exc:
                m2_cls = None
                errors.append(f"{row['id']}: M2 import failed: {exc}")
            missing_m2_tests = [path.relative_to(root).as_posix() for path in m2_tests if not path.exists()]
            if not m2_source.exists():
                errors.append(f"{row['id']}: M2 source missing {row['m2_source']}")
            if missing_m2_tests:
                errors.append(f"{row['id']}: missing M2 tests {missing_m2_tests}")
            m2_result = {
                "class": row["m2_class"],
                "imported": m2_cls is not None,
                "source_exists": m2_source.exists(),
                "tests_exist": not missing_m2_tests,
            }
        results.append({"id": row["id"], "class": row["class"], "imported": cls is not None, "source_exists": source.exists(), "tests_exist": not missing_tests, "m2": m2_result})
    record = {"status": "PASS" if not errors else "FAIL", "component_count": len(rows), "results": results, "errors": errors}
    output = root / "evidence/kernel_implementation_check.json"
    output.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
