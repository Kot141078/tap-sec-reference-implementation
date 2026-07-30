#!/usr/bin/env python3
"""Merge M4 fixture batch outputs into one exact 42-row result file."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXPECTED = {f"M4-FX-{index:02d}" for index in range(1, 43)}
EXTERNAL_BLOCKED = {"M4-FX-14", "M4-FX-38"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_rows(path: Path) -> list[dict[str, Any]]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    rows = obj.get("fixtures")
    if not isinstance(rows, list):
        raise ValueError(f"{path} has no fixtures list")
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()

    merged: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, Any]] = []
    for path in args.inputs:
        for row in load_rows(path):
            fixture_id = row.get("id") or row.get("fixture_id")
            if fixture_id in merged:
                errors.append({"code": "DUPLICATE_FIXTURE", "fixture": fixture_id, "path": str(path)})
            elif fixture_id in EXPECTED:
                merged[fixture_id] = row
            else:
                errors.append({"code": "UNKNOWN_FIXTURE", "fixture": fixture_id, "path": str(path)})

    missing = sorted(EXPECTED - set(merged))
    if missing:
        errors.append({"code": "MISSING_FIXTURES", "fixtures": missing})

    for fixture_id, row in sorted(merged.items()):
        status = row.get("status") or row.get("verdict")
        if fixture_id in EXTERNAL_BLOCKED:
            if status != "BLOCKED" or row.get("block_class") != "EXTERNAL":
                errors.append({"code": "EXTERNAL_BLOCK_CLASS_REQUIRED", "fixture": fixture_id, "status": status, "block_class": row.get("block_class")})
        elif status not in {"PASS", "PASS_FAIL_CLOSED"}:
            errors.append({"code": "LOCAL_FIXTURE_NOT_CLOSED", "fixture": fixture_id, "status": status})

    rows = [merged[fixture_id] for fixture_id in sorted(merged)]
    summary = {
        "total": len(rows),
        "pass": sum(r.get("status") == "PASS" for r in rows),
        "pass_fail_closed": sum(r.get("status") == "PASS_FAIL_CLOSED" for r in rows),
        "blocked": sum(r.get("status") == "BLOCKED" for r in rows),
        "fail": sum(r.get("status") == "FAIL" for r in rows),
    }
    result = {
        "schema_version": 1,
        "run_id": args.run_id,
        "status": "PASS" if not errors else "FAIL_FIXTURE_MERGE",
        "merged_at": utc_now(),
        "fixtures": rows,
        "summary": summary,
        "errors": errors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], **summary, "errors": len(errors)}))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
