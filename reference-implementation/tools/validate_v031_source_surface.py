#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TARGET_RELEASE = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"
REQUIRED = [
    "src/tapsec/m4/coordinator.py",
    "src/tapsec/m4/supervisor.py",
    "src/tapsec/m4/freeze.py",
    "src/tapsec/m4/continuity.py",
    "src/tapsec/m4/launch_lease.py",
    "src/tapsec/m4/fixture_backend.py",
    "tools/m4_v031_runtime_campaign.py",
    "tools/merge_m4_fixture_results.py",
    "schemas/m4-v031-runtime-evidence.schema.json",
    "schemas/m4-v032-final-status.schema.json",
]
FORBIDDEN_ACTIVE = [
    "COMPLETE_SYNTHETIC_DAC_PEERCRED_PROC_MATRIX",
    "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3\"",
    "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_1\"",
    "katy_m4_20260725_162031",
    "katy_m4_impl_local_closure_20260726_093845",
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []
    for rel in REQUIRED:
        if not (root / rel).is_file():
            errors.append(f"MISSING_REQUIRED:{rel}")
    release_id = (root / "RELEASE_ID").read_text(encoding="utf-8").strip() if (root / "RELEASE_ID").is_file() else ""
    if release_id != TARGET_RELEASE:
        errors.append(f"RELEASE_ID_MISMATCH:{release_id}")
    scan_roots = ["src", "tools", "tests", "schemas", "registry", "deploy", "RELEASE_ID", "QA_REPORT.json", "RELEASE_ROOT.json", "SOURCE_PIN.json"]
    for relroot in scan_roots:
        start = root / relroot
        files = [start] if start.is_file() else list(start.rglob("*")) if start.exists() else []
        for path in files:
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.name == "validate_v031_source_surface.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in FORBIDDEN_ACTIVE:
                if token in text and "docs/history" not in str(path.relative_to(root)):
                    errors.append(f"FORBIDDEN_ACTIVE_TOKEN:{path.relative_to(root)}:{token}")
    coord = (root / "src/tapsec/m4/coordinator.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("os.fsync", "prior_record_hash", "record_checksum", "recovery_hold"):
        if token not in coord:
            errors.append(f"COORDINATOR_DURABILITY_TOKEN_MISSING:{token}")
    runtime = (root / "tools/m4_v031_runtime_campaign.py").read_text(encoding="utf-8", errors="ignore")
    for token in ("SO_PEERCRED", "memory.events", "cpu.stat", "pids.max", "/proc/"):
        if token not in runtime:
            errors.append(f"RUNTIME_DIRECT_EVIDENCE_TOKEN_MISSING:{token}")
    result = {"schema_version": 1, "status": "PASS" if not errors else "FAIL", "errors": errors}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
