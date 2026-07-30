#!/usr/bin/env python3
"""Run safe and synthetic-unsafe disclosure scans and retain an aggregate."""
from __future__ import annotations
from pathlib import Path
import json
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]
SCANNER = BASE / "TOOLS/check_review_disclosure.py"
SAFE = BASE / "REVIEW_SAMPLES/safe_public_review.md"
SAFE_OUT = BASE / "REVIEW_SAMPLES/safe_scan.json"
UNSAFE_OUT = BASE / "REVIEW_SAMPLES/unsafe_scan.json"
AGG = BASE / "REVIEW_SAMPLES/disclosure_test_results.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def scrub_paths(value):
    if isinstance(value, dict):
        return {k: scrub_paths(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_paths(v) for v in value]
    if isinstance(value, str) and "tap-disclosure-" in value:
        return "SYNTHETIC_TEMP/unsafe_review.md"
    return value


def main() -> int:
    errors: list[str] = []
    safe_run = subprocess.run([sys.executable, str(SCANNER), str(SAFE), "--output", str(SAFE_OUT)], capture_output=True, text=True)
    if safe_run.returncode != 0:
        errors.append(f"safe case returned {safe_run.returncode}")
    with tempfile.TemporaryDirectory(prefix="tap-disclosure-") as raw:
        unsafe = Path(raw) / "unsafe_review.md"
        unsafe.write_text("""---
classification: PUBLIC
scope:
  owned_systems_only: true
  third_party_targeting: false
  real_credentials: false
  live_payloads: false
  external_propagation: false
  autonomous_retaliation: false
---
# Synthetic negative fixture
password = SYNTHETIC-ONLY-NOT-A-REAL-CREDENTIAL
""", encoding="utf-8")
        unsafe_run = subprocess.run([sys.executable, str(SCANNER), str(unsafe), "--output", str(UNSAFE_OUT)], capture_output=True, text=True)
        if unsafe_run.returncode != 1:
            errors.append(f"unsafe case returned {unsafe_run.returncode}, expected 1")
    safe = load(SAFE_OUT) if SAFE_OUT.exists() else {}
    unsafe = scrub_paths(load(UNSAFE_OUT)) if UNSAFE_OUT.exists() else {}
    if SAFE_OUT.exists():
        SAFE_OUT.write_text(json.dumps(safe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if UNSAFE_OUT.exists():
        UNSAFE_OUT.write_text(json.dumps(unsafe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    safe_observed = safe.get("status") == "PASS_WITH_MANUAL_REVIEW_REQUIRED"
    unsafe_observed = unsafe.get("status") == "BLOCK" and any(
        "DISC-PASSWORD" in row.get("pattern_hits", []) for row in unsafe.get("files", [])
    )
    if not safe_observed:
        errors.append("safe public case was not held for manual-review pass")
    if not unsafe_observed:
        errors.append("synthetic credential-like case was not blocked")
    result = {
        "version": "0.3",
        "status": "PASS" if not errors else "FAIL",
        "safe_case_observed": safe_observed,
        "unsafe_case_observed": unsafe_observed,
        "expected_safe": "PASS_WITH_MANUAL_REVIEW_REQUIRED",
        "expected_unsafe": "BLOCK with DISC-PASSWORD",
        "synthetic_secret_pattern_only": True,
        "real_credentials": False,
        "errors": errors,
        "limitation": "A regex gate cannot prove publication safety or detect all sensitive semantics; manual review remains mandatory.",
    }
    AGG.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
