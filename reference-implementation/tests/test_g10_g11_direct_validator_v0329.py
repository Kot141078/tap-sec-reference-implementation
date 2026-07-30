from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from tests.g10_g11_helpers import build_direct_evidence


def run_validator(source_root: Path, evidence: Path, run_id: str, output: Path, validation: Path):
    env = {**os.environ, "PYTHONPATH": str(source_root / "src")}
    return subprocess.run(
        [sys.executable, str(source_root / "tools/validate_g10_g11_direct_v0329.py"), str(evidence), "--run-id", run_id, "--output", str(output), "--validation-output", str(validation)],
        text=True, capture_output=True, check=False, env=env,
    )


def test_direct_validator_passes_and_is_idempotent(tmp_path: Path) -> None:
    source_root = Path(__file__).parents[1]
    run_id = "run-v0329"
    evidence = build_direct_evidence(tmp_path / "evidence", run_id)
    output = evidence / "G10_G11_DIRECT_EVIDENCE.json"
    validation = evidence / "G10_G11_VALIDATION.json"
    first = run_validator(source_root, evidence, run_id, output, validation)
    assert first.returncode == 0, first.stdout + first.stderr
    first_hash = hashlib.sha256(output.read_bytes()).hexdigest()
    second = run_validator(source_root, evidence, run_id, output, validation)
    assert second.returncode == 0, second.stdout + second.stderr
    assert hashlib.sha256(output.read_bytes()).hexdigest() == first_hash
    payload = json.loads(output.read_text())
    assert payload["gates"] == {"M4-G10": "PASS", "M4-G11": "PASS"}
    assert payload["fixture_results"]["M4-FX-32"] == "PASS_FAIL_CLOSED"
    assert payload["fixture_results"]["M4-FX-34"] == "PASS"
    assert payload["errors"] == []


def test_direct_validator_rejects_active_memory_change(tmp_path: Path) -> None:
    source_root = Path(__file__).parents[1]
    evidence = build_direct_evidence(tmp_path / "evidence", "run-v0329")
    hashes = evidence / "g11/active_memory_hashes.json"
    payload = json.loads(hashes.read_text())
    payload["after"] = "f" * 64
    hashes.write_text(json.dumps(payload))
    result = run_validator(source_root, evidence, "run-v0329", evidence / "out.json", evidence / "validation.json")
    assert result.returncode == 2
    assert "g11_active_memory_changed" in result.stdout
