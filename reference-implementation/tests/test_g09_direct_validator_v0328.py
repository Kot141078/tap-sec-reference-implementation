from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tests.g09_helpers import RUN_ID, build_complete_g09_evidence

ROOT = Path(__file__).resolve().parents[1]


def _run_validator(evidence: Path, out: Path, validation: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "validate_g09_direct_v0328.py"),
            str(evidence),
            "--run-id",
            RUN_ID,
            "--output",
            str(out),
            "--validation-output",
            str(validation),
        ],
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_direct_validator_accepts_complete_signed_topology_matrix(tmp_path: Path) -> None:
    evidence, _ = build_complete_g09_evidence(tmp_path)
    out = tmp_path / "G09_DIRECT_EVIDENCE.json"
    validation = tmp_path / "G09_VALIDATION.json"
    completed = _run_validator(evidence, out, validation)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["status"] == "PASS"
    assert payload["fixture_results"] == {
        "M4-FX-22": "PASS_FAIL_CLOSED",
        "M4-FX-23": "PASS",
        "M4-FX-29": "PASS_FAIL_CLOSED",
        "M4-FX-30": "PASS_FAIL_CLOSED",
        "M4-FX-31": "PASS_FAIL_CLOSED",
    }
    assert payload["branches"]["normal_reboot"]["classification"] == "RESUME"
    assert payload["branches"]["split_brain_clone"]["classification"] == "SPLIT_BRAIN_HOLD"


def test_direct_validator_rejects_tampered_split_brain_decision(tmp_path: Path) -> None:
    evidence, _ = build_complete_g09_evidence(tmp_path)
    decision_path = evidence / "branches" / "split_brain_clone" / "owner_decision.json"
    decision = json.loads(decision_path.read_text(encoding="utf-8"))
    decision["signed_payload"]["classification"] = "RESUME"
    decision_path.write_text(json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    out = tmp_path / "G09_DIRECT_EVIDENCE.json"
    validation = tmp_path / "G09_VALIDATION.json"
    completed = _run_validator(evidence, out, validation)
    assert completed.returncode == 2
    payload = json.loads(validation.read_text(encoding="utf-8"))
    assert payload["status"] == "FAIL_G09_DIRECT_EVIDENCE_VALIDATION"
    assert payload["errors"]


def test_direct_validator_is_idempotent_after_finalization_outputs_exist(tmp_path: Path) -> None:
    evidence, _ = build_complete_g09_evidence(tmp_path)
    first_out = evidence / "G09_DIRECT_EVIDENCE.json"
    first_validation = evidence / "G09_VALIDATION.json"
    first = _run_validator(evidence, first_out, first_validation)
    assert first.returncode == 0, first.stdout + first.stderr
    first_payload = json.loads(first_out.read_text(encoding="utf-8"))

    # Runtime admission is a derived output written after the original direct
    # aggregate.  A later independent revalidation must not absorb it (or the
    # earlier aggregates) into the evidence hash.
    (evidence / "G09_RUNTIME_ADMISSION.json").write_text(
        json.dumps({"gate_id": "M4-G09", "status": "PASS"}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rerun_dir = tmp_path / "revalidation"
    rerun_dir.mkdir()
    second_out = rerun_dir / "G09_DIRECT_EVIDENCE.json"
    second_validation = rerun_dir / "G09_VALIDATION.json"
    second = _run_validator(evidence, second_out, second_validation)
    assert second.returncode == 0, second.stdout + second.stderr
    second_payload = json.loads(second_out.read_text(encoding="utf-8"))
    assert second_payload == first_payload
