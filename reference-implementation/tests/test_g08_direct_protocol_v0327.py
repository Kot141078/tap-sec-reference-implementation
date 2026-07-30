from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from tapsec.m4 import g08_protocol
from tapsec.m4.g08_controller import _pidfd_kill_and_wait, proc_start_ticks, validate_checkpoint_binding
from tapsec.m4.g08_protocol import (
    LINEAGE_ID,
    arm_checkpoint,
    load_json,
    recover_checkpoint,
    run_file_rollback_fixture,
    verify_coordinator_journal,
    verify_signed_proof,
)


def challenge(path: Path, fixture_id: str, run_id: str) -> None:
    payload = {
        "schema_version": 2,
        "run_id": run_id,
        "lineage_id": LINEAGE_ID,
        "fixture_id": fixture_id,
        "expected_phase": {"M4-FX-24": "PREPARED", "M4-FX-25": "REMOTE_APPENDED"}[fixture_id],
        "nonce": "ab" * 32,
        "issued_at_epoch": time.time(),
        "expires_at_epoch": time.time() + 300,
        "qemu_binding": {
            "pid": 1234,
            "start_ticks": 5678,
            "start_nonce": "cd" * 32,
            "qmp_socket": "/tmp/test-qmp.sock",
            "qmp_socket_dev": 1,
            "qmp_socket_inode": 2,
            "qmp_name": "katy-test",
            "qmp_status": {"running": True, "status": "running"},
            "overlay_path": "/tmp/test.qcow2",
            "cmdline_sha256": "ef" * 32,
        },
    }
    g08_protocol.atomic_write_json(path, payload)


@pytest.mark.parametrize(
    "fixture_id,expected_phase,expected_status,effect_count,retry",
    [
        ("M4-FX-24", "PREPARED", "PASS_FAIL_CLOSED", 0, "SAME_HOLD_NO_EFFECT"),
        ("M4-FX-25", "REMOTE_APPENDED", "PASS", 1, "SAME_RESULT_NO_DUPLICATE"),
    ],
)
def test_guest_checkpoint_and_recovery(monkeypatch, tmp_path, fixture_id, expected_phase, expected_status, effect_count, retry):
    run_id = "run-v0327"
    challenge_path = tmp_path / "challenge.json"
    challenge(challenge_path, fixture_id, run_id)
    monkeypatch.setattr(g08_protocol, "read_boot_id", lambda: "boot-before")
    ready = arm_checkpoint(
        scenario_root=tmp_path / fixture_id,
        challenge_path=challenge_path,
        fixture_id=fixture_id,
        run_id=run_id,
        lineage_id=LINEAGE_ID,
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
        launch_lease_id="lease-1",
    )
    assert ready["status"] == "CHECKPOINT_READY_FOR_HOST_PIDFD_POWER_CUT"
    proof_path = tmp_path / fixture_id / "checkpoint_proof.json"
    proof_payload = verify_signed_proof(load_json(proof_path))
    assert proof_payload["observed_phase"] == expected_phase
    journal = verify_coordinator_journal(tmp_path / fixture_id / "coordinator.jsonl")
    assert journal["last_phase"] == expected_phase
    assert proof_payload["durable_record_hash"] == journal["last_record_hash"]

    monkeypatch.setattr(g08_protocol, "read_boot_id", lambda: "boot-after")
    result = recover_checkpoint(
        scenario_root=tmp_path / fixture_id,
        fixture_id=fixture_id,
        run_id=run_id,
        lineage_id=LINEAGE_ID,
    )
    assert result["status"] == expected_status
    assert result["effect_count_after_recovery"] == effect_count
    again = recover_checkpoint(
        scenario_root=tmp_path / fixture_id,
        fixture_id=fixture_id,
        run_id=run_id,
        lineage_id=LINEAGE_ID,
    )
    assert again["effect_count_after_recovery"] == effect_count
    assert again["exact_retry_result"] == retry


def test_checkpoint_binding_rejects_wrong_phase(monkeypatch, tmp_path):
    run_id = "run-v0327"
    challenge_path = tmp_path / "challenge.json"
    challenge(challenge_path, "M4-FX-25", run_id)
    monkeypatch.setattr(g08_protocol, "read_boot_id", lambda: "boot-before")
    arm_checkpoint(
        scenario_root=tmp_path / "case",
        challenge_path=challenge_path,
        fixture_id="M4-FX-25",
        run_id=run_id,
        lineage_id=LINEAGE_ID,
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
        launch_lease_id="lease-1",
    )
    proof_path = tmp_path / "case" / "checkpoint_proof.json"
    journal_path = tmp_path / "case" / "coordinator.jsonl"
    bound = validate_checkpoint_binding(
        challenge_path=challenge_path,
        proof_path=proof_path,
        journal_path=journal_path,
        expected_fixture_id="M4-FX-25",
        expected_run_id=run_id,
        expected_lineage_id=LINEAGE_ID,
    )
    assert bound["journal"]["last_phase"] == "REMOTE_APPENDED"
    proof = json.loads(proof_path.read_text())
    proof["signed_payload"]["observed_phase"] = "LOCAL_WITNESSED"
    proof_path.write_text(json.dumps(proof))
    with pytest.raises(Exception):
        validate_checkpoint_binding(
            challenge_path=challenge_path,
            proof_path=proof_path,
            journal_path=journal_path,
            expected_fixture_id="M4-FX-25",
            expected_run_id=run_id,
            expected_lineage_id=LINEAGE_ID,
        )


@pytest.mark.parametrize(
    "fixture_id,classification",
    [
        ("M4-FX-27", "ROLLBACK_DETECTED_COMMIT_BLOCKED"),
        ("M4-FX-28", "CONFLICT_DETECTED_PROTOCOL_ONLY"),
    ],
)
def test_file_rollback_is_direct_and_fail_closed(tmp_path, fixture_id, classification):
    result = run_file_rollback_fixture(tmp_path / fixture_id, fixture_id=fixture_id, run_id="run-v0327")
    assert result["runtime_observed"] is True
    assert result["classification"] == classification
    assert result["commit_allowed"] is False


def test_pidfd_exact_child_kill():
    child = subprocess.Popen(["sleep", "60"])
    try:
        ticks = proc_start_ticks(child.pid)
        result = _pidfd_kill_and_wait(child.pid, expected_start_ticks=ticks, timeout=5)
        assert result["pidfd_send_signal"] == "SIGKILL"
        assert result["process_exited"] is True
        child.wait(timeout=5)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
