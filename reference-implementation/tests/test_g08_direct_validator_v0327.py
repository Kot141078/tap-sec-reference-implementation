from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from tapsec.m4 import g08_protocol
from tapsec.m4.g08_protocol import LINEAGE_ID, arm_checkpoint, atomic_write_json, recover_checkpoint, run_file_rollback_fixture, sha256_file


def challenge(path: Path, fixture_id: str, run_id: str, ticks: int, nonce: str):
    atomic_write_json(
        path,
        {
            "schema_version": 2,
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "fixture_id": fixture_id,
            "expected_phase": {"M4-FX-24": "PREPARED", "M4-FX-25": "REMOTE_APPENDED"}[fixture_id],
            "nonce": nonce,
            "issued_at_epoch": time.time() - 1,
            "expires_at_epoch": time.time() + 300,
            "qemu_binding": {
                "pid": 1000 + ticks,
                "start_ticks": ticks,
                "start_nonce": nonce,
                "qmp_socket": f"/tmp/{fixture_id}.sock",
                "qmp_socket_dev": 1,
                "qmp_socket_inode": ticks,
                "qmp_name": "katy-v0327",
                "qmp_status": {"running": True, "status": "running"},
                "overlay_path": f"/tmp/{fixture_id}.qcow2",
                "cmdline_sha256": "ab" * 32,
            },
        },
    )


def build_case(monkeypatch, root: Path, fixture_id: str, run_id: str, ticks: int):
    case = root / "controller" / fixture_id
    case.mkdir(parents=True)
    c = case / "challenge.json"
    challenge(c, fixture_id, run_id, ticks, f"{ticks:064x}"[-64:])
    monkeypatch.setattr(g08_protocol, "read_boot_id", lambda: f"boot-before-{fixture_id}")
    scenario = root / "scenario" / fixture_id
    arm_checkpoint(
        scenario_root=scenario,
        challenge_path=c,
        fixture_id=fixture_id,
        run_id=run_id,
        lineage_id=LINEAGE_ID,
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
        launch_lease_id="lease-1",
    )
    (case / "checkpoint_proof.json").write_bytes((scenario / "checkpoint_proof.json").read_bytes())
    (case / "coordinator_journal.jsonl").write_bytes((scenario / "coordinator.jsonl").read_bytes())
    proof_hash = sha256_file(case / "checkpoint_proof.json")
    journal_hash = sha256_file(case / "coordinator_journal.jsonl")
    proof = json.loads((case / "checkpoint_proof.json").read_text())
    durable = proof["signed_payload"]["durable_record_hash"]
    binding = json.loads(c.read_text())["qemu_binding"]
    atomic_write_json(
        case / "controller_kill_proof.json",
        {
            "schema_version": 2,
            "status": "PASS",
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "fixture_id": fixture_id,
            "checkpoint_phase": {"M4-FX-24": "PREPARED", "M4-FX-25": "REMOTE_APPENDED"}[fixture_id],
            "controller_bound": True,
            "qmp_socket_bound": True,
            "qmp_unreachable_after_exit": True,
            "pidfd_opened": True,
            "pidfd_send_signal": "SIGKILL",
            "process_exited": True,
            "checkpoint_proof_hash": proof_hash,
            "journal_copy_hash": journal_hash,
            "durable_record_hash": durable,
            "qemu_binding": binding,
        },
    )
    if fixture_id == "M4-FX-25":
        consumed = case / "consumed" / "claim-test" / "checkpoint_proof.json"
        consumed.parent.mkdir(parents=True)
        (case / "checkpoint_proof.json").replace(consumed)
        kill_payload = json.loads((case / "controller_kill_proof.json").read_text())
        kill_payload["consumed_proof_relpath"] = consumed.relative_to(case).as_posix()
        atomic_write_json(case / "controller_kill_proof.json", kill_payload)

    atomic_write_json(
        case / "recovery_start_context.json",
        {
            "schema_version": 2,
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "fixture_id": fixture_id,
            "qemu_binding": {**binding, "start_ticks": ticks + 100, "start_nonce": "ff" * 32},
        },
    )
    monkeypatch.setattr(g08_protocol, "read_boot_id", lambda: f"boot-after-{fixture_id}")
    first = recover_checkpoint(scenario_root=scenario, fixture_id=fixture_id, run_id=run_id, lineage_id=LINEAGE_ID)
    second = recover_checkpoint(scenario_root=scenario, fixture_id=fixture_id, run_id=run_id, lineage_id=LINEAGE_ID)
    atomic_write_json(case / "recovery_result.json", first)
    atomic_write_json(case / "recovery_retry_result.json", second)


def test_direct_validator_builds_pass(monkeypatch, tmp_path):
    run_id = "run-v0327"
    root = tmp_path / "evidence"
    build_case(monkeypatch, root, "M4-FX-24", run_id, 100)
    build_case(monkeypatch, root, "M4-FX-25", run_id, 200)

    fx26 = root / "rollback" / "M4-FX-26"
    fx26.mkdir(parents=True)
    atomic_write_json(
        fx26 / "rollback_result.json",
        {
            "schema_version": 2,
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "fixture_id": "M4-FX-26",
            "runtime_observed": True,
            "local_generation": 1,
            "remote_generation": 2,
            "classification": "ROLLBACK_DETECTED_COMMIT_BLOCKED",
            "commit_allowed": False,
        },
    )
    atomic_write_json(
        fx26 / "host_overlay_identity.json",
        {
            "whole_primary_disk_rollback_executed": True,
            "old_primary_overlay_pre_boot_sha256": "a" * 64,
            "current_witness_overlay_pre_boot_sha256": "b" * 64,
            "predecessor_hash_unchanged": True,
            "host_clock_mutated": False,
        },
    )
    for fixture in ("M4-FX-27", "M4-FX-28"):
        result = run_file_rollback_fixture(root / "rollback" / fixture, fixture_id=fixture, run_id=run_id)
        # helper writes rollback_result.json already
        assert result["runtime_observed"] is True

    script = Path(__file__).parents[1] / "tools" / "validate_g08_direct_v0327.py"
    output = root / "G08_DIRECT_EVIDENCE.json"
    validation = root / "G08_VALIDATION.json"
    project = Path(__file__).parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project / "src")
    completed = subprocess.run(
        [sys.executable, str(script), str(root), "--run-id", run_id, "--output", str(output), "--validation-output", str(validation)],
        cwd=project,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(validation.read_text())["status"] == "PASS"
    assert json.loads(output.read_text())["status"] == "PASS"
