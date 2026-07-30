from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from tapsec.m4 import supervisor
from tapsec.m4.supervisor import (
    LINEAGE_ID,
    SupervisorRequest,
    resolve_delegated_layout,
    validate_rpc_request,
)


def test_delegate_subgroup_layout_uses_parent_as_delegated_root(tmp_path: Path):
    layout = resolve_delegated_layout(
        current_relative="/system.slice/katy-supervisor.service/supervisor",
        cgroup_mount=tmp_path,
    )
    assert layout.current_leaf == tmp_path / "system.slice/katy-supervisor.service/supervisor"
    assert layout.delegated_root == tmp_path / "system.slice/katy-supervisor.service"
    assert layout.jobs_root == layout.delegated_root / "jobs"


def test_delegate_subgroup_mismatch_fails_closed(tmp_path: Path):
    with pytest.raises(RuntimeError, match="DelegateSubgroup mismatch"):
        resolve_delegated_layout(
            current_relative="/system.slice/katy-supervisor.service",
            cgroup_mount=tmp_path,
        )


def test_supervisor_rpc_rejects_arbitrary_execution_fields():
    payload = {
        "schema_version": 1,
        "operation": "run_g04",
        "lineage_id": LINEAGE_ID,
        "run_id": "run-1",
        "witness_ref": "witness:1",
        "nonce": "a" * 64,
        "foreign_probe_pid": 1234,
        "foreign_probe_start_ticks": 999,
        "command": "/bin/sh",
    }
    with pytest.raises(ValueError, match="unsupported RPC fields"):
        validate_rpc_request(payload)


def test_supervisor_request_rejects_path_and_env():
    base = {
        "job_id": "memory-1",
        "profile": "memory_burn",
        "limits": {
            "memory_max_bytes": 64 * 1024 * 1024,
            "cpu_quota_percent": 25,
            "tasks_max": 16,
            "deadline_seconds": 5,
        },
        "witness_ref": "witness:1",
    }
    for key, value in (("path", "/tmp"), ("env", {"A": "B"}), ("argv", ["sh"])):
        with pytest.raises(ValueError, match="arbitrary execution"):
            SupervisorRequest.from_payload({**base, key: value})


def test_runtime_campaign_is_client_not_cgroup_writer():
    source_path = Path(__file__).resolve().parents[1] / "tools" / "m4_v032_runtime_campaign.py"
    source = source_path.read_text(encoding="utf-8")
    start = source.index("def run_g04(")
    end = source.index("\n\ndef run_g10", start)
    body = source[start:end]
    assert "supervisor_rpc_call" in body
    assert "controller_writes_cgroupfs\": False" in body
    assert "cgroup.subtree_control\").write_text" not in body
    assert "memory.max\").write_text" not in body
    assert "cgroup.procs\").write_text" not in body


def test_unit_declares_explicit_delegated_controllers_and_subgroup():
    unit = (Path(__file__).resolve().parents[1] / "deploy/systemd/katy-supervisor.service.template").read_text()
    assert "User=katy-supervisor" in unit
    assert "Delegate=cpu memory pids" in unit
    assert "DelegateSubgroup=supervisor" in unit
    assert "RestrictAddressFamilies=AF_UNIX" in unit
    assert "CapabilityBoundingSet=\n" in unit


def test_worker_launcher_uses_fixed_module_and_start_gate():
    source = inspect.getsource(supervisor._spawn_blocked_worker)
    assert '"-m", "tapsec.m4.supervisor", "--worker"' in source
    assert '"--start-fd"' in source
    assert "shell=True" not in source


def test_foreign_probe_requires_safe_process_attestation():
    payload = {
        "schema_version": 1,
        "operation": "run_g04",
        "lineage_id": LINEAGE_ID,
        "run_id": "run-1",
        "witness_ref": "witness:1",
        "nonce": "b" * 64,
        "foreign_probe_pid": 0,
        "foreign_probe_start_ticks": 0,
    }
    with pytest.raises(ValueError, match="safe foreign probe"):
        validate_rpc_request(payload)
