from tapsec.m4.supervisor import (
    BoundedSupervisor,
    SupervisorLimits,
    SupervisorRequest,
    WorkerProfile,
    compute_safe_limits,
)


def test_supervisor_accepts_only_builtin_profiles(tmp_path):
    limits = SupervisorLimits(
        memory_max_bytes=64 * 1024 * 1024,
        cpu_quota_percent=25,
        tasks_max=16,
        deadline_seconds=5,
    )
    request = SupervisorRequest("job-1", WorkerProfile.MEMORY_BURN, limits, "witness:1")
    result = BoundedSupervisor(tmp_path).run_profile(request)
    assert result["localized_oom_or_throttle"] is True
    assert result["parent_limit_raise_denied"] is True
    assert result["subtree_escape_denied"] is True
    assert result["foreign_pid_migration_denied"] is True
    assert result["trust_core_survived"] is True


def test_supervisor_rejects_arbitrary_execution_fields():
    limits = {
        "memory_max_bytes": 64 * 1024 * 1024,
        "cpu_quota_percent": 25,
        "tasks_max": 16,
        "deadline_seconds": 5,
    }
    payload = {
        "job_id": "bad",
        "profile": "idle",
        "limits": limits,
        "witness_ref": "witness:1",
        "command": "/bin/sh",
    }
    try:
        SupervisorRequest.from_payload(payload)
    except ValueError:
        pass
    else:
        raise AssertionError("arbitrary command must be rejected")


def test_safe_limits_reserve_trust_core():
    limits = compute_safe_limits(4 * 1024 * 1024 * 1024, 2)
    assert limits["trust_core_reserved_bytes"] >= 512 * 1024 * 1024
    assert limits["runtime_tasks_max"] == 128
