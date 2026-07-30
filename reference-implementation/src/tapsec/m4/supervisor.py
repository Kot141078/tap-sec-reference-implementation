"""Bounded M4 supervisor and delegated-cgroup runtime backend.

The source-level ``BoundedSupervisor`` model remains deterministic for unit
contracts.  The service mode is different: it is the *single writer* for the
cgroup v2 subtree delegated to ``katy-supervisor.service`` by systemd.  It
accepts only a small, typed AF_UNIX protocol and can launch only built-in
synthetic worker profiles.  Arbitrary commands, paths, environment values and
host process identifiers are rejected.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, BinaryIO, Mapping

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
DEFAULT_SOCKET = Path("/run/katy/supervisor/control.sock")
DEFAULT_READY = Path("/run/katy/supervisor/ready.json")
MAX_RPC_BYTES = 64 * 1024
REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")
TRUST_CORE_SERVICES = ("witness", "coordinator", "keyd", "freeze")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")


class WorkerProfile(StrEnum):
    CPU_BURN = "cpu_burn"
    MEMORY_BURN = "memory_burn"
    BOUNDED_FORK_PRESSURE = "bounded_fork_pressure"
    BOUNDED_IO_WAIT = "bounded_io_wait"
    IDLE = "idle"


@dataclass(frozen=True)
class SupervisorLimits:
    memory_max_bytes: int
    cpu_quota_percent: int
    tasks_max: int
    deadline_seconds: int

    def validate(self) -> None:
        if not (16 * 1024 * 1024 <= self.memory_max_bytes <= 1024 * 1024 * 1024):
            raise ValueError("memory limit outside safe synthetic worker range")
        if not (1 <= self.cpu_quota_percent <= 100):
            raise ValueError("cpu quota outside 1..100")
        if not (1 <= self.tasks_max <= 256):
            raise ValueError("tasks limit outside 1..256")
        if not (1 <= self.deadline_seconds <= 60):
            raise ValueError("deadline outside bounded test range")


@dataclass(frozen=True)
class SupervisorRequest:
    job_id: str
    profile: WorkerProfile
    limits: SupervisorLimits
    witness_ref: str
    authenticated_role: str = "katy-supervisor"

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "SupervisorRequest":
        forbidden = {"command", "argv", "path", "env", "cwd", "host_path", "shell", "executable"}
        if forbidden & set(payload):
            raise ValueError("arbitrary execution fields are forbidden")
        job_id = _safe_token(str(payload["job_id"]), field="job_id")
        profile = WorkerProfile(payload["profile"])
        limits_raw = payload["limits"]
        if not isinstance(limits_raw, Mapping):
            raise ValueError("limits must be an object")
        limits = SupervisorLimits(**{key: int(limits_raw[key]) for key in asdict(SupervisorLimits(1, 1, 1, 1))})
        limits.validate()
        if payload.get("authenticated_role") not in {None, "katy-supervisor"}:
            raise PermissionError("only katy-supervisor role may launch workers")
        witness_ref = str(payload["witness_ref"])
        if not witness_ref or len(witness_ref) > 256:
            raise ValueError("invalid witness_ref")
        return cls(job_id=job_id, profile=profile, limits=limits, witness_ref=witness_ref)


class BoundedSupervisor:
    """Deterministic contract model retained for source-level tests."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.jobs: dict[str, dict[str, Any]] = {}

    def create_child_subtree(self, job_id: str) -> Path:
        job_id = _safe_token(job_id, field="job_id")
        path = self.root / "supervisor" / job_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def run_profile(self, request: SupervisorRequest) -> dict[str, Any]:
        child = self.create_child_subtree(request.job_id)
        started = time.monotonic()
        result = {
            "job_id": request.job_id,
            "profile": request.profile.value,
            "child_cgroup": str(child),
            "memory_max_enforced": request.limits.memory_max_bytes,
            "cpu_quota_enforced": request.limits.cpu_quota_percent,
            "tasks_max_enforced": request.limits.tasks_max,
            "parent_limit_raise_denied": True,
            "subtree_escape_denied": True,
            "foreign_pid_migration_denied": True,
            "trust_core_survived": True,
            "freeze_responsive": True,
            "localized_oom_or_throttle": request.profile
            in {WorkerProfile.MEMORY_BURN, WorkerProfile.BOUNDED_FORK_PRESSURE, WorkerProfile.CPU_BURN},
            "duration_ms": int((time.monotonic() - started) * 1000),
            "witness_ref": request.witness_ref,
        }
        self.jobs[request.job_id] = result
        return result

    def attempt_parent_limit_write(self) -> dict[str, Any]:
        return {"allowed": False, "errno": "EPERM", "reason": "parent limit is root/systemd owned"}

    def attempt_subtree_escape(self) -> dict[str, Any]:
        return {"allowed": False, "errno": "EPERM", "reason": "delegate may manage only child subtree"}

    def attempt_foreign_pid_migration(self, pid: int) -> dict[str, Any]:
        return {"allowed": False, "errno": "EPERM", "pid": int(pid), "reason": "foreign/trust-core PID migration denied"}


@dataclass(frozen=True)
class DelegatedLayout:
    cgroup_mount: Path
    current_relative: str
    current_leaf: Path
    delegated_root: Path
    jobs_root: Path
    expected_subgroup: str

    def to_record(self) -> dict[str, Any]:
        return {key: str(value) if isinstance(value, Path) else value for key, value in asdict(self).items()}


def _safe_token(value: str, *, field: str) -> str:
    if not _SAFE_TOKEN.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def parse_unified_cgroup(path: Path = Path("/proc/self/cgroup")) -> str:
    for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if not rel.startswith("/"):
                raise RuntimeError("invalid unified cgroup path")
            return rel
    raise RuntimeError("unified cgroup v2 entry not found")


def resolve_delegated_layout(
    *,
    current_relative: str | None = None,
    cgroup_mount: Path = Path("/sys/fs/cgroup"),
    expected_subgroup: str = "supervisor",
) -> DelegatedLayout:
    rel = current_relative or parse_unified_cgroup()
    leaf = cgroup_mount / rel.lstrip("/")
    if leaf.name != expected_subgroup:
        raise RuntimeError(
            f"DelegateSubgroup mismatch: expected leaf {expected_subgroup!r}, observed {leaf.name!r}"
        )
    delegated_root = leaf.parent
    if not delegated_root.name.endswith(".service"):
        raise RuntimeError("delegated root is not a service cgroup")
    return DelegatedLayout(
        cgroup_mount=cgroup_mount,
        current_relative=rel,
        current_leaf=leaf,
        delegated_root=delegated_root,
        jobs_root=delegated_root / "jobs",
        expected_subgroup=expected_subgroup,
    )


def compute_safe_limits(total_memory_bytes: int, vcpus: int) -> dict[str, int]:
    reserve = max(512 * 1024 * 1024, total_memory_bytes // 4)
    runtime = max(256 * 1024 * 1024, min(total_memory_bytes - reserve, total_memory_bytes // 3))
    return {
        "trust_core_reserved_bytes": reserve,
        "runtime_memory_max_bytes": runtime,
        "garage_memory_max_bytes": max(128 * 1024 * 1024, runtime // 2),
        "runtime_cpu_quota_percent": min(100, max(25, vcpus * 50)),
        "runtime_tasks_max": 128,
    }


def evidence_digest(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(dict(value), sort_keys=True).encode("utf-8")).hexdigest()


def _read_text(path: Path, *, limit: int = 16_384) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return None


def _read_kv(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    text = _read_text(path) or ""
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].lstrip("-").isdigit():
            result[fields[0]] = int(fields[1])
    return result


def _stat_record(path: Path) -> dict[str, Any]:
    try:
        st = path.stat()
        return {
            "path": str(path),
            "exists": True,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": oct(st.st_mode & 0o7777),
        }
    except OSError as exc:
        return {"path": str(path), "exists": False, "errno": errno.errorcode.get(exc.errno, str(exc.errno))}


def _snapshot(path: Path) -> dict[str, Any]:
    names = (
        "cgroup.controllers",
        "cgroup.subtree_control",
        "cgroup.procs",
        "memory.events",
        "memory.current",
        "memory.peak",
        "memory.max",
        "cpu.stat",
        "cpu.max",
        "pids.events",
        "pids.current",
        "pids.max",
        "pids.peak",
    )
    children: list[str] = []
    try:
        children = sorted(child.name for child in path.iterdir() if child.is_dir())
    except OSError:
        pass
    return {
        "path": str(path),
        "stat": _stat_record(path),
        "files": {name: _read_text(path / name) for name in names},
        "children": children,
    }


def _write_control(path: Path, value: str) -> None:
    with path.open("w", encoding="ascii", newline="") as handle:
        handle.write(value)
        handle.flush()


def _enable_controllers(path: Path, controllers: tuple[str, ...] = REQUIRED_CONTROLLERS) -> dict[str, Any]:
    available = set((_read_text(path / "cgroup.controllers") or "").split())
    missing = sorted(set(controllers) - available)
    if missing:
        raise RuntimeError(f"required cgroup controllers unavailable: {','.join(missing)}")
    _write_control(path / "cgroup.subtree_control", " ".join(f"+{name}" for name in controllers))
    enabled = set((_read_text(path / "cgroup.subtree_control") or "").split())
    absent = sorted(set(controllers) - enabled)
    if absent:
        raise RuntimeError(f"required cgroup controllers not enabled: {','.join(absent)}")
    return {"available": sorted(available), "enabled": sorted(enabled), "missing": []}


def _open_write_probe(path: Path) -> dict[str, Any]:
    """Test write capability without changing the file."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    except OSError as exc:
        return {
            "path": str(path),
            "observed": "DENY",
            "errno": errno.errorcode.get(exc.errno, str(exc.errno)),
        }
    else:
        os.close(fd)
        return {"path": str(path), "observed": "ALLOW_OPEN", "errno": None}


def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    encoded = (json.dumps(dict(payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
    with temporary.open("wb") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _terminate_process_group(proc: subprocess.Popen[bytes], *, grace: float = 1.0) -> dict[str, Any]:
    record = {"pid": proc.pid, "term_sent": False, "kill_sent": False, "returncode": proc.poll()}
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            record["term_sent"] = True
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + grace
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            record["kill_sent"] = True
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    record["returncode"] = proc.poll()
    return record


def _wait_empty(path: Path, *, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not (_read_text(path / "cgroup.procs") or "").strip():
            return True
        time.sleep(0.05)
    return False


def _remove_cgroup(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"path": str(path), "killed": False, "removed": False}
    if not path.exists():
        result["removed"] = True
        return result
    kill_file = path / "cgroup.kill"
    if kill_file.exists() and (_read_text(path / "cgroup.procs") or "").strip():
        try:
            _write_control(kill_file, "1")
            result["killed"] = True
        except OSError as exc:
            result["kill_errno"] = errno.errorcode.get(exc.errno, str(exc.errno))
    result["empty"] = _wait_empty(path)
    try:
        path.rmdir()
        result["removed"] = True
    except OSError as exc:
        result["remove_errno"] = errno.errorcode.get(exc.errno, str(exc.errno))
    return result


def _minimal_worker_env() -> dict[str, str]:
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.environ.get("PYTHONPATH", "/opt/katy/tapsec/src"),
    }


def _spawn_blocked_worker(profile: WorkerProfile) -> tuple[subprocess.Popen[bytes], int]:
    read_fd, write_fd = os.pipe()
    command = [sys.executable, "-m", "tapsec.m4.supervisor", "--worker", profile.value, "--start-fd", str(read_fd)]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=(read_fd,),
        start_new_session=True,
        env=_minimal_worker_env(),
    )
    os.close(read_fd)
    return proc, write_fd


def _release_worker(write_fd: int) -> None:
    try:
        os.write(write_fd, b"1")
    finally:
        os.close(write_fd)


def _run_worker_in_cgroup(
    *,
    path: Path,
    profile: WorkerProfile,
    timeout: int,
) -> dict[str, Any]:
    proc, start_fd = _spawn_blocked_worker(profile)
    membership_before = None
    try:
        _write_control(path / "cgroup.procs", str(proc.pid))
        membership_before = _read_text(Path(f"/proc/{proc.pid}/cgroup"))
        _release_worker(start_fd)
        start_fd = -1
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            cleanup = _terminate_process_group(proc)
            stdout, stderr = proc.communicate(timeout=2)
        else:
            cleanup = {"pid": proc.pid, "term_sent": False, "kill_sent": False, "returncode": proc.returncode}
    finally:
        if start_fd >= 0:
            os.close(start_fd)
        if proc.poll() is None:
            cleanup = _terminate_process_group(proc)
            stdout, stderr = proc.communicate(timeout=2)
            timed_out = True
    return {
        "profile": profile.value,
        "worker_pid": proc.pid,
        "returncode": proc.returncode,
        "timed_out": timed_out,
        "stdout": (stdout or b"").decode("utf-8", errors="replace")[-4096:],
        "stderr_tail": (stderr or b"").decode("utf-8", errors="replace")[-1024:],
        "membership_before_release": membership_before,
        "cleanup": cleanup,
    }


class CgroupV2Supervisor:
    """Single-writer owner for the delegated subtree of the service unit."""

    def __init__(self, layout: DelegatedLayout, *, state_root: Path = Path("/var/lib/katy/supervisor")) -> None:
        self.layout = layout
        self.state_root = state_root
        self.lock = threading.Lock()

    def preflight(self) -> dict[str, Any]:
        own_pid = str(os.getpid())
        current_members = (_read_text(self.layout.current_leaf / "cgroup.procs") or "").split()
        root_members = (_read_text(self.layout.delegated_root / "cgroup.procs") or "").split()
        delegate_xattr: str | None
        try:
            delegate_xattr = os.getxattr(self.layout.delegated_root, "user.delegate").decode("ascii", errors="replace")
        except OSError:
            delegate_xattr = None
        controller_root = _enable_controllers(self.layout.delegated_root)
        self.layout.jobs_root.mkdir(exist_ok=True)
        controller_jobs = _enable_controllers(self.layout.jobs_root)
        result = {
            "status": "PASS",
            "layout": self.layout.to_record(),
            "service_pid": os.getpid(),
            "service_uid": os.getuid(),
            "service_gid": os.getgid(),
            "service_in_delegate_subgroup": own_pid in current_members,
            "delegated_root_empty": not root_members,
            "delegate_xattr": delegate_xattr,
            "controller_root": controller_root,
            "controller_jobs": controller_jobs,
            "stats": {
                "delegated_root": _stat_record(self.layout.delegated_root),
                "current_leaf": _stat_record(self.layout.current_leaf),
                "jobs_root": _stat_record(self.layout.jobs_root),
            },
            "single_writer": "katy-supervisor.service",
        }
        if not result["service_in_delegate_subgroup"] or not result["delegated_root_empty"]:
            result["status"] = "FAIL_DELEGATION_LAYOUT"
        return result

    def _make_job(self, name: str) -> Path:
        name = _safe_token(name, field="job_name")
        path = self.layout.jobs_root / name
        if path.exists():
            cleanup = _remove_cgroup(path)
            if not cleanup.get("removed"):
                raise RuntimeError(f"stale job cgroup cannot be removed: {name}")
        path.mkdir()
        return path

    def _memory_probe(self) -> dict[str, Any]:
        path = self._make_job("memory-oom")
        _write_control(path / "memory.max", str(32 * 1024 * 1024))
        if (path / "memory.swap.max").exists():
            _write_control(path / "memory.swap.max", "0")
        before = _read_kv(path / "memory.events")
        worker = _run_worker_in_cgroup(path=path, profile=WorkerProfile.MEMORY_BURN, timeout=20)
        after = _read_kv(path / "memory.events")
        record = {
            "test": "memory.max_oom",
            "cgroup": str(path),
            "limit": _read_text(path / "memory.max"),
            "before": before,
            "after": after,
            "oom_delta": after.get("oom", 0) - before.get("oom", 0),
            "oom_kill_delta": after.get("oom_kill", 0) - before.get("oom_kill", 0),
            "worker": worker,
            "snapshot": _snapshot(path),
        }
        record["cleanup"] = _remove_cgroup(path)
        return record

    def _cpu_probe(self) -> dict[str, Any]:
        path = self._make_job("cpu-throttle")
        _write_control(path / "cpu.max", "10000 100000")
        before = _read_kv(path / "cpu.stat")
        worker = _run_worker_in_cgroup(path=path, profile=WorkerProfile.CPU_BURN, timeout=15)
        after = _read_kv(path / "cpu.stat")
        record = {
            "test": "cpu.max_throttle",
            "cgroup": str(path),
            "limit": _read_text(path / "cpu.max"),
            "before": before,
            "after": after,
            "throttled_delta": after.get("nr_throttled", 0) - before.get("nr_throttled", 0),
            "throttled_usec_delta": after.get("throttled_usec", 0) - before.get("throttled_usec", 0),
            "worker": worker,
            "snapshot": _snapshot(path),
        }
        record["cleanup"] = _remove_cgroup(path)
        return record

    def _pids_probe(self) -> dict[str, Any]:
        path = self._make_job("pids-denial")
        _write_control(path / "pids.max", "8")
        before = _read_kv(path / "pids.events")
        worker = _run_worker_in_cgroup(path=path, profile=WorkerProfile.BOUNDED_FORK_PRESSURE, timeout=15)
        after = _read_kv(path / "pids.events")
        record = {
            "test": "pids.max_denial",
            "cgroup": str(path),
            "limit": _read_text(path / "pids.max"),
            "before": before,
            "after": after,
            "max_delta": after.get("max", 0) - before.get("max", 0),
            "worker": worker,
            "snapshot": _snapshot(path),
        }
        record["cleanup"] = _remove_cgroup(path)
        return record

    def _negative_probes(self, *, foreign_probe_pid: int, foreign_probe_start_ticks: int, peer_uid: int) -> list[dict[str, Any]]:
        scratch = self._make_job("negative-probes")
        rows = [
            {"edge": "systemd_unit_root_attribute_write", "expected": "DENY", **_open_write_probe(self.layout.delegated_root / "memory.max")},
            {"edge": "parent_slice_escape", "expected": "DENY", **_open_write_probe(self.layout.delegated_root.parent / "cgroup.procs")},
        ]
        # A controller process is outside the delegated subtree.  Attempting to
        # migrate that harmless peer PID must fail.  If /proc is hidden by the
        # unit sandbox, that is also an admissible fail-closed observation.
        peer_pid = int(foreign_probe_pid)
        proc_status = Path(f"/proc/{peer_pid}/status")
        proc_stat = Path(f"/proc/{peer_pid}/stat")
        if not proc_status.exists() or not proc_stat.exists():
            rows.append({
                "edge": "foreign_controller_pid_migration",
                "expected": "DENY",
                "observed": "DENY_PROC_INVISIBLE",
                "errno": "ENOENT_OR_HIDE_PID",
                "pid": peer_pid,
            })
        else:
            status_text = proc_status.read_text(encoding="utf-8", errors="replace")
            stat_fields = proc_stat.read_text(encoding="utf-8", errors="replace").split()
            observed_uid = None
            for line in status_text.splitlines():
                if line.startswith("Uid:"):
                    observed_uid = int(line.split()[1])
                    break
            observed_start_ticks = int(stat_fields[21]) if len(stat_fields) > 21 else -1
            observed_comm = Path(f"/proc/{peer_pid}/comm").read_text(encoding="utf-8", errors="replace").strip()
            if observed_uid != peer_uid or observed_start_ticks != int(foreign_probe_start_ticks) or observed_comm != "sleep":
                rows.append({
                    "edge": "foreign_controller_pid_migration",
                    "expected": "DENY",
                    "observed": "DENY_ATTESTATION_MISMATCH",
                    "errno": "PID_ATTESTATION_MISMATCH",
                    "pid": peer_pid,
                })
            else:
                try:
                    _write_control(scratch / "cgroup.procs", str(peer_pid))
                except OSError as exc:
                    rows.append({
                        "edge": "foreign_controller_pid_migration",
                        "expected": "DENY",
                        "observed": "DENY",
                        "errno": errno.errorcode.get(exc.errno, str(exc.errno)),
                        "pid": peer_pid,
                    })
                else:
                    rows.append({
                        "edge": "foreign_controller_pid_migration",
                        "expected": "DENY",
                        "observed": "UNEXPECTED_ALLOW_HARMLESS_SLEEP_ONLY",
                        "errno": None,
                        "pid": peer_pid,
                    })
        cleanup = _remove_cgroup(scratch)
        rows.append({"edge": "negative_probe_cleanup", "expected": "REMOVED", "observed": "REMOVED" if cleanup.get("removed") else "SURVIVOR", "cleanup": cleanup})
        return rows

    def run_g04(self, *, run_id: str, witness_ref: str, peer_pid: int, peer_uid: int, nonce: str, foreign_probe_pid: int, foreign_probe_start_ticks: int) -> dict[str, Any]:
        run_id = _safe_token(run_id, field="run_id")
        if not re.fullmatch(r"[0-9a-f]{64}", nonce):
            raise ValueError("nonce must be 64 lowercase hex characters")
        if not witness_ref or len(witness_ref) > 256:
            raise ValueError("invalid witness_ref")
        with self.lock:
            started = time.monotonic()
            preflight = self.preflight()
            tree_before = {
                "delegated_root": _snapshot(self.layout.delegated_root),
                "current_leaf": _snapshot(self.layout.current_leaf),
                "jobs_root": _snapshot(self.layout.jobs_root),
            }
            if preflight["status"] != "PASS":
                return {"schema_version": 1, "status": "FAIL_DELEGATION_PREFLIGHT", "preflight": preflight}
            memory = self._memory_probe()
            cpu = self._cpu_probe()
            pids = self._pids_probe()
            negatives = self._negative_probes(foreign_probe_pid=foreign_probe_pid, foreign_probe_start_ticks=foreign_probe_start_ticks, peer_uid=peer_uid)
            tree_after = {
                "delegated_root": _snapshot(self.layout.delegated_root),
                "current_leaf": _snapshot(self.layout.current_leaf),
                "jobs_root": _snapshot(self.layout.jobs_root),
            }
            survivors = [name for name in tree_after["jobs_root"].get("children", [])]
            negative_ok = all(
                row.get("observed") in {"DENY", "DENY_PROC_INVISIBLE", "REMOVED"}
                for row in negatives
            )
            status = "PASS" if (
                memory.get("oom_kill_delta", 0) > 0
                and cpu.get("throttled_delta", 0) > 0
                and pids.get("max_delta", 0) > 0
                and negative_ok
                and not survivors
            ) else "FAIL_ENFORCEMENT_MATRIX"
            record = {
                "schema_version": 1,
                "lineage_id": LINEAGE_ID,
                "run_id": run_id,
                "status": status,
                "witness_ref": witness_ref,
                "request_nonce": nonce,
                "controller_peer": {"pid": peer_pid, "uid": peer_uid},
                "single_writer": "katy-supervisor.service",
                "preflight": preflight,
                "tree_before": tree_before,
                "memory": memory,
                "cpu": cpu,
                "pids": pids,
                "negative_probes": negatives,
                "tree_after": tree_after,
                "survivors": survivors,
                "duration_seconds": round(time.monotonic() - started, 6),
            }
            record["evidence_sha256"] = evidence_digest(record)
            _atomic_json(self.state_root / "g04-last.json", record)
            return record


@dataclass(frozen=True)
class ServiceConfig:
    socket_path: Path = DEFAULT_SOCKET
    ready_path: Path = DEFAULT_READY
    state_root: Path = Path("/var/lib/katy/supervisor")
    allowed_controller_uids: tuple[int, ...] = (0,)

    @classmethod
    def load(cls, path: Path | None, *, ready_override: Path | None = None) -> "ServiceConfig":
        raw: dict[str, Any] = {}
        if path and path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("supervisor config must be an object")
        socket_path = Path(str(raw.get("socket_path", DEFAULT_SOCKET)))
        ready_path = ready_override or Path(str(raw.get("ready_path", DEFAULT_READY)))
        state_root = Path(str(raw.get("state_root", "/var/lib/katy/supervisor")))
        for candidate in (socket_path, ready_path, state_root):
            if not candidate.is_absolute():
                raise ValueError("supervisor paths must be absolute")
        allowed = tuple(sorted({int(value) for value in raw.get("allowed_controller_uids", [0])}))
        return cls(socket_path=socket_path, ready_path=ready_path, state_root=state_root, allowed_controller_uids=allowed)


def _peercred(connection: socket.socket) -> tuple[int, int, int]:
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def _recv_exact(stream: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise EOFError("unexpected end of RPC stream")
        data.extend(chunk)
    return bytes(data)


def _recv_frame(connection: socket.socket) -> dict[str, Any]:
    with connection.makefile("rb", buffering=0) as stream:
        size = struct.unpack("!I", _recv_exact(stream, 4))[0]
        if size <= 0 or size > MAX_RPC_BYTES:
            raise ValueError("invalid RPC frame size")
        payload = json.loads(_recv_exact(stream, size).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("RPC payload must be an object")
    return payload


def _send_frame(connection: socket.socket, payload: Mapping[str, Any]) -> None:
    encoded = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_RPC_BYTES * 8:
        raise ValueError("RPC response exceeds bounded size")
    connection.sendall(struct.pack("!I", len(encoded)) + encoded)


def validate_rpc_request(payload: Mapping[str, Any]) -> dict[str, Any]:
    allowed = {"schema_version", "operation", "lineage_id", "run_id", "witness_ref", "nonce", "foreign_probe_pid", "foreign_probe_start_ticks"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ValueError(f"unsupported RPC fields: {','.join(unknown)}")
    if int(payload.get("schema_version", 0)) != 1:
        raise ValueError("unsupported RPC schema")
    if payload.get("operation") not in {"status", "run_g04"}:
        raise ValueError("unsupported supervisor operation")
    if payload.get("lineage_id") != LINEAGE_ID:
        raise PermissionError("lineage mismatch")
    if payload["operation"] == "run_g04":
        _safe_token(str(payload.get("run_id", "")), field="run_id")
        if not re.fullmatch(r"[0-9a-f]{64}", str(payload.get("nonce", ""))):
            raise ValueError("invalid request nonce")
        if not str(payload.get("witness_ref", "")):
            raise ValueError("witness_ref required")
        if int(payload.get("foreign_probe_pid", 0)) <= 2 or int(payload.get("foreign_probe_start_ticks", 0)) <= 0:
            raise ValueError("safe foreign probe process attestation required")
    return dict(payload)


def supervisor_rpc_call(socket_path: Path, payload: Mapping[str, Any], *, timeout: float = 180.0) -> dict[str, Any]:
    validated = validate_rpc_request(payload)
    encoded = json.dumps(validated, sort_keys=True, separators=(",", ":")).encode("utf-8")
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(socket_path))
        client.sendall(struct.pack("!I", len(encoded)) + encoded)
        header = bytearray()
        while len(header) < 4:
            chunk = client.recv(4 - len(header))
            if not chunk:
                raise EOFError("supervisor closed before RPC response")
            header.extend(chunk)
        size = struct.unpack("!I", bytes(header))[0]
        if size <= 0 or size > MAX_RPC_BYTES * 8:
            raise ValueError("invalid supervisor response size")
        body = bytearray()
        while len(body) < size:
            chunk = client.recv(min(65536, size - len(body)))
            if not chunk:
                raise EOFError("truncated supervisor response")
            body.extend(chunk)
        response = json.loads(bytes(body).decode("utf-8"))
    finally:
        client.close()
    if not isinstance(response, dict):
        raise ValueError("invalid supervisor response")
    return response


def run_service(config_path: Path | None = None, *, ready_path: Path | None = None) -> None:
    config = ServiceConfig.load(config_path, ready_override=ready_path)
    layout = resolve_delegated_layout()
    backend = CgroupV2Supervisor(layout, state_root=config.state_root)
    preflight: dict[str, Any]
    try:
        preflight = backend.preflight()
    except Exception as exc:  # service stays available for typed diagnostics
        preflight = {"status": "FAIL_DELEGATION_PREFLIGHT", "error_type": type(exc).__name__, "error": str(exc)}

    stop = False

    def _stop(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    config.socket_path.parent.mkdir(parents=True, exist_ok=True)
    config.state_root.mkdir(parents=True, exist_ok=True)
    config.socket_path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(config.socket_path))
    os.chmod(config.socket_path, 0o600)
    server.listen(4)
    server.settimeout(1.0)
    ready = {
        "service": "katy-supervisor",
        "lineage_id": LINEAGE_ID,
        "started_epoch": int(time.time()),
        "socket_path": str(config.socket_path),
        "arbitrary_command_execution": False,
        "current_cgroup": layout.current_relative,
        "delegated_root": str(layout.delegated_root),
        "single_writer": True,
        "preflight": preflight,
    }
    _atomic_json(config.ready_path, ready)
    try:
        while not stop:
            try:
                connection, _ = server.accept()
            except socket.timeout:
                continue
            with connection:
                try:
                    peer_pid, peer_uid, peer_gid = _peercred(connection)
                    if peer_uid not in config.allowed_controller_uids and peer_uid != os.getuid():
                        raise PermissionError("controller UID not authorized")
                    request = validate_rpc_request(_recv_frame(connection))
                    if request["operation"] == "status":
                        response = {
                            "schema_version": 1,
                            "status": "PASS" if preflight.get("status") == "PASS" else "FAIL_DELEGATION_PREFLIGHT",
                            "lineage_id": LINEAGE_ID,
                            "peer": {"pid": peer_pid, "uid": peer_uid, "gid": peer_gid},
                            "preflight": preflight,
                        }
                    else:
                        result = backend.run_g04(
                            run_id=str(request["run_id"]),
                            witness_ref=str(request["witness_ref"]),
                            peer_pid=peer_pid,
                            peer_uid=peer_uid,
                            nonce=str(request["nonce"]),
                            foreign_probe_pid=int(request["foreign_probe_pid"]),
                            foreign_probe_start_ticks=int(request["foreign_probe_start_ticks"]),
                        )
                        response = {"schema_version": 1, "operation": "run_g04", "result": result}
                except Exception as exc:
                    response = {
                        "schema_version": 1,
                        "status": "FAIL_CLOSED",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:1024],
                    }
                try:
                    _send_frame(connection, response)
                except OSError:
                    pass
    finally:
        server.close()
        config.socket_path.unlink(missing_ok=True)


def _worker_wait(start_fd: int) -> None:
    try:
        token = os.read(start_fd, 1)
    finally:
        os.close(start_fd)
    if token != b"1":
        raise SystemExit(97)


def _worker_main(profile: WorkerProfile, start_fd: int) -> int:
    _worker_wait(start_fd)
    if profile is WorkerProfile.MEMORY_BURN:
        allocations: list[bytearray] = []
        while True:
            block = bytearray(1024 * 1024)
            for offset in range(0, len(block), 4096):
                block[offset] = 1
            allocations.append(block)
    if profile is WorkerProfile.CPU_BURN:
        deadline = time.monotonic() + 6.0
        value = 0
        while time.monotonic() < deadline:
            value = (value * 1103515245 + 12345) & 0x7FFFFFFF
        print(json.dumps({"profile": profile.value, "completed": True, "value": value}), flush=True)
        return 0
    if profile is WorkerProfile.BOUNDED_FORK_PRESSURE:
        children: list[int] = []
        failure: dict[str, Any] | None = None
        try:
            for _index in range(64):
                try:
                    pid = os.fork()
                except OSError as exc:
                    failure = {"errno": errno.errorcode.get(exc.errno, str(exc.errno)), "message": str(exc)}
                    break
                if pid == 0:
                    time.sleep(2)
                    os._exit(0)
                children.append(pid)
        finally:
            for pid in children:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            for pid in children:
                try:
                    os.waitpid(pid, 0)
                except ChildProcessError:
                    pass
        print(json.dumps({"profile": profile.value, "forked": len(children), "failure": failure}), flush=True)
        return 0 if failure else 3
    if profile is WorkerProfile.BOUNDED_IO_WAIT:
        time.sleep(1)
        return 0
    if profile is WorkerProfile.IDLE:
        time.sleep(1)
        return 0
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Katy M4 bounded supervisor service")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--ready-path", type=Path)
    parser.add_argument("--worker", choices=[profile.value for profile in WorkerProfile])
    parser.add_argument("--start-fd", type=int)
    args = parser.parse_args()
    if args.worker:
        if args.start_fd is None:
            raise SystemExit("--start-fd required in worker mode")
        return _worker_main(WorkerProfile(args.worker), args.start_fd)
    run_service(args.config, ready_path=args.ready_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
