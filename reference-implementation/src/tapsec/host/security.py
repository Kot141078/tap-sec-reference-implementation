from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import os
import platform
import resource
import socket
import stat
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..services.config import HostHardeningConfig


PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO_BASE = 0x00050000
SCMP_CMP_EQ = 4


class HostHardeningError(RuntimeError):
    pass


@dataclass(frozen=True)
class HostSecurityStatus:
    uid: int
    gid: int
    groups: list[int]
    no_new_privs: bool
    seccomp_mode: int
    dumpable: int | None
    capability_effective_hex: str | None
    rlimits: dict[str, tuple[int, int]]
    isolation_profile: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class _ScmpArgCmp(ctypes.Structure):
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _prctl(option: int, arg2: int = 0, arg3: int = 0, arg4: int = 0, arg5: int = 0) -> int:
    libc = _libc()
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    rc = libc.prctl(option, arg2, arg3, arg4, arg5)
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return rc


def set_no_new_privs() -> None:
    _prctl(PR_SET_NO_NEW_PRIVS, 1)


def get_no_new_privs() -> bool:
    return bool(_prctl(PR_GET_NO_NEW_PRIVS))


def set_dumpable_zero() -> None:
    _prctl(PR_SET_DUMPABLE, 0)


def _status_value(name: str) -> str | None:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith(name + ":"):
                return line.split(":", 1)[1].strip()
    except OSError:
        return None
    return None


def seccomp_mode() -> int:
    raw = _status_value("Seccomp")
    return int(raw) if raw is not None else -1


def dumpable_value() -> int | None:
    raw = _status_value("CoreDumping")
    if raw is None:
        return None
    return int(raw)


def effective_capabilities_hex() -> str | None:
    return _status_value("CapEff")


def _seccomp_library() -> ctypes.CDLL:
    name = ctypes.util.find_library("seccomp")
    if not name:
        raise HostHardeningError("libseccomp is unavailable")
    lib = ctypes.CDLL(name, use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_ScmpArgCmp),
    ]
    lib.seccomp_rule_add_array.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    return lib


def install_seccomp_denylist() -> dict[str, Any]:
    """Install a deliberately narrow blacklist while retaining AF_UNIX IPC.

    This is a reference hardening layer, not a complete syscall allowlist. It
    blocks privilege-management and host-topology syscalls and denies creation
    of Internet and netlink sockets while allowing local AF_UNIX sockets.
    """

    lib = _seccomp_library()
    ctx = lib.seccomp_init(SCMP_ACT_ALLOW)
    if not ctx:
        raise HostHardeningError("seccomp_init failed")
    action = SCMP_ACT_ERRNO_BASE | errno.EPERM
    blocked: list[str] = []
    missing: list[str] = []
    syscall_names = [
        "execve",
        "execveat",
        "ptrace",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "unshare",
        "setns",
        "bpf",
        "keyctl",
        "add_key",
        "request_key",
        "kexec_load",
        "open_by_handle_at",
        "init_module",
        "finit_module",
        "delete_module",
        "reboot",
        "swapon",
        "swapoff",
    ]
    try:
        for name in syscall_names:
            nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if nr < 0:
                missing.append(name)
                continue
            rc = lib.seccomp_rule_add(ctx, action, nr, 0)
            if rc < 0:
                raise HostHardeningError(f"seccomp rule failed for {name}: {-rc}")
            blocked.append(name)
        socket_nr = lib.seccomp_syscall_resolve_name(b"socket")
        if socket_nr < 0:
            raise HostHardeningError("cannot resolve socket syscall")
        denied_families = [socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK]
        for family in denied_families:
            comparison = _ScmpArgCmp(0, SCMP_CMP_EQ, int(family), 0)
            rc = lib.seccomp_rule_add_array(
                ctx,
                action,
                socket_nr,
                1,
                ctypes.byref(comparison),
            )
            if rc < 0:
                raise HostHardeningError(
                    f"seccomp socket-family rule failed family={family}: {-rc}"
                )
        rc = lib.seccomp_load(ctx)
        if rc < 0:
            raise HostHardeningError(f"seccomp_load failed: {-rc}")
    finally:
        lib.seccomp_release(ctx)
    if seccomp_mode() != 2:
        raise HostHardeningError("seccomp filter did not enter filter mode")
    return {
        "profile": "tapsec-service-denylist-v1",
        "blocked_syscalls": blocked,
        "unavailable_syscalls": missing,
        "denied_socket_families": ["AF_INET", "AF_INET6", "AF_NETLINK"],
        "allowed_transport": "AF_UNIX",
    }


_RLIMIT_MAP = {
    "core": resource.RLIMIT_CORE,
    "nofile": resource.RLIMIT_NOFILE,
    "nproc": resource.RLIMIT_NPROC,
    "fsize": resource.RLIMIT_FSIZE,
    "as": resource.RLIMIT_AS,
    "memlock": resource.RLIMIT_MEMLOCK,
}


def apply_rlimits(values: dict[str, int]) -> dict[str, tuple[int, int]]:
    applied: dict[str, tuple[int, int]] = {}
    for name, value in values.items():
        if name not in _RLIMIT_MAP:
            raise HostHardeningError(f"unsupported rlimit {name!r}")
        limit = int(value)
        resource.setrlimit(_RLIMIT_MAP[name], (limit, limit))
        applied[name] = tuple(int(v) for v in resource.getrlimit(_RLIMIT_MAP[name]))
    return applied


def inspect_security_status(config: HostHardeningConfig) -> HostSecurityStatus:
    limits = {
        name: tuple(int(v) for v in resource.getrlimit(kind))
        for name, kind in _RLIMIT_MAP.items()
    }
    return HostSecurityStatus(
        uid=os.getuid(),
        gid=os.getgid(),
        groups=sorted(os.getgroups()),
        no_new_privs=get_no_new_privs(),
        seccomp_mode=seccomp_mode(),
        dumpable=dumpable_value(),
        capability_effective_hex=effective_capabilities_hex(),
        rlimits=limits,
        isolation_profile=config.isolation_profile,
    )


def apply_service_hardening(config: HostHardeningConfig) -> HostSecurityStatus:
    if config.expected_uid is not None and os.getuid() != config.expected_uid:
        raise HostHardeningError(
            f"service UID mismatch: actual={os.getuid()} expected={config.expected_uid}"
        )
    if config.expected_gid is not None and os.getgid() != config.expected_gid:
        raise HostHardeningError(
            f"service GID mismatch: actual={os.getgid()} expected={config.expected_gid}"
        )
    if config.set_dumpable_zero:
        set_dumpable_zero()
    if config.require_no_new_privs:
        set_no_new_privs()
        if not get_no_new_privs():
            raise HostHardeningError("no_new_privs could not be established")
    apply_rlimits(config.rlimits)
    if config.require_seccomp:
        install_seccomp_denylist()
    status = inspect_security_status(config)
    if config.require_seccomp and status.seccomp_mode != 2:
        raise HostHardeningError("seccomp filter is not active")
    return status


def _probe_command(command: list[str]) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            text=True,
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "UNAVAILABLE", "error": str(exc), "command": command}
    return {
        "status": "PASS" if completed.returncode == 0 else "BLOCKED",
        "returncode": completed.returncode,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
        "command": command,
    }


def probe_host_features() -> dict[str, Any]:
    cgroup = Path("/sys/fs/cgroup")
    controllers = []
    if (cgroup / "cgroup.controllers").exists():
        controllers = (cgroup / "cgroup.controllers").read_text().split()
    tpm_paths = [path for path in (Path("/dev/tpmrm0"), Path("/dev/tpm0")) if path.exists()]
    landlock = _probe_command([
        "setpriv",
        "--no-new-privs",
        "--landlock-access",
        "fs:write-file",
        "true",
    ])
    user_namespace = _probe_command([
        "unshare",
        "--user",
        "--map-root-user",
        "true",
    ])
    mount_namespace = _probe_command(["unshare", "--mount", "true"])
    return {
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "uid": os.getuid(),
            "gid": os.getgid(),
        },
        "so_peercred": {
            "available": hasattr(socket, "SO_PEERCRED"),
            "claim": "kernel-derived peer PID/UID/GID on connected AF_UNIX sockets",
        },
        "no_new_privs": {"available": True, "current": get_no_new_privs()},
        "seccomp": {
            "library": ctypes.util.find_library("seccomp"),
            "current_mode": seccomp_mode(),
            "available": ctypes.util.find_library("seccomp") is not None,
        },
        "landlock": {**landlock, "enforced_for_services": False},
        "namespaces": {
            "user": user_namespace,
            "mount": mount_namespace,
        },
        "cgroup_v2": {
            "mounted": (cgroup / "cgroup.controllers").exists(),
            "controllers": controllers,
            "writable": os.access(cgroup / "cgroup.subtree_control", os.W_OK),
            "status": (
                "AVAILABLE" if os.access(cgroup / "cgroup.subtree_control", os.W_OK)
                else "BLOCKED_READ_ONLY_OR_DELEGATION_ABSENT"
            ),
            "enforced_for_services": False,
        },
        "hardware_key_custody": {
            "tpm_devices": [str(path) for path in tpm_paths],
            "status": "AVAILABLE_UNVALIDATED" if tpm_paths else "UNAVAILABLE",
            "claim": False,
        },
        "systemd": {
            "systemd_analyze": shutil_which("systemd-analyze"),
            "pid1_is_systemd": Path("/proc/1/comm").read_text().strip() == "systemd",
        },
    }


def shutil_which(command: str) -> str | None:
    from shutil import which

    return which(command)


def write_probe(path: Path) -> dict[str, Any]:
    result = probe_host_features()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
