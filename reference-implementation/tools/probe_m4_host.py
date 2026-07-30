#!/usr/bin/env python3
"""Read-only M4 topology probe.

The probe intentionally records capability presence separately from an
enforcement verdict.  It never reads service environments, private databases,
keys, prompts, or memory belonging to another lineage.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
DEFAULT_MARKER = Path("/etc/katy/m4-guest-marker.json")
SUPPORTED_VM_TOPOLOGIES = {
    "KVM_LIBVIRT_GUEST": {"kvm"},
    "QEMU_TCG": {"qemu"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_command(command: list[str], timeout: int = 5) -> dict[str, Any]:
    executable = shutil.which(command[0])
    if executable is None:
        return {
            "command": command,
            "available": False,
            "returncode": None,
            "stdout": "",
            "stderr": "command unavailable",
        }
    try:
        completed = subprocess.run(
            [executable, *command[1:]],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "command": command,
            "available": True,
            "returncode": 124,
            "stdout": "",
            "stderr": type(exc).__name__,
        }
    return {
        "command": command,
        "available": True,
        "returncode": completed.returncode,
        "stdout": completed.stdout.strip()[:8192],
        "stderr": completed.stderr.strip()[:4096],
    }


def read_text_metadata(path: Path, limit: int = 8192) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit].strip()
    except (OSError, UnicodeError):
        return None


def guest_marker(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": str(path),
        "exists": path.is_file(),
        "verified": False,
        "reason": "MARKER_MISSING",
    }
    if not path.is_file():
        return result
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["reason"] = f"MARKER_INVALID:{type(exc).__name__}"
        return result
    def is_uuid(value: Any) -> bool:
        try:
            UUID(value)
        except (ValueError, TypeError, AttributeError):
            return False
        return isinstance(value, str)

    exact = (
        payload.get("lineage_id") == LINEAGE_ID
        and payload.get("entity_name") == "Katy"
        and payload.get("destructive_test_subject") is True
        and payload.get("topology") in SUPPORTED_VM_TOPOLOGIES
        and is_uuid(payload.get("node_id"))
        and is_uuid(payload.get("guest_disk_uuid"))
    )
    result.update(
        {
            "verified": exact,
            "reason": None if exact else "MARKER_BINDING_MISMATCH",
            "topology": payload.get("topology"),
            "node_id_present": is_uuid(payload.get("node_id")),
            "guest_disk_uuid_present": is_uuid(payload.get("guest_disk_uuid")),
        }
    )
    return result


def memory_bytes() -> int | None:
    text = read_text_metadata(Path("/proc/meminfo"))
    if text is None:
        return None
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            try:
                return int(line.split()[1]) * 1024
            except (IndexError, ValueError):
                return None
    return None


def calculate_budgets(total_memory: int | None, cpus: int) -> dict[str, Any]:
    if not total_memory or total_memory < 1024**3:
        return {
            "status": "BLOCKED_INSUFFICIENT_RESOURCE_INVENTORY",
            "basis_memory_bytes": total_memory,
            "basis_cpu_count": cpus,
        }
    root = max(768 * 1024**2, min(int(total_memory * 0.60), 8 * 1024**3))
    trust = max(384 * 1024**2, int(root * 0.35))
    runtime = max(256 * 1024**2, int(root * 0.40))
    garage = max(128 * 1024**2, root - trust - runtime)
    return {
        "status": "CALCULATED_NOT_ENFORCED",
        "basis_memory_bytes": total_memory,
        "basis_cpu_count": cpus,
        "root_memory_max_bytes": root,
        "trust_memory_low_bytes": min(trust // 2, 512 * 1024**2),
        "trust_memory_max_bytes": trust,
        "runtime_memory_max_bytes": runtime,
        "garage_memory_max_bytes": garage,
        "root_cpu_quota_percent": max(100, min(cpus * 80, 800)),
        "garage_cpu_quota_percent": max(25, min(cpus * 20, 200)),
        "root_tasks_max": max(512, min(cpus * 512, 8192)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("physical-host", "katy-guest"), required=True)
    parser.add_argument("--katy-marker", type=Path, default=DEFAULT_MARKER)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, default=Path("evidence/m4_host_probe.json"))
    args = parser.parse_args()

    pid1_comm = read_text_metadata(Path("/proc/1/comm"))
    pid1_exe: str | None
    try:
        pid1_exe = os.readlink("/proc/1/exe")
    except OSError:
        pid1_exe = None

    virtualization = safe_command(["systemd-detect-virt"])
    systemd_version = safe_command(["systemd", "--version"])
    marker = guest_marker(args.katy_marker)
    cpu_count = os.cpu_count() or 1
    total_memory = memory_bytes()
    is_systemd_pid1 = pid1_comm == "systemd"
    observed_virtualization = str(virtualization.get("stdout", "")).casefold()
    topology = str(marker.get("topology", ""))
    virtualization_matches = observed_virtualization in SUPPORTED_VM_TOPOLOGIES.get(
        topology, set()
    )
    guest_gate_pass = (
        args.scope == "katy-guest"
        and marker["verified"]
        and is_systemd_pid1
        and virtualization_matches
    )
    guest_gate_reason = None
    if args.scope != "katy-guest":
        guest_gate_reason = "HOST_INVENTORY_DOES_NOT_SATISFY_KATY_GUEST_GATE"
    elif not marker["verified"]:
        guest_gate_reason = str(marker["reason"])
    elif not is_systemd_pid1:
        guest_gate_reason = "SYSTEMD_NOT_PID1"
    elif not virtualization_matches:
        guest_gate_reason = (
            f"GUEST_VIRTUALIZATION_MISMATCH:{topology}:{observed_virtualization}"
        )

    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": args.run_id,
        "observed_at": utc_now(),
        "scope": args.scope,
        "probe_status": "COMPLETE",
        "gate_id": "M4-G02",
        "gate_verdict": "PASS" if guest_gate_pass else "BLOCKED",
        "gate_reason": guest_gate_reason,
        "host_metadata": {
            "kernel": platform.release(),
            "architecture": platform.machine(),
            "cpu_count": cpu_count,
            "memory_total_bytes": total_memory,
            "pid1_comm": pid1_comm,
            "pid1_exe": pid1_exe,
            "systemd_pid1": is_systemd_pid1,
            "virtualization": virtualization,
            "systemd_version": systemd_version,
        },
        "guest_marker": marker,
        "capabilities": {
            "kvm_device": {
                "state": "AVAILABLE" if Path("/dev/kvm").exists() else "UNAVAILABLE",
                "path": "/dev/kvm",
            },
            "libvirt_cli": {
                "state": "AVAILABLE" if shutil.which("virsh") else "UNAVAILABLE"
            },
            "qemu_img": {
                "state": "AVAILABLE" if shutil.which("qemu-img") else "UNAVAILABLE"
            },
            "swtpm": {
                "state": "AVAILABLE" if shutil.which("swtpm") else "UNAVAILABLE"
            },
            "systemd_nspawn": {
                "state": "AVAILABLE" if shutil.which("systemd-nspawn") else "UNAVAILABLE"
            },
            "tpm_device_metadata": {
                "state": "AVAILABLE"
                if Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists()
                else "UNAVAILABLE"
            },
            "cgroup_v2_root": {
                "state": "AVAILABLE"
                if Path("/sys/fs/cgroup/cgroup.controllers").is_file()
                else "UNAVAILABLE"
            },
        },
        "calculated_budgets": calculate_budgets(total_memory, cpu_count),
        "claim_boundary": {
            "capability_presence_is_enforcement": False,
            "host_inventory_is_guest_evidence": False,
            "fallback_nspawn_is_kvm": False,
            "private_runtime_state_read": False,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"probe_status": "COMPLETE", "gate_verdict": record["gate_verdict"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
