#!/usr/bin/env python3
"""Read effective cgroup v2 state without running destructive fixtures."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
SUPPORTED_VM_TOPOLOGIES = {
    "KVM_LIBVIRT_GUEST": {"kvm"},
    "QEMU_TCG": {"qemu"},
}
REQUIRED_NEGATIVE_FIXTURES = {
    "M4-FX-06",
    "M4-FX-07",
    "M4-FX-08",
    "M4-FX-09",
    "M4-FX-37",
}
UNITS = (
    "katy.slice",
    "katy-trust.slice",
    "katy-runtime.slice",
    "katy-garage.slice",
    "katy-supervisor.service",
)
PROPERTIES = (
    "ControlGroup",
    "CPUAccounting",
    "CPUQuotaPerSecUSec",
    "MemoryAccounting",
    "MemoryHigh",
    "MemoryMax",
    "MemoryLow",
    "TasksAccounting",
    "TasksMax",
    "Delegate",
    "DelegateControllers",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_marker(path: Path) -> tuple[bool, dict[str, Any]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False, {}
    if not isinstance(payload, dict):
        return False, {}
    try:
        UUID(payload.get("node_id"))
        UUID(payload.get("guest_disk_uuid"))
    except (ValueError, TypeError, AttributeError):
        return False, payload
    verified = (
        payload.get("lineage_id") == LINEAGE_ID
        and payload.get("entity_name") == "Katy"
        and payload.get("destructive_test_subject") is True
        and payload.get("topology") in SUPPORTED_VM_TOPOLOGIES
    )
    return verified, payload


def detect_virtualization() -> str:
    executable = shutil.which("systemd-detect-virt")
    if executable is None:
        return "unknown"
    try:
        completed = subprocess.run(
            [executable],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return completed.stdout.strip().casefold() or "none"


def systemctl_show(unit: str) -> dict[str, Any]:
    executable = shutil.which("systemctl")
    if executable is None:
        return {"available": False, "returncode": None, "properties": {}}
    command = [executable, "show", unit]
    for prop in PROPERTIES:
        command.extend(["--property", prop])
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "available": True,
            "returncode": 124,
            "properties": {},
            "error": type(exc).__name__,
        }
    properties: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            properties[key] = value
    return {
        "available": True,
        "returncode": completed.returncode,
        "properties": properties,
        "stderr": completed.stderr[:4096],
    }


def load_negative_results(path: Path | None) -> tuple[dict[str, str], str | None]:
    if path is None:
        return {}, None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, f"INVALID_NEGATIVE_RESULTS:{type(exc).__name__}"
    rows = payload.get("fixtures", []) if isinstance(payload, dict) else []
    statuses = {
        str(row.get("id")): str(row.get("status"))
        for row in rows
        if isinstance(row, dict)
    }
    return statuses, None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--katy-marker",
        type=Path,
        default=Path("/etc/katy/m4-guest-marker.json"),
    )
    parser.add_argument("--negative-results", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--output", type=Path, default=Path("evidence/cgroup_profile.json")
    )
    args = parser.parse_args()

    unified = Path("/sys/fs/cgroup/cgroup.controllers").is_file()
    controllers = []
    if unified:
        try:
            controllers = Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()
        except OSError:
            controllers = []
    pid1 = ""
    try:
        pid1 = Path("/proc/1/comm").read_text().strip()
    except OSError:
        pass
    marker_ok, marker = load_marker(args.katy_marker)
    observed_virtualization = detect_virtualization()
    expected_virtualization = SUPPORTED_VM_TOPOLOGIES.get(
        str(marker.get("topology", "")), set()
    )
    virtualization_matches = observed_virtualization in expected_virtualization
    units = {unit: systemctl_show(unit) for unit in UNITS}
    effective = all(
        item["returncode"] == 0 and bool(item["properties"].get("ControlGroup"))
        for item in units.values()
    )
    required_controllers = {"cpu", "memory", "pids"}
    controllers_ok = required_controllers.issubset(set(controllers))
    statuses, evidence_error = load_negative_results(args.negative_results)
    failed = sorted(
        fixture
        for fixture in REQUIRED_NEGATIVE_FIXTURES
        if statuses.get(fixture) == "FAIL"
    )
    passed = sorted(
        fixture
        for fixture in REQUIRED_NEGATIVE_FIXTURES
        if statuses.get(fixture) in {"PASS", "PASS_FAIL_CLOSED"}
    )
    missing = sorted(REQUIRED_NEGATIVE_FIXTURES - set(passed) - set(failed))

    if evidence_error or failed:
        verdict = "FAIL"
        reason = evidence_error or f"NEGATIVE_FIXTURE_FAILED:{','.join(failed)}"
    elif not marker_ok:
        verdict = "BLOCKED"
        reason = "KATY_GUEST_MARKER_NOT_VERIFIED"
    elif pid1 != "systemd":
        verdict = "BLOCKED"
        reason = "SYSTEMD_NOT_PID1"
    elif not virtualization_matches:
        verdict = "BLOCKED"
        reason = (
            "KATY_GUEST_VIRTUALIZATION_MISMATCH:"
            f"{marker.get('topology')}:{observed_virtualization}"
        )
    elif not unified or not controllers_ok:
        verdict = "BLOCKED"
        reason = "UNIFIED_CGROUP_V2_CONTROLLERS_UNAVAILABLE"
    elif not effective:
        verdict = "BLOCKED"
        reason = "KATY_CGROUP_EFFECTIVE_PROPERTIES_UNAVAILABLE"
    elif missing:
        verdict = "BLOCKED"
        reason = f"NEGATIVE_FIXTURES_MISSING:{','.join(missing)}"
    else:
        verdict = "PASS"
        reason = None

    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": args.run_id,
        "observed_at": utc_now(),
        "probe_status": "FAIL" if verdict == "FAIL" else "COMPLETE",
        "gate_id": "M4-G04",
        "gate_verdict": verdict,
        "gate_reason": reason,
        "katy_guest_marker_verified": marker_ok,
        "systemd_pid1": pid1 == "systemd",
        "topology": marker.get("topology"),
        "virtualization": observed_virtualization,
        "virtualization_matches_marker": virtualization_matches,
        "unified_cgroup_v2": unified,
        "controllers": controllers,
        "required_controllers_present": controllers_ok,
        "effective_units": units,
        "negative_fixture_evidence": {
            "required": sorted(REQUIRED_NEGATIVE_FIXTURES),
            "passed": passed,
            "failed": failed,
            "missing": missing,
        },
        "claim_boundary": {
            "cgroup_filesystem_presence_is_enforcement": False,
            "unit_text_is_effective_runtime_state": False,
            "negative_fixture_required": True,
            "probe_ran_destructive_workload": False,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"gate_verdict": verdict, "gate_reason": reason}))
    return 1 if verdict == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
