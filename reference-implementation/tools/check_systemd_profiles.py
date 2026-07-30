#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

REQUIRED = {
    "NoNewPrivileges": "yes",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "UMask": "0077",
    "LimitCORE": "0",
    "LimitNOFILE": "256",
    "LimitNPROC": "128",
    "TasksMax": "128",
}


def parse_service(path: Path) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    section = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section == "Service" and "=" in line:
            key, value = line.split("=", 1)
            values.setdefault(key, []).append(value)
    return values


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, default=Path("deploy/systemd"))
    parser.add_argument("--output", type=Path, default=Path("evidence/systemd_profile_check.json"))
    args = parser.parse_args()
    records = []
    ok = True
    for path in sorted(args.directory.glob("tapsec-*.service")):
        parsed = parse_service(path)
        missing = []
        mismatched = []
        for key, expected in REQUIRED.items():
            values = parsed.get(key)
            if values is None:
                missing.append(key)
            elif expected not in values:
                mismatched.append({"key": key, "expected": expected, "actual": values})
        if not parsed.get("ReadOnlyPaths") or not parsed.get("ReadWritePaths"):
            missing.extend([k for k in ("ReadOnlyPaths", "ReadWritePaths") if not parsed.get(k)])
        status = "PASS" if not missing and not mismatched else "FAIL"
        ok &= status == "PASS"
        records.append({"file": str(path), "status": status, "missing": missing, "mismatched": mismatched})
    verify = {"status": "NOT_RUN", "reason": "systemd-analyze unavailable"}
    tool = shutil.which("systemd-analyze")
    if tool:
        completed = subprocess.run(
            [tool, "verify", *[str(p) for p in sorted(args.directory.glob("tapsec-*.service"))]],
            text=True,
            capture_output=True,
        )
        verify = {
            "status": "PASS" if completed.returncode == 0 else "ENVIRONMENT_LIMITED_OR_FAIL",
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "runtime_activation_claim": False,
        }
    output = {
        "status": "PASS" if ok and records else "FAIL",
        "profiles": records,
        "systemd_analyze_verify": verify,
        "runtime_activation_claim": False,
        "note": "Static profiles are release artefacts; systemd is not PID 1 in the build container.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2))
    return 0 if output["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
