#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import socket
from pathlib import Path

from tapsec.host.security import apply_service_hardening
from tapsec.services.config import HostHardeningConfig


def main() -> int:
    config = HostHardeningConfig(
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
        require_no_new_privs=True,
        require_seccomp=True,
        set_dumpable_zero=True,
        rlimits={"core": 0, "nofile": 64, "nproc": 32, "fsize": 1048576, "as": 536870912, "memlock": 0},
        isolation_profile="M3_SECCOMP_PROBE",
    )
    status = apply_service_hardening(config)
    results: dict[str, object] = {"status": status.as_dict()}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        results["af_inet"] = {"blocked": True, "errno": exc.errno, "error": str(exc)}
    else:
        sock.close()
        results["af_inet"] = {"blocked": False}
    try:
        local = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        results["af_unix"] = {"allowed": False, "errno": exc.errno, "error": str(exc)}
    else:
        local.close()
        results["af_unix"] = {"allowed": True}
    try:
        os.execve("/bin/true", ["true"], {})
    except OSError as exc:
        results["execve"] = {"blocked": True, "errno": exc.errno, "error": str(exc)}
    else:  # pragma: no cover: successful exec replaces the process
        results["execve"] = {"blocked": False}
    print(json.dumps(results, sort_keys=True))
    ok = (
        bool(results["af_inet"].get("blocked"))
        and bool(results["af_unix"].get("allowed"))
        and bool(results["execve"].get("blocked"))
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
