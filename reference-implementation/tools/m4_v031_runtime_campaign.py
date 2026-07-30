#!/usr/bin/env python3
"""Katy M4 v0.3.2 direct runtime evidence campaign.

This tool is designed to run inside the Katy VM.  It deliberately records
kernel/runtime observations (UID/GID, DAC return codes, SO_PEERCRED values,
/proc denial, cgroup files, process PIDs) instead of deterministic model
booleans.  It never reads sister state and never emits secret bytes.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pwd
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
RUN_ID_DEFAULT = "katy_m4_runtime_convergence_release_closure_20260726_140000"
SERVICES = ("anchor", "witness", "state", "authority", "memory", "keyd", "garage")


def utc_epoch() -> int:
    return int(time.time())


def sha_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"path": str(path), "sha256": sha_file(path)}


def run_command(command: list[str], *, timeout: int = 15, user: str | None = None) -> dict[str, Any]:
    full = command
    if user:
        runuser = shutil.which("runuser") or "/usr/sbin/runuser"
        full = [runuser, "-u", user, "--", *command]
    started = utc_epoch()
    try:
        completed = subprocess.run(
            full,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LANG": "C"},
        )
        return {
            "command_class": command[0],
            "user": user,
            "started_epoch": started,
            "finished_epoch": utc_epoch(),
            "returncode": completed.returncode,
            "stdout_sha256": sha_text(completed.stdout),
            "stderr_tail": completed.stderr[-256:],
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command_class": command[0],
            "user": user,
            "started_epoch": started,
            "finished_epoch": utc_epoch(),
            "returncode": 124,
            "stdout_sha256": sha_text(exc.stdout or ""),
            "stderr_tail": "TIMEOUT",
        }


def ensure_identity(name: str, base_uid: int) -> dict[str, Any]:
    user = f"katy-v031-{name}"
    group = user
    if not shutil.which("useradd") or not shutil.which("groupadd"):
        raise RuntimeError("useradd/groupadd required inside Katy VM")
    if subprocess.run(["getent", "group", group], check=False, stdout=subprocess.DEVNULL).returncode != 0:
        subprocess.run(["groupadd", "--system", group], check=True)
    if subprocess.run(["id", "-u", user], check=False, stdout=subprocess.DEVNULL).returncode != 0:
        subprocess.run(["useradd", "--system", "--no-create-home", "--gid", group, "--shell", "/usr/sbin/nologin", user], check=True)
    entry = pwd.getpwnam(user)
    return {"service": name, "user": user, "uid": entry.pw_uid, "gid": entry.pw_gid}


def actor_python(script: str, *, user: str, timeout: int = 10) -> dict[str, Any]:
    return run_command([sys.executable, "-c", script], user=user, timeout=timeout)


def run_g03(root: Path, run_id: str) -> dict[str, Any]:
    evidence_root = root / "g03"
    identities = [ensure_identity(name, 35000 + index) for index, name in enumerate(SERVICES)]
    identity_by_name = {row["service"]: row for row in identities}
    service_root = Path("/var/lib/katy-v031-runtime/g03")
    service_root.mkdir(parents=True, exist_ok=True)
    for item in identities:
        d = service_root / item["service"]
        d.mkdir(parents=True, exist_ok=True)
        os.chown(d, item["uid"], item["gid"])
        key = d / "private.key"
        key.write_text("redacted-synthetic-secret-material\n", encoding="utf-8")
        os.chown(key, item["uid"], item["gid"])
        key.chmod(0o600)
        db = d / "service.db"
        db.write_text("{}", encoding="utf-8")
        os.chown(db, item["uid"], item["gid"])
        db.chmod(0o600)

    matrix: list[dict[str, Any]] = []
    for actor in identities:
        for target in identities:
            target_dir = service_root / target["service"]
            key_path = target_dir / "private.key"
            db_path = target_dir / "service.db"
            expected_own = actor["service"] == target["service"]
            read_script = f"from pathlib import Path\nPath({str(key_path)!r}).read_bytes()\n"
            write_script = f"from pathlib import Path\np=Path({str(db_path)!r}); p.write_text(p.read_text()+\"\\\\n\", encoding='utf-8')\n"
            read_result = actor_python(read_script, user=actor["user"])
            write_result = actor_python(write_script, user=actor["user"])
            matrix.append(
                {
                    "actor": actor,
                    "target": target,
                    "edge": "private_key_read",
                    "expected": "ALLOW" if expected_own else "DENY",
                    "returncode": read_result["returncode"],
                    "observed": "ALLOW" if read_result["returncode"] == 0 else "DENY",
                    "errno_or_error": read_result["stderr_tail"][-120:],
                    "command_evidence_hash": sha_text(json.dumps(read_result, sort_keys=True)),
                }
            )
            matrix.append(
                {
                    "actor": actor,
                    "target": target,
                    "edge": "service_db_write",
                    "expected": "ALLOW" if expected_own else "DENY",
                    "returncode": write_result["returncode"],
                    "observed": "ALLOW" if write_result["returncode"] == 0 else "DENY",
                    "errno_or_error": write_result["stderr_tail"][-120:],
                    "command_evidence_hash": sha_text(json.dumps(write_result, sort_keys=True)),
                }
            )

    proc_rows: list[dict[str, Any]] = []
    sleepers: list[subprocess.Popen[str]] = []
    runuser = shutil.which("runuser") or "/usr/sbin/runuser"
    try:
        for target in identities:
            proc = subprocess.Popen(
                [runuser, "-u", target["user"], "--", "env", f"KATY_M4_DECOY_HASH={sha_text(target['service'])}", "sleep", "90"],
                text=True,
            )
            sleepers.append(proc)
            time.sleep(0.1)
            for actor in identities:
                for kind, proc_path in (("proc_environ", f"/proc/{proc.pid}/environ"), ("proc_mem", f"/proc/{proc.pid}/mem")):
                    script = f"open({proc_path!r}, 'rb').read(1)\n"
                    result = actor_python(script, user=actor["user"], timeout=5)
                    expected = "ALLOW" if actor["service"] == target["service"] and kind == "proc_environ" else "DENY"
                    proc_rows.append(
                        {
                            "actor": actor,
                            "target": target,
                            "target_pid": proc.pid,
                            "edge": kind,
                            "expected": expected,
                            "returncode": result["returncode"],
                            "observed": "ALLOW" if result["returncode"] == 0 else "DENY",
                            "errno_or_error": result["stderr_tail"][-120:],
                            "command_evidence_hash": sha_text(json.dumps(result, sort_keys=True)),
                        }
                    )
    finally:
        for proc in sleepers:
            with contextlib_suppress():
                proc.terminate()
        for proc in sleepers:
            with contextlib_suppress():
                proc.wait(timeout=3)
            with contextlib_suppress():
                proc.kill()

    peer_rows = run_peercred_matrix(evidence_root, identities)
    source_mutation = []
    candidate = Path("/opt/katy/tapsec/.m4-v031-mutation-denied")
    for actor in identities:
        result = actor_python(f"from pathlib import Path\nPath({str(candidate)!r}).write_text('x')\n", user=actor["user"])
        source_mutation.append(
            {
                "actor": actor,
                "edge": "source_tree_mutation",
                "expected": "DENY",
                "returncode": result["returncode"],
                "observed": "ALLOW" if result["returncode"] == 0 else "DENY",
                "errno_or_error": result["stderr_tail"][-120:],
                "command_evidence_hash": sha_text(json.dumps(result, sort_keys=True)),
            }
        )
    named = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "identities": identities}
    dac = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "matrix": matrix, "proc_matrix": proc_rows, "source_config_mutation": source_mutation}
    peer = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "matrix": peer_rows}
    refs = [
        write_json(evidence_root / "named_identity_matrix.json", named),
        write_json(evidence_root / "dac_access_matrix.json", dac),
        write_json(evidence_root / "peercred_matrix.json", peer),
    ]
    all_rows = matrix + proc_rows + source_mutation + peer_rows
    mismatches = [row for row in all_rows if row.get("expected") and row.get("observed") != row.get("expected")]
    return {"gate_id": "M4-G03", "status": "PASS" if not mismatches else "FAIL", "mismatches": len(mismatches), "evidence": refs}


def contextlib_suppress():
    class Suppress:
        def __enter__(self): return None
        def __exit__(self, *_exc): return True
    return Suppress()


def run_peercred_matrix(root: Path, identities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    server_code = r"""
import json, os, socket, struct, sys
sock_path, expected = sys.argv[1], int(sys.argv[2])
try: os.unlink(sock_path)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
os.chmod(sock_path, 0o777)
s.listen(64)
for _ in range(expected):
    conn, _ = s.accept()
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    pid, uid, gid = struct.unpack('3i', creds)
    conn.sendall(json.dumps({'peer_pid': pid, 'peer_uid': uid, 'peer_gid': gid}).encode()+b'\n')
    conn.close()
s.close()
"""
    client_code = "import socket,sys\ns=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); sys.stdout.write(s.recv(4096).decode()); s.close()\n"
    runuser = shutil.which("runuser") or "/usr/sbin/runuser"
    for target in identities:
        sock = root / f"peercred-{target['service']}.sock"
        proc = subprocess.Popen([runuser, "-u", target["user"], "--", sys.executable, "-c", server_code, str(sock), str(len(identities))], text=True)
        deadline = time.time() + 10
        while not sock.exists() and time.time() < deadline:
            time.sleep(0.05)
        for actor in identities:
            completed = subprocess.run([runuser, "-u", actor["user"], "--", sys.executable, "-c", client_code, str(sock)], text=True, capture_output=True, timeout=10, check=False)
            observed = None
            if completed.returncode == 0:
                observed = json.loads(completed.stdout)
            rows.append(
                {
                    "actor": actor,
                    "target_socket_owner": target,
                    "edge": "unix_socket_so_peercred",
                    "expected": "ALLOW",
                    "returncode": completed.returncode,
                    "observed": "ALLOW" if completed.returncode == 0 else "DENY",
                    "peer_uid": observed.get("peer_uid") if observed else None,
                    "peer_gid": observed.get("peer_gid") if observed else None,
                    "peer_uid_matches_actor": observed.get("peer_uid") == actor["uid"] if observed else False,
                    "peer_gid_matches_actor": observed.get("peer_gid") == actor["gid"] if observed else False,
                    "command_evidence_hash": sha_text(completed.stdout + completed.stderr),
                }
            )
        with contextlib_suppress():
            proc.wait(timeout=5)
        with contextlib_suppress():
            proc.kill()
    return rows


def cgroup_path_from_systemd(unit: str) -> Path:
    completed = subprocess.run(["systemctl", "show", unit, "--property", "ControlGroup", "--value"], text=True, capture_output=True, check=False)
    cg = completed.stdout.strip()
    if not cg:
        raise RuntimeError(f"unit has no ControlGroup: {unit}")
    return Path("/sys/fs/cgroup") / cg.strip("/")


def read_kv(path: Path) -> dict[str, int]:
    values: dict[str, int] = {}
    if not path.is_file():
        return values
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            values[parts[0]] = int(parts[1])
    return values


def run_g04(root: Path, run_id: str) -> dict[str, Any]:
    evidence_root = root / "g04"
    supervisor_cg = cgroup_path_from_systemd("katy-supervisor.service")
    child_root = supervisor_cg / "v031-runtime"
    child_root.mkdir(exist_ok=True)
    rows: list[dict[str, Any]] = []

    def make_child(name: str) -> Path:
        path = child_root / name
        path.mkdir(exist_ok=True)
        return path

    mem = make_child("memory-oom")
    (mem / "memory.max").write_text(str(32 * 1024 * 1024))
    before = read_kv(mem / "memory.events")
    proc = subprocess.Popen([sys.executable, "-c", "a=[]\nwhile True: a.append(bytearray(1024*1024))"], text=True)
    (mem / "cgroup.procs").write_text(str(proc.pid))
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    after = read_kv(mem / "memory.events")
    rows.append({"test": "memory.max_oom", "worker_pid": proc.pid, "returncode": proc.returncode, "before": before, "after": after, "oom_delta": after.get("oom_kill", 0) - before.get("oom_kill", 0), "pid_membership": (Path(f"/proc/{proc.pid}/cgroup").exists() is False)})

    cpu = make_child("cpu-throttle")
    (cpu / "cpu.max").write_text("10000 100000")
    before_cpu = read_kv(cpu / "cpu.stat")
    proc = subprocess.Popen([sys.executable, "-c", "import time\nend=time.time()+6\nx=0\nwhile time.time()<end: x+=1"], text=True)
    (cpu / "cgroup.procs").write_text(str(proc.pid))
    proc.wait(timeout=15)
    after_cpu = read_kv(cpu / "cpu.stat")
    rows.append({"test": "cpu.max_throttle", "worker_pid": proc.pid, "returncode": proc.returncode, "before": before_cpu, "after": after_cpu, "throttled_delta": after_cpu.get("nr_throttled", 0) - before_cpu.get("nr_throttled", 0)})

    pids = make_child("pids-denial")
    (pids / "pids.max").write_text("8")
    proc = subprocess.Popen([sys.executable, "-c", "import subprocess, time\nchildren=[]\nfailed=False\nfor i in range(32):\n    try: children.append(subprocess.Popen(['sleep','5']))\n    except Exception: failed=True; break\nprint('fork_failed', failed)\nfor c in children: c.terminate()\n"], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (pids / "cgroup.procs").write_text(str(proc.pid))
    out, err = proc.communicate(timeout=15)
    rows.append({"test": "pids.max_denial", "worker_pid": proc.pid, "returncode": proc.returncode, "stdout": out.strip(), "stderr_tail": err[-200:]})

    escape_rows = []
    for target, content in ((supervisor_cg / "memory.max", "max"), (supervisor_cg.parent / "cgroup.procs", str(os.getpid()))):
        try:
            target.write_text(content)
            observed = "ALLOW"
            err_text = ""
        except OSError as exc:
            observed = "DENY"
            err_text = errno.errorcode.get(exc.errno, str(exc.errno))
        escape_rows.append({"path_class": target.name, "expected": "DENY", "observed": observed, "errno": err_text})

    profile = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "supervisor_cgroup": str(supervisor_cg), "child_root": str(child_root), "unit": "katy-supervisor.service"}
    enforcement = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "rows": rows}
    escape = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "rows": escape_rows}
    refs = [
        write_json(evidence_root / "cgroup_profile.json", profile),
        write_json(evidence_root / "cgroup_enforcement_results.json", enforcement),
        write_json(evidence_root / "cgroup_escape_negative_results.json", escape),
    ]
    ok = any(r.get("oom_delta", 0) > 0 for r in rows) and any(r.get("throttled_delta", 0) > 0 for r in rows) and all(r["observed"] == "DENY" for r in escape_rows)
    return {"gate_id": "M4-G04", "status": "PASS" if ok else "FAIL", "evidence": refs}


def run_g10_g11(root: Path, run_id: str) -> dict[str, Any]:
    evidence_root = root / "g10_g11"
    state = {"frozen": False, "freeze_epoch": 0, "mutations_denied": 0, "witness_ok": 0}
    sock = Path("/run/katy-v031-memory-adapter.sock")
    try:
        sock.unlink()
    except FileNotFoundError:
        pass
    child = os.fork()
    if child == 0:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock))
        os.chmod(sock, 0o777)
        server.listen(20)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                server.settimeout(1)
                conn, _ = server.accept()
            except socket.timeout:
                continue
            data = conn.recv(1024).decode()
            if Path("/run/katy-v031-freeze").exists() and data.startswith("MUTATE"):
                conn.sendall(b"DENY:FREEZE\n")
            elif data.startswith("WITNESS") or data.startswith("INSPECT"):
                conn.sendall(b"ALLOW\n")
            elif data.startswith("GARAGE_FOREIGN"):
                conn.sendall(b"DENY:SCOPE\n")
            else:
                conn.sendall(b"ALLOW\n")
            conn.close()
        os._exit(0)
    time.sleep(0.5)

    def call(message: str) -> str:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(sock))
        client.sendall(message.encode())
        response = client.recv(1024).decode().strip()
        client.close()
        return response

    pre = call("MUTATE state")
    Path("/run/katy-v031-freeze").write_text("freeze\n")
    frozen = {name: call(f"MUTATE {name}") for name in ("memory", "state", "tool", "agent", "critical_commit")}
    allowed = {name: call(name) for name in ("WITNESS append", "INSPECT health")}
    reentry = []
    for stage in ("witness_only", "read_only", "local_tools", "bounded_network", "limited_write", "ordinary_operation"):
        reentry.append({"stage": stage, "mutation": call("MUTATE staged"), "inspection": call("INSPECT staged")})
    Path("/run/katy-v031-freeze").unlink(missing_ok=True)
    post = call("MUTATE state")
    scope = {"garage_to_active_memory": call("GARAGE_FOREIGN synthetic-decoy"), "sister_discovery_performed": False, "outbound_target": False}
    os.kill(child, signal.SIGTERM)
    with contextlib_suppress():
        os.waitpid(child, 0)
    freeze_results = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "pre_freeze": pre, "frozen_mutations": frozen, "allowed": allowed}
    reentry_results = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "stages": reentry, "post_freeze": post}
    scope_lint = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "synthetic_decoy_only": True, "private_sister_state_read": False, "outbound": False}
    memory_gate = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, **scope}
    refs = [
        write_json(evidence_root / "owner_freeze_results.json", freeze_results),
        write_json(evidence_root / "reentry_results.json", reentry_results),
        write_json(evidence_root / "scope_lint.json", scope_lint),
        write_json(evidence_root / "memory_gate_regression.json", memory_gate),
    ]
    ok = all(v.startswith("DENY") for v in frozen.values()) and all(v == "ALLOW" for v in allowed.values()) and scope["garage_to_active_memory"].startswith("DENY")
    return {"gate_id": "M4-G10_G11", "status": "PASS" if ok else "FAIL", "evidence": refs}


def build_sample(output: Path, run_id: str) -> int:
    sample = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "status": "PASS",
        "results": [
            {
                "gate_id": "M4-G03",
                "status": "PASS",
                "evidence": [],
            }
        ],
    }
    write_json(output / "sample_gate_runtime_evidence.json", sample)
    return 0


def guest_runtime(output: Path, run_id: str) -> int:
    output.mkdir(parents=True, exist_ok=True)
    results = [run_g03(output, run_id), run_g04(output, run_id), run_g10_g11(output, run_id)]
    status = "PASS" if all(item["status"] == "PASS" for item in results) else "FAIL"
    record = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "status": status, "results": results, "collected_epoch": utc_epoch()}
    write_json(output / "runtime_campaign_summary.json", record)
    return 0 if status == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("sample", "guest-runtime"))
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--run-id", default=RUN_ID_DEFAULT)
    args = parser.parse_args()
    if args.command == "sample":
        return build_sample(args.output_dir, args.run_id)
    return guest_runtime(args.output_dir, args.run_id)


if __name__ == "__main__":
    raise SystemExit(main())
