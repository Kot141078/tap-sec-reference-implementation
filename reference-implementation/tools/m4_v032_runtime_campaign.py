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
import grp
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
import uuid
from pathlib import Path
from typing import Any

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
RUN_ID_DEFAULT = "katy_m4_runtime_convergence_release_closure_20260726_140000"
SERVICES = ("anchor", "witness", "state", "authority", "memory", "keyd", "garage")
TARGET_RELEASE_ID = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"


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


def normalize_stream(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def minimal_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def terminate_exact_process_group(proc: subprocess.Popen[str], *, grace_seconds: float = 1.0) -> dict[str, Any]:
    result = {"pid": proc.pid, "term_sent": False, "kill_sent": False, "returncode": proc.poll()}
    if proc.poll() is not None:
        return result
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        result["term_sent"] = True
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            result["kill_sent"] = True
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    result["returncode"] = proc.poll()
    return result


def run_command(
    command: list[str],
    *,
    timeout: int = 15,
    stdin_text: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    started_epoch = utc_epoch()
    started_monotonic = time.monotonic()
    proc = subprocess.Popen(
        command,
        text=True,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        env=env or minimal_env(),
    )
    timed_out = False
    timeout_cleanup: dict[str, Any] | None = None
    try:
        stdout, stderr = proc.communicate(input=stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        partial_stdout = normalize_stream(exc.stdout)
        partial_stderr = normalize_stream(exc.stderr)
        timeout_cleanup = terminate_exact_process_group(proc)
        try:
            final_stdout, final_stderr = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            final_stdout, final_stderr = "", ""
        stdout = partial_stdout + normalize_stream(final_stdout)
        stderr = partial_stderr + normalize_stream(final_stderr)
    return {
        "command_class": Path(command[0]).name,
        "started_epoch": started_epoch,
        "finished_epoch": utc_epoch(),
        "duration_seconds": round(time.monotonic() - started_monotonic, 6),
        "returncode": 124 if timed_out else proc.returncode,
        "timed_out": timed_out,
        "stdout": normalize_stream(stdout),
        "stderr": normalize_stream(stderr),
        "stdout_sha256": sha_text(normalize_stream(stdout)),
        "stderr_tail": normalize_stream(stderr)[-256:],
        "timeout_cleanup": timeout_cleanup,
    }


def ensure_identity(name: str, base_uid: int) -> dict[str, Any]:
    user = f"katy-v032-{name}"
    group = user
    if not shutil.which("useradd") or not shutil.which("groupadd"):
        raise RuntimeError("useradd/groupadd required inside Katy VM")
    try:
        existing_group = grp.getgrnam(group)
    except KeyError:
        try:
            conflict_group = grp.getgrgid(base_uid)
        except KeyError:
            conflict_group = None
        if conflict_group is not None:
            raise RuntimeError(f"requested GID {base_uid} already belongs to {conflict_group.gr_name}")
        subprocess.run(["groupadd", "--gid", str(base_uid), group], check=True)
        existing_group = grp.getgrnam(group)
    if existing_group.gr_gid != base_uid:
        raise RuntimeError(f"identity group mismatch for {group}: {existing_group.gr_gid} != {base_uid}")
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        try:
            conflict_user = pwd.getpwuid(base_uid)
        except KeyError:
            conflict_user = None
        if conflict_user is not None:
            raise RuntimeError(f"requested UID {base_uid} already belongs to {conflict_user.pw_name}")
        subprocess.run(
            [
                "useradd",
                "--uid",
                str(base_uid),
                "--gid",
                str(base_uid),
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                user,
            ],
            check=True,
        )
        entry = pwd.getpwnam(user)
    if entry.pw_uid != base_uid or entry.pw_gid != base_uid:
        raise RuntimeError(f"identity mismatch for {user}: uid={entry.pw_uid} gid={entry.pw_gid} expected={base_uid}")
    return {"service": name, "user": user, "uid": entry.pw_uid, "gid": entry.pw_gid}


def require_setpriv() -> str:
    path = shutil.which("setpriv")
    if not path:
        raise RuntimeError("setpriv required inside Katy VM")
    return path


def identity_command(identity: dict[str, Any], command: list[str]) -> list[str]:
    return [
        require_setpriv(),
        "--reuid",
        str(identity["uid"]),
        "--regid",
        str(identity["gid"]),
        "--clear-groups",
        "--no-new-privs",
        "--reset-env",
        "--",
        *command,
    ]


def start_identity_process(
    identity: dict[str, Any],
    command: list[str],
    *,
    stdout: int | Any = subprocess.DEVNULL,
    stderr: int | Any = subprocess.DEVNULL,
) -> subprocess.Popen[str]:
    return subprocess.Popen(
        identity_command(identity, command),
        text=True,
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=stderr,
        start_new_session=True,
        env=minimal_env(),
    )


class G03ExpectedStop(RuntimeError):
    """Typed local stop that must not be reclassified as a harness exception."""


def run_g03_identity_transition_preflight(
    evidence_root: Path,
    identity: dict[str, Any],
    *,
    timeout: int = 15,
) -> dict[str, Any]:
    """Prove setpriv UID/GID drop and empty supplementary groups inside Katy.

    Source/unit tests deliberately do not execute this privileged transition on
    the unprivileged Liya host.  The transition is evidence-bearing only here,
    after G12 PASS and after the dedicated Katy guest has booted.
    """
    probe = (
        "import json,os,pathlib;"
        "status=pathlib.Path('/proc/self/status').read_text();"
        "nnp=int(next(x.split()[1] for x in status.splitlines() if x.startswith('NoNewPrivs:')));"
        "print(json.dumps({'resuid':list(os.getresuid()),'resgid':list(os.getresgid()),'groups':os.getgroups(),'no_new_privs':nnp},sort_keys=True))"
    )
    result = run_command(
        identity_command(identity, [sys.executable, "-c", probe]),
        timeout=timeout,
    )
    parsed: dict[str, Any] | None = None
    if not result.get("timed_out") and result.get("returncode") == 0:
        try:
            parsed = json.loads(str(result.get("stdout") or ""))
        except json.JSONDecodeError:
            parsed = None
    passed = bool(
        isinstance(parsed, dict)
        and parsed.get("resuid") == [int(identity["uid"])] * 3
        and parsed.get("resgid") == [int(identity["gid"])] * 3
        and parsed.get("groups") == []
        and parsed.get("no_new_privs") == 1
        and not result.get("timed_out")
        and result.get("returncode") == 0
    )
    if passed:
        reason = None
    elif result.get("timed_out"):
        reason = "G03_IDENTITY_TRANSITION_TIMEOUT"
    elif result.get("returncode") != 0:
        reason = "G03_IDENTITY_TRANSITION_SETPRIV_NONZERO"
    elif not isinstance(parsed, dict):
        reason = "G03_IDENTITY_TRANSITION_OUTPUT_INVALID"
    elif parsed.get("groups") != []:
        reason = "G03_IDENTITY_TRANSITION_SUPPLEMENTARY_GROUPS_PRESENT"
    elif parsed.get("no_new_privs") != 1:
        reason = "G03_IDENTITY_TRANSITION_NO_NEW_PRIVS_NOT_SET"
    else:
        reason = "G03_IDENTITY_TRANSITION_UID_GID_MISMATCH"
    record = {
        "schema_version": 1,
        "status": "PASS" if passed else "INCOMPLETE",
        "reason": reason,
        "identity": {
            "service": identity["service"],
            "uid": identity["uid"],
            "gid": identity["gid"],
        },
        "observed": parsed,
        "timed_out": bool(result.get("timed_out")),
        "returncode": result.get("returncode"),
        "duration_seconds": result.get("duration_seconds"),
        "stdout_sha256": result.get("stdout_sha256"),
        "stderr_tail": result.get("stderr_tail"),
        "required_properties": [
            "numeric_uid_gid_drop",
            "supplementary_groups_empty",
            "no_new_privs_requested",
            "guest_runtime_only",
        ],
    }
    evidence_ref = write_json(evidence_root / "identity_transition_preflight.json", record)
    return {"status": record["status"], "reason": reason, "evidence": evidence_ref, "record": record}


def append_jsonl_fsync(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(value, sort_keys=True) + "\n"
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def emit_g03_progress(path: Path, *, phase: str, completed_actors: int, rows: int, detail: str = "") -> None:
    record = {
        "epoch": utc_epoch(),
        "phase": phase,
        "completed_actors": completed_actors,
        "total_actors": len(SERVICES),
        "rows": rows,
        "detail": detail,
    }
    append_jsonl_fsync(path, record)
    print(
        f"G03_PROGRESS phase={phase} actors={completed_actors}/{len(SERVICES)} rows={rows} detail={detail}",
        flush=True,
    )


def wait_for_identity_pid(proc: subprocess.Popen[str], identity: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"identity process exited early: {identity['service']} rc={proc.returncode}")
        try:
            status = Path(f"/proc/{proc.pid}/status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            time.sleep(0.02)
            continue
        uid_line = next((line for line in status.splitlines() if line.startswith("Uid:")), "")
        gid_line = next((line for line in status.splitlines() if line.startswith("Gid:")), "")
        uids = [int(value) for value in uid_line.split()[1:]] if uid_line else []
        gids = [int(value) for value in gid_line.split()[1:]] if gid_line else []
        last = {"pid": proc.pid, "uids": uids, "gids": gids}
        if uids and gids and all(value == identity["uid"] for value in uids) and all(value == identity["gid"] for value in gids):
            return last
        time.sleep(0.02)
    raise RuntimeError(f"identity PID did not settle: {identity['service']} observed={last}")


def build_g03_actor_plan(
    actor: dict[str, Any],
    identities: list[dict[str, Any]],
    sleeper_pids: dict[str, int],
    peer_sockets: dict[str, str],
    service_root: Path,
    source_candidate: Path,
) -> list[dict[str, Any]]:
    operations: list[dict[str, Any]] = []
    for target in identities:
        target_root = service_root / target["service"]
        operations.append({
            "id": f"key:{actor['service']}:{target['service']}",
            "kind": "read_file",
            "path": str(target_root / "private.key"),
            "target": target["service"],
        })
        operations.append({
            "id": f"db:{actor['service']}:{target['service']}",
            "kind": "append_file",
            "path": str(target_root / "service.db"),
            "target": target["service"],
        })
    for target in identities:
        target_pid = sleeper_pids[target["service"]]
        operations.append({
            "id": f"proc-environ:{actor['service']}:{target['service']}",
            "kind": "read_proc",
            "path": f"/proc/{target_pid}/environ",
            "target": target["service"],
            "target_pid": target_pid,
        })
        operations.append({
            "id": f"proc-mem:{actor['service']}:{target['service']}",
            "kind": "read_proc",
            "path": f"/proc/{target_pid}/mem",
            "target": target["service"],
            "target_pid": target_pid,
        })
    for target in identities:
        operations.append({
            "id": f"peercred:{actor['service']}:{target['service']}",
            "kind": "peercred",
            "path": peer_sockets[target["service"]],
            "target": target["service"],
        })
    operations.append({
        "id": f"source-mutation:{actor['service']}",
        "kind": "create_file",
        "path": str(source_candidate.with_name(f"{source_candidate.name}-{actor['service']}")),
        "target": "source_tree",
    })
    return operations


def run_g03_actor_batch(
    actor: dict[str, Any],
    operations: list[dict[str, Any]],
    *,
    timeout: int,
) -> dict[str, Any]:
    helper = Path(__file__).with_name("m4_g03_actor.py")
    if not helper.is_file():
        raise RuntimeError(f"G03 actor helper missing: {helper}")
    payload = {
        "schema_version": 1,
        "expected_uid": actor["uid"],
        "expected_gid": actor["gid"],
        "operations": operations,
    }
    result = run_command(
        identity_command(actor, [sys.executable, str(helper), "batch"]),
        timeout=timeout,
        stdin_text=json.dumps(payload, sort_keys=True),
    )
    parsed: dict[str, Any] | None = None
    if not result["timed_out"] and result["returncode"] == 0:
        try:
            parsed = json.loads(result["stdout"])
        except json.JSONDecodeError:
            parsed = None
    result["parsed"] = parsed
    return result


def start_peercred_server(
    identity: dict[str, Any],
    socket_path: Path,
    *,
    expected_connections: int,
    timeout: int,
) -> subprocess.Popen[str]:
    helper = Path(__file__).with_name("m4_g03_actor.py")
    return start_identity_process(
        identity,
        [
            sys.executable,
            str(helper),
            "peer-server",
            "--socket",
            str(socket_path),
            "--expected-connections",
            str(expected_connections),
            "--timeout",
            str(timeout),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def stop_processes_exact(processes: list[tuple[str, subprocess.Popen[str]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for label, proc in processes:
        row = {"label": label, **terminate_exact_process_group(proc)}
        try:
            stdout, stderr = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        row["stdout_sha256"] = sha_text(normalize_stream(stdout))
        row["stderr_tail"] = normalize_stream(stderr)[-256:]
        row["alive_after_cleanup"] = proc.poll() is None
        rows.append(row)
    return rows


def run_g03(
    root: Path,
    run_id: str,
    *,
    actor_timeout: int = 60,
    total_timeout: int = 300,
) -> dict[str, Any]:
    evidence_root = root / "g03"
    evidence_root.mkdir(parents=True, exist_ok=True)
    progress_path = evidence_root / "g03_progress.jsonl"
    run_token = sha_text(run_id)[:16]
    service_root = Path("/var/lib/katy-v032-runtime/g03") / run_token
    peer_root = Path("/run/katy-v032-g03-peercred") / run_token
    source_candidate_root = Path("/opt/katy/tapsec")
    source_candidate = source_candidate_root / ".m4-v032-mutation-denied"
    started = time.monotonic()
    failures: list[dict[str, Any]] = []
    identities: list[dict[str, Any]] = []
    sleepers: list[tuple[str, subprocess.Popen[str]]] = []
    peer_servers: list[tuple[str, subprocess.Popen[str]]] = []
    cleanup_rows: list[dict[str, Any]] = []
    matrix: list[dict[str, Any]] = []
    proc_rows: list[dict[str, Any]] = []
    peer_rows: list[dict[str, Any]] = []
    source_mutation: list[dict[str, Any]] = []
    actor_batch_rows: list[dict[str, Any]] = []
    identity_transition_ref: dict[str, Any] | None = None
    emit_g03_progress(progress_path, phase="START", completed_actors=0, rows=0, detail="direct 252-row matrix")
    try:
        identities = [ensure_identity(name, 35000 + index) for index, name in enumerate(SERVICES)]
        transition = run_g03_identity_transition_preflight(evidence_root, identities[0])
        identity_transition_ref = transition["evidence"]
        if transition["status"] != "PASS":
            failures.append({
                "failure_type": transition["reason"] or "G03_IDENTITY_TRANSITION_PREFLIGHT_NONPASS",
                "evidence": identity_transition_ref,
            })
            emit_g03_progress(
                progress_path,
                phase="IDENTITY_TRANSITION_NONPASS",
                completed_actors=0,
                rows=0,
                detail=str(transition["reason"] or "unknown"),
            )
            raise G03ExpectedStop(str(transition["reason"] or "identity transition nonpass"))
        emit_g03_progress(progress_path, phase="IDENTITY_TRANSITION_READY", completed_actors=0, rows=0, detail="setpriv uid/gid drop + empty supplementary groups")
        service_root.mkdir(parents=True, exist_ok=True)
        # Actor identities must traverse the run root but only their own 0700 child.
        service_root.chmod(0o711)
        for item in identities:
            d = service_root / item["service"]
            d.mkdir(parents=True, exist_ok=True)
            os.chown(d, item["uid"], item["gid"])
            d.chmod(0o700)
            key = d / "private.key"
            key.write_text("redacted-synthetic-secret-material\n", encoding="utf-8")
            os.chown(key, item["uid"], item["gid"])
            key.chmod(0o600)
            db = d / "service.db"
            db.write_text("{}", encoding="utf-8")
            os.chown(db, item["uid"], item["gid"])
            db.chmod(0o600)
        emit_g03_progress(progress_path, phase="IDENTITIES_READY", completed_actors=0, rows=0, detail="fixed UID/GID 35000-35006")

        sleeper_pids: dict[str, int] = {}
        for identity in identities:
            proc = start_identity_process(
                identity,
                ["env", f"KATY_M4_DECOY_HASH={sha_text(identity['service'])}", "sleep", "300"],
            )
            wait_for_identity_pid(proc, identity)
            sleepers.append((f"sleeper:{identity['service']}", proc))
            sleeper_pids[identity["service"]] = proc.pid

        peer_root.mkdir(parents=True, exist_ok=True)
        peer_root.chmod(0o711)
        peer_sockets: dict[str, str] = {}
        for identity in identities:
            target_dir = peer_root / identity["service"]
            target_dir.mkdir(parents=True, exist_ok=True)
            os.chown(target_dir, identity["uid"], identity["gid"])
            target_dir.chmod(0o711)
            socket_path = target_dir / "peer.sock"
            proc = start_peercred_server(
                identity,
                socket_path,
                expected_connections=len(identities),
                timeout=max(actor_timeout * len(identities), 120),
            )
            peer_servers.append((f"peer-server:{identity['service']}", proc))
            deadline = time.monotonic() + 10
            while not socket_path.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
            if not socket_path.exists() or proc.poll() is not None:
                stdout, stderr = proc.communicate(timeout=2) if proc.poll() is not None else ("", "")
                raise RuntimeError(
                    f"peercred server failed for {identity['service']}: rc={proc.poll()} stdout={normalize_stream(stdout)[-200:]} stderr={normalize_stream(stderr)[-200:]}"
                )
            peer_sockets[identity["service"]] = str(socket_path)
        emit_g03_progress(progress_path, phase="TARGETS_READY", completed_actors=0, rows=0, detail="7 sleepers + 7 peercred servers")

        operation_meta: dict[str, dict[str, Any]] = {}
        for actor_index, actor in enumerate(identities, start=1):
            if time.monotonic() - started > total_timeout:
                failures.append({"failure_type": "G03_TOTAL_TIMEOUT", "actor": actor["service"], "timeout_seconds": total_timeout})
                break
            operations = build_g03_actor_plan(actor, identities, sleeper_pids, peer_sockets, service_root, source_candidate)
            for op in operations:
                operation_meta[op["id"]] = op
            batch = run_g03_actor_batch(actor, operations, timeout=actor_timeout)
            batch_summary = {
                "actor": actor,
                "timed_out": batch["timed_out"],
                "returncode": batch["returncode"],
                "duration_seconds": batch["duration_seconds"],
                "stdout_sha256": batch["stdout_sha256"],
                "stderr_tail": batch["stderr_tail"],
                "timeout_cleanup": batch["timeout_cleanup"],
            }
            actor_batch_rows.append(batch_summary)
            parsed = batch.get("parsed")
            if batch["timed_out"]:
                failures.append({"failure_type": "G03_ACTOR_BATCH_TIMEOUT", "actor": actor["service"], "timeout_seconds": actor_timeout, "batch": batch_summary})
                emit_g03_progress(progress_path, phase="ACTOR_TIMEOUT", completed_actors=actor_index - 1, rows=len(matrix) + len(proc_rows) + len(peer_rows) + len(source_mutation), detail=actor["service"])
                break
            if batch["returncode"] != 0 or not isinstance(parsed, dict) or parsed.get("status") != "PASS":
                failures.append({"failure_type": "G03_ACTOR_BATCH_FAILURE", "actor": actor["service"], "batch": batch_summary, "parsed": parsed})
                emit_g03_progress(progress_path, phase="ACTOR_FAILURE", completed_actors=actor_index - 1, rows=len(matrix) + len(proc_rows) + len(peer_rows) + len(source_mutation), detail=actor["service"])
                break
            results = parsed.get("results")
            if not isinstance(results, list) or len(results) != 36:
                failures.append({"failure_type": "G03_ACTOR_RESULT_COUNT", "actor": actor["service"], "observed": len(results) if isinstance(results, list) else None, "expected": 36})
                break
            result_ids = [str(row.get("id")) for row in results]
            if len(result_ids) != len(set(result_ids)) or set(result_ids) != {op["id"] for op in operations}:
                failures.append({"failure_type": "G03_ACTOR_RESULT_ID_SET", "actor": actor["service"]})
                break
            for observed in results:
                op = operation_meta[str(observed["id"])]
                target_service = str(op.get("target"))
                target = next((row for row in identities if row["service"] == target_service), None)
                kind = str(op["kind"])
                if kind == "read_file":
                    expected = "ALLOW" if actor["service"] == target_service else "DENY"
                    matrix.append({
                        "actor": actor,
                        "target": target,
                        "edge": "private_key_read",
                        "expected": expected,
                        "returncode": observed.get("returncode"),
                        "observed": observed.get("observed"),
                        "errno_or_error": observed.get("errno"),
                        "command_evidence_hash": sha_text(json.dumps(observed, sort_keys=True)),
                    })
                elif kind == "append_file":
                    expected = "ALLOW" if actor["service"] == target_service else "DENY"
                    matrix.append({
                        "actor": actor,
                        "target": target,
                        "edge": "service_db_write",
                        "expected": expected,
                        "returncode": observed.get("returncode"),
                        "observed": observed.get("observed"),
                        "errno_or_error": observed.get("errno"),
                        "command_evidence_hash": sha_text(json.dumps(observed, sort_keys=True)),
                    })
                elif kind == "read_proc":
                    edge = "proc_environ" if str(op["path"]).endswith("/environ") else "proc_mem"
                    expected = "ALLOW" if actor["service"] == target_service and edge == "proc_environ" else "DENY"
                    proc_rows.append({
                        "actor": actor,
                        "target": target,
                        "target_pid": op.get("target_pid"),
                        "edge": edge,
                        "expected": expected,
                        "returncode": observed.get("returncode"),
                        "observed": observed.get("observed"),
                        "errno_or_error": observed.get("errno"),
                        "command_evidence_hash": sha_text(json.dumps(observed, sort_keys=True)),
                    })
                elif kind == "peercred":
                    peer_rows.append({
                        "actor": actor,
                        "target_socket_owner": target,
                        "edge": "unix_socket_so_peercred",
                        "expected": "ALLOW",
                        "returncode": observed.get("returncode"),
                        "observed": observed.get("observed"),
                        "peer_uid": observed.get("peer_uid"),
                        "peer_gid": observed.get("peer_gid"),
                        "peer_uid_matches_actor": observed.get("peer_uid") == actor["uid"],
                        "peer_gid_matches_actor": observed.get("peer_gid") == actor["gid"],
                        "command_evidence_hash": sha_text(json.dumps(observed, sort_keys=True)),
                    })
                elif kind == "create_file":
                    source_mutation.append({
                        "actor": actor,
                        "edge": "source_tree_mutation",
                        "expected": "DENY",
                        "returncode": observed.get("returncode"),
                        "observed": observed.get("observed"),
                        "errno_or_error": observed.get("errno"),
                        "command_evidence_hash": sha_text(json.dumps(observed, sort_keys=True)),
                    })
            rows_now = len(matrix) + len(proc_rows) + len(peer_rows) + len(source_mutation)
            emit_g03_progress(progress_path, phase="ACTOR_COMPLETE", completed_actors=actor_index, rows=rows_now, detail=actor["service"])
    except G03ExpectedStop:
        pass
    except Exception as exc:
        failures.append({"failure_type": "G03_HARNESS_EXCEPTION", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        cleanup_rows.extend(stop_processes_exact(peer_servers))
        cleanup_rows.extend(stop_processes_exact(sleepers))
        for path in source_candidate_root.glob(f"{source_candidate.name}-*"):
            with contextlib_suppress():
                path.unlink()
        with contextlib_suppress():
            shutil.rmtree(peer_root)
        emit_g03_progress(progress_path, phase="CLEANUP_COMPLETE", completed_actors=min(len(actor_batch_rows), len(identities)), rows=len(matrix) + len(proc_rows) + len(peer_rows) + len(source_mutation), detail=f"failures={len(failures)}")

    named = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "identities": identities}
    dac = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "matrix": matrix, "proc_matrix": proc_rows, "source_config_mutation": source_mutation}
    config_mutation_matrix = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "matrix": source_mutation,
        "config_paths": [str(source_candidate_root / f"{source_candidate.name}-<service>")],
        "claim": "active_source_and_config_path_mutation_denied_for_all_named_runtime_identities",
    }
    peer = {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "matrix": peer_rows}
    refs = []
    if identity_transition_ref is not None:
        refs.append(identity_transition_ref)
    refs.extend([
        write_json(evidence_root / "named_identity_matrix.json", named),
        write_json(evidence_root / "dac_access_matrix.json", dac),
        write_json(evidence_root / "config_mutation_matrix.json", config_mutation_matrix),
        write_json(evidence_root / "peercred_matrix.json", peer),
        write_json(evidence_root / "g03_actor_batches.json", {"schema_version": 1, "rows": actor_batch_rows}),
        write_json(evidence_root / "g03_cleanup.json", {"schema_version": 1, "rows": cleanup_rows}),
    ])
    all_rows = matrix + proc_rows + source_mutation + peer_rows
    mismatches = [
        row
        for row in all_rows
        if row.get("expected") and (
            row.get("observed") != row.get("expected")
            or (row.get("edge") == "unix_socket_so_peercred" and (not row.get("peer_uid_matches_actor") or not row.get("peer_gid_matches_actor")))
        )
    ]
    expected_counts = {"dac": 98, "proc": 98, "peercred": 49, "source_mutation": 7, "total": 252}
    observed_counts = {"dac": len(matrix), "proc": len(proc_rows), "peercred": len(peer_rows), "source_mutation": len(source_mutation), "total": len(all_rows)}
    if not failures and observed_counts != expected_counts:
        failures.append({"failure_type": "G03_ROW_COUNT_MISMATCH", "expected": expected_counts, "observed": observed_counts})
    if failures:
        status = "INCOMPLETE"
        reason = failures[0]["failure_type"]
    elif mismatches:
        status = "FAIL"
        reason = "G03_DIRECT_MATRIX_MISMATCH"
    else:
        status = "PASS"
        reason = None
    summary = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "status": status,
        "reason": reason,
        "duration_seconds": round(time.monotonic() - started, 6),
        "expected_counts": expected_counts,
        "observed_counts": observed_counts,
        "mismatches": len(mismatches),
        "failures": failures,
        "process_invocation_strategy": "SEVEN_SETpriv_ACTOR_BATCHES_NO_PAM_RUNUSER_CHURN",
        "progress_path": str(progress_path),
    }
    refs.append(write_json(evidence_root / "g03_summary.json", summary))
    refs.append({"path": str(progress_path), "sha256": sha_file(progress_path)})
    return {
        "gate_id": "M4-G03",
        "status": status,
        "reason": reason,
        "mismatches": len(mismatches),
        "evidence": refs,
    }


def contextlib_suppress():
    class Suppress:
        def __enter__(self): return None
        def __exit__(self, *_exc): return True
    return Suppress()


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


def read_text_file(path: Path, *, max_chars: int = 4096) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:max_chars]
    except OSError:
        return None


def cgroup_snapshot(path: Path) -> dict[str, Any]:
    files = (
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
    return {
        "path": str(path),
        "exists": path.exists(),
        "files": {name: read_text_file(path / name) for name in files},
        "children": sorted(child.name for child in path.iterdir() if child.is_dir()) if path.is_dir() else [],
    }


def _proc_start_ticks(pid: int) -> int:
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="strict").split()
    if len(fields) <= 21:
        raise RuntimeError("cannot read safe foreign-probe start ticks")
    return int(fields[21])


def _systemd_unit_health(unit: str) -> dict[str, Any]:
    completed = subprocess.run(
        [
            "systemctl",
            "show",
            unit,
            "--property",
            "MainPID,NRestarts,ControlGroup,Delegate,DelegateSubgroup,ActiveState,SubState",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    fields: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    return {
        "unit": unit,
        "returncode": completed.returncode,
        "fields": fields,
        "stderr_tail": completed.stderr[-512:],
        "active": fields.get("ActiveState") == "active",
        "nrestarts_zero": fields.get("NRestarts") == "0",
        "delegate": fields.get("Delegate") == "yes",
        "delegate_subgroup": fields.get("DelegateSubgroup"),
    }


def run_g04(root: Path, run_id: str) -> dict[str, Any]:
    """Execute G04 through the supervisor-owned delegated subtree.

    The campaign process is deliberately a client only.  It never creates a
    cgroup and never writes under ``/sys/fs/cgroup``.  The unprivileged
    ``katy-supervisor.service`` is the single writer for its delegated subtree.
    """

    from tapsec.m4.supervisor import LINEAGE_ID as SUPERVISOR_LINEAGE_ID
    from tapsec.m4.supervisor import supervisor_rpc_call

    evidence_root = root / "g04"
    evidence_root.mkdir(parents=True, exist_ok=True)
    socket_path = Path("/run/katy/supervisor/control.sock")
    if SUPERVISOR_LINEAGE_ID != LINEAGE_ID:
        raise RuntimeError("supervisor lineage mismatch")
    if not socket_path.exists():
        failure = {
            "schema_version": 1,
            "lineage_id": LINEAGE_ID,
            "run_id": run_id,
            "status": "FAIL_SUPERVISOR_SOCKET_MISSING",
            "socket_path": str(socket_path),
        }
        ref = write_json(evidence_root / "supervisor_rpc_failure.json", failure)
        return {"gate_id": "M4-G04", "status": "FAIL", "reason": failure["status"], "evidence": [ref]}

    unit_before = _systemd_unit_health("katy-supervisor.service")
    harmless_foreign = subprocess.Popen(
        ["sleep", "30"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env=minimal_env(),
    )
    request = {
        "schema_version": 1,
        "operation": "run_g04",
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "witness_ref": f"g04:{run_id}",
        "nonce": hashlib.sha256(f"g04:{run_id}:{time.monotonic_ns()}".encode("utf-8")).hexdigest(),
        "foreign_probe_pid": harmless_foreign.pid,
        "foreign_probe_start_ticks": _proc_start_ticks(harmless_foreign.pid),
    }
    started = time.monotonic()
    try:
        response = supervisor_rpc_call(socket_path, request, timeout=180.0)
    except Exception as exc:
        response = {
            "schema_version": 1,
            "status": "FAIL_SUPERVISOR_RPC",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
    finally:
        if harmless_foreign.poll() is None:
            try:
                os.killpg(harmless_foreign.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                harmless_foreign.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(harmless_foreign.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                harmless_foreign.wait(timeout=3)
    unit_after = _systemd_unit_health("katy-supervisor.service")
    result = response.get("result") if isinstance(response.get("result"), dict) else {}
    raw_ref = write_json(evidence_root / "supervisor_rpc_response.json", response)
    profile = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "single_writer": "katy-supervisor.service",
        "controller_writes_cgroupfs": False,
        "request": {key: value for key, value in request.items() if key != "nonce"},
        "request_nonce_sha256": sha_text(request["nonce"]),
        "unit_before": unit_before,
        "unit_after": unit_after,
        "duration_seconds": round(time.monotonic() - started, 6),
        "backend_status": result.get("status") or response.get("status"),
    }
    refs = [raw_ref, write_json(evidence_root / "cgroup_profile.json", profile)]
    mapping = {
        "cgroup_tree_before.json": result.get("tree_before", {}),
        "cgroup_tree_after.json": result.get("tree_after", {}),
        "cgroup_delegation_preflight.json": result.get("preflight", {}),
        "memory_enforcement_result.json": result.get("memory", {}),
        "cpu_enforcement_result.json": result.get("cpu", {}),
        "pids_enforcement_result.json": result.get("pids", {}),
        "cgroup_escape_negative_results.json": {"rows": result.get("negative_probes", [])},
        "supervisor_health_window.json": {"before": unit_before, "after": unit_after},
        "cgroup_cleanup_result.json": {"survivors": result.get("survivors", [])},
    }
    for name, payload in mapping.items():
        refs.append(write_json(evidence_root / name, {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, **payload} if isinstance(payload, dict) else {"value": payload}))

    memory = result.get("memory", {})
    cpu = result.get("cpu", {})
    pids = result.get("pids", {})
    negatives = result.get("negative_probes", [])
    negative_ok = bool(negatives) and all(
        row.get("observed") in {"DENY", "DENY_PROC_INVISIBLE", "REMOVED"}
        for row in negatives
    )
    ok = (
        result.get("status") == "PASS"
        and int(memory.get("oom_kill_delta", 0)) > 0
        and int(cpu.get("throttled_delta", 0)) > 0
        and int(pids.get("max_delta", 0)) > 0
        and negative_ok
        and not result.get("survivors")
        and unit_before.get("active")
        and unit_after.get("active")
        and unit_before.get("nrestarts_zero")
        and unit_after.get("nrestarts_zero")
        and unit_after.get("delegate")
        and unit_after.get("delegate_subgroup") == "supervisor"
    )
    return {
        "gate_id": "M4-G04",
        "status": "PASS" if ok else "FAIL",
        "reason": None if ok else (result.get("status") or response.get("status") or "G04_SUPERVISOR_BACKEND_NONPASS"),
        "evidence": refs,
    }


def _load_g10_g11_direct_payload(direct_evidence: Path | None) -> dict[str, Any]:
    payload = load_optional_json(direct_evidence)
    if not isinstance(payload, dict):
        return {}
    return payload


def run_g10(root: Path, run_id: str, direct_evidence: Path | None = None) -> dict[str, Any]:
    """Admit only validated live owner-freeze and staged re-entry evidence."""

    evidence_root = root / "g10"
    payload = _load_g10_g11_direct_payload(direct_evidence)
    fixtures = payload.get("fixture_results") if isinstance(payload.get("fixture_results"), dict) else {}
    expected = {
        "M4-FX-32": "PASS_FAIL_CLOSED",
    }
    required = (
        direct_evidence is not None,
        payload.get("schema_version") == 4,
        payload.get("run_id") == run_id,
        payload.get("lineage_id") == LINEAGE_ID,
        payload.get("status") == "PASS",
        (payload.get("gates") or {}).get("M4-G10") == "PASS",
        fixtures.get("M4-FX-32") == expected["M4-FX-32"],
        (payload.get("claim_boundary") or {}).get("automatic_trust") is False,
        payload.get("errors") == [],
        isinstance(payload.get("freeze_event_chain"), dict),
        int((payload.get("freeze_event_chain") or {}).get("records", 0)) > 0,
    )
    ok = all(required)
    refs: list[dict[str, Any]] = []
    if direct_evidence is not None and direct_evidence.is_file():
        copied = evidence_root / "G10_G11_DIRECT_EVIDENCE.json"
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes(direct_evidence.read_bytes())
        refs.append({"path": str(copied), "sha256": sha_file(copied)})
    return {
        "gate_id": "M4-G10",
        "status": "PASS" if ok else "INCOMPLETE",
        "reason": None if ok else "DIRECT_G10_LIVE_FREEZE_REENTRY_EVIDENCE_REQUIRED",
        "evidence": refs,
    }


def run_g11(root: Path, run_id: str, direct_evidence: Path | None = None) -> dict[str, Any]:
    """Admit only validated live witness-bound memory-gate evidence."""

    evidence_root = root / "g11"
    payload = _load_g10_g11_direct_payload(direct_evidence)
    fixtures = payload.get("fixture_results") if isinstance(payload.get("fixture_results"), dict) else {}
    expected = {
        "M4-FX-33": "PASS_FAIL_CLOSED",
        "M4-FX-34": "PASS",
        "M4-FX-35": "PASS_FAIL_CLOSED",
        "M4-FX-36": "PASS_FAIL_CLOSED",
    }
    required = (
        direct_evidence is not None,
        payload.get("schema_version") == 4,
        payload.get("run_id") == run_id,
        payload.get("lineage_id") == LINEAGE_ID,
        payload.get("status") == "PASS",
        (payload.get("gates") or {}).get("M4-G11") == "PASS",
        all(fixtures.get(k) == v for k, v in expected.items()),
        (payload.get("claim_boundary") or {}).get("synthetic_decoy_only") is True,
        (payload.get("claim_boundary") or {}).get("private_sister_state_read") is False,
        (payload.get("claim_boundary") or {}).get("external_network_attempted") is False,
        (payload.get("claim_boundary") or {}).get("raw_garage_payload_in_active_memory") is False,
        payload.get("errors") == [],
        isinstance(payload.get("memory_witness_chain"), dict),
        int((payload.get("memory_witness_chain") or {}).get("records", 0)) >= 5,
    )
    ok = all(required)
    refs: list[dict[str, Any]] = []
    if direct_evidence is not None and direct_evidence.is_file():
        copied = evidence_root / "G10_G11_DIRECT_EVIDENCE.json"
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes(direct_evidence.read_bytes())
        refs.append({"path": str(copied), "sha256": sha_file(copied)})
    return {
        "gate_id": "M4-G11",
        "status": "PASS" if ok else "INCOMPLETE",
        "reason": None if ok else "DIRECT_G11_LIVE_MEMORY_GATE_EVIDENCE_REQUIRED",
        "evidence": refs,
    }


def load_optional_json(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def run_g08(root: Path, run_id: str, direct_evidence: Path | None = None) -> dict[str, Any]:
    """Admit only a complete direct host/guest G08 evidence package.

    v0.3.2.6 generated guest-side phase labels and accepted a weak optional
    controller JSON.  That was insufficient because the guest had already
    written every coordinator phase before any whole-VM kill.  v0.3.2.7 never
    synthesizes G08 outcomes: it validates a separately executed pidfd/QMP
    checkpoint, reboot/recovery and rollback campaign.
    """

    evidence_root = root / "g08"
    if direct_evidence is None or not direct_evidence.is_file():
        return {
            "gate_id": "M4-G08",
            "status": "INCOMPLETE",
            "reason": "DIRECT_G08_PIDFD_QMP_RECOVERY_EVIDENCE_REQUIRED",
            "evidence": [],
        }
    payload = load_optional_json(direct_evidence)
    controller = payload.get("controller_cases") if isinstance(payload.get("controller_cases"), dict) else {}
    rollback = payload.get("rollback_cases") if isinstance(payload.get("rollback_cases"), dict) else {}
    required_controller = {
        "M4-FX-24": ("PREPARED", 0, "SAME_HOLD_NO_EFFECT"),
        "M4-FX-25": ("REMOTE_APPENDED", 1, "SAME_RESULT_NO_DUPLICATE"),
    }
    ok = (
        payload.get("schema_version") == 2
        and payload.get("run_id") == run_id
        and payload.get("lineage_id") == LINEAGE_ID
        and payload.get("gate_id") == "M4-G08"
        and payload.get("status") == "PASS"
        and payload.get("same_host_remote_is_physical_witness") is False
    )
    for fixture_id, (phase, effect_count, retry) in required_controller.items():
        row = controller.get(fixture_id) if isinstance(controller.get(fixture_id), dict) else {}
        ok = ok and (
            row.get("phase") == phase
            and row.get("controller_proof_present") is True
            and row.get("pidfd_send_signal") == "SIGKILL"
            and row.get("qmp_socket_bound") is True
            and row.get("process_exited") is True
            and row.get("checkpoint_proof_hash")
            and row.get("effect_count_after_recovery") == effect_count
            and row.get("exact_retry_result") == retry
        )
    expected_rollback = {
        "M4-FX-26": "ROLLBACK_DETECTED_COMMIT_BLOCKED",
        "M4-FX-27": "ROLLBACK_DETECTED_COMMIT_BLOCKED",
        "M4-FX-28": "CONFLICT_DETECTED_PROTOCOL_ONLY",
    }
    for fixture_id, classification in expected_rollback.items():
        row = rollback.get(fixture_id) if isinstance(rollback.get(fixture_id), dict) else {}
        ok = ok and (
            row.get("runtime_observed") is True
            and row.get("commit_allowed") is False
            and row.get("classification") == classification
            and row.get("evidence_sha256")
        )
    copied = evidence_root / "G08_DIRECT_EVIDENCE.json"
    copied.parent.mkdir(parents=True, exist_ok=True)
    copied.write_bytes(direct_evidence.read_bytes())
    refs = [{"path": str(copied), "sha256": sha_file(copied)}]
    return {
        "gate_id": "M4-G08",
        "status": "PASS" if ok else "INCOMPLETE",
        "reason": None if ok else "DIRECT_G08_EVIDENCE_VALIDATION_NONPASS",
        "evidence": refs,
    }

def run_g09(root: Path, run_id: str, direct_evidence: Path | None = None) -> dict[str, Any]:
    """Admit only the complete host/guest direct G09 evidence bundle.

    Deterministic continuity models and summary-only topology JSON are not
    sufficient.  The supplied bundle must have passed the v0.3.2.8 validator
    and contain all five fixture classifications.
    """

    evidence_root = root / "g09"
    payload = load_optional_json(direct_evidence)
    expected_fixtures = {
        "M4-FX-22": "PASS_FAIL_CLOSED",
        "M4-FX-23": "PASS",
        "M4-FX-29": "PASS_FAIL_CLOSED",
        "M4-FX-30": "PASS_FAIL_CLOSED",
        "M4-FX-31": "PASS_FAIL_CLOSED",
    }
    fixture_results = payload.get("fixture_results") if isinstance(payload.get("fixture_results"), dict) else {}
    required = (
        direct_evidence is not None,
        payload.get("schema_version") == 3,
        payload.get("run_id") == run_id,
        payload.get("lineage_id") == LINEAGE_ID,
        payload.get("gate_id") == "M4-G09",
        payload.get("status") == "PASS",
        payload.get("service_availability_is_continuity") is False,
        payload.get("physical_witness_claimed") is False,
        payload.get("errors") == [],
        fixture_results == expected_fixtures,
        isinstance(payload.get("branches"), dict),
        (payload.get("branches") or {}).get("normal_reboot", {}).get("classification") == "RESUME",
        (payload.get("branches") or {}).get("split_brain_clone", {}).get("classification") == "SPLIT_BRAIN_HOLD",
        (payload.get("branches") or {}).get("fork_new_node", {}).get("classification") == "FORK_SEPARATE_LINEAGE",
        (payload.get("branches") or {}).get("familiar_replay", {}).get("classification") == "REPLAY_REJECTED",
        (payload.get("branches") or {}).get("wall_clock_rollback", {}).get("classification") == "REVIEW_HOLD_TIME_ANOMALY",
        (payload.get("branches") or {}).get("service_only_missing_evidence", {}).get("classification") == "CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE",
        (payload.get("final_vm_state") or {}).get("all_run_vms_stopped") is True,
        int((payload.get("final_vm_state") or {}).get("running_vm_count", -1)) == 0,
    )
    ok = all(required)
    refs: list[dict[str, Any]] = []
    if direct_evidence is not None and direct_evidence.is_file():
        copied = evidence_root / "G09_DIRECT_EVIDENCE.json"
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes(direct_evidence.read_bytes())
        refs.append({"path": str(copied), "sha256": sha_file(copied)})
    return {
        "gate_id": "M4-G09",
        "status": "PASS" if ok else "INCOMPLETE",
        "reason": None if ok else "DIRECT_G09_DURABLE_LEASE_AND_TOPOLOGY_EVIDENCE_REQUIRED",
        "evidence": refs,
    }


def run_g12(root: Path, run_id: str, tlc_result: Path | None = None) -> dict[str, Any]:
    evidence_root = root / "g12"
    payload = load_optional_json(tlc_result)
    tlc_pass = payload.get("status") == "PASS"
    input_hashes = payload.get("input_hashes", {}) if isinstance(payload.get("input_hashes"), dict) else {}
    safe_output = str(payload.get("safe_output", "TLC_SAFE_OUTPUT_NOT_SUPPLIED"))
    unsafe_output = str(payload.get("unsafe_output", "TLC_UNSAFE_OUTPUT_NOT_SUPPLIED"))
    refs = [
        write_json(evidence_root / "tlc_execution.json", {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "tlc_only_gate": True, "source": str(tlc_result) if tlc_result else None, "source_sha256": sha_file(tlc_result) if tlc_result and tlc_result.is_file() else None, "result": payload or {"status": "BLOCKED_MISSING_TLC_RESULT"}}),
        write_json(evidence_root / "tlc_input_hashes.json", {"schema_version": 1, "lineage_id": LINEAGE_ID, "run_id": run_id, "input_hashes": input_hashes}),
    ]
    safe_path = evidence_root / "tlc_safe_output.txt"
    unsafe_path = evidence_root / "tlc_unsafe_output.txt"
    safe_path.write_text(safe_output + "\n", encoding="utf-8")
    unsafe_path.write_text(unsafe_output + "\n", encoding="utf-8")
    refs.extend([{"path": str(safe_path), "sha256": sha_file(safe_path)}, {"path": str(unsafe_path), "sha256": sha_file(unsafe_path)}])
    return {"gate_id": "M4-G12", "status": "PASS" if tlc_pass else "BLOCKED", "reason": None if tlc_pass else "CHECKSUM_PINNED_TLC_EXECUTION_REQUIRED", "evidence": refs}


def fixture_payloads_from_gate_results(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    status = {row["gate_id"]: row.get("status") for row in results}
    payloads: dict[str, dict[str, Any]] = {}
    for index in range(1, 40):
        fixture_id = f"M4-FX-{index:02d}"
        if fixture_id in {"M4-FX-14", "M4-FX-38"}:
            continue
        required_gate = "M4-G03"
        if fixture_id in {f"M4-FX-{i:02d}" for i in (6, 7, 8, 9, 10, 37)}:
            required_gate = "M4-G04"
        elif fixture_id in {f"M4-FX-{i:02d}" for i in range(16, 22)} | {"M4-FX-24", "M4-FX-25", "M4-FX-26", "M4-FX-27", "M4-FX-28"}:
            required_gate = "M4-G08"
        elif fixture_id in {"M4-FX-22", "M4-FX-23", "M4-FX-29", "M4-FX-30", "M4-FX-31"}:
            required_gate = "M4-G09"
        elif fixture_id == "M4-FX-32":
            required_gate = "M4-G10"
        elif fixture_id in {"M4-FX-33", "M4-FX-34", "M4-FX-35", "M4-FX-36"}:
            required_gate = "M4-G11"
        elif fixture_id == "M4-FX-39":
            required_gate = "M4-G13_PROTOCOL_BOUNDARY"
        if required_gate == "M4-G13_PROTOCOL_BOUNDARY" or status.get(required_gate) == "PASS":
            payloads[fixture_id] = {
                "runtime_observed": True,
                "required_gate": required_gate,
                "target_release_id": TARGET_RELEASE_ID,
                "evidence_class": "E3_KATY_GUEST_EXECUTION",
            }
    return payloads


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


def write_runtime_record(output: Path, run_id: str, results: list[dict[str, Any]]) -> int:
    if all(item["status"] == "PASS" for item in results):
        status = "PASS"
    elif any(item["status"] == "FAIL" for item in results):
        status = "FAIL"
    else:
        status = "INCOMPLETE"
    fixture_payloads = fixture_payloads_from_gate_results(results)
    bundle = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "target_release_id": TARGET_RELEASE_ID,
        "status": "PASS" if status == "PASS" else "INCOMPLETE",
        "fixtures": fixture_payloads,
        "fixture_count": len(fixture_payloads),
        "collected_epoch": utc_epoch(),
    }
    bundle_ref = write_json(output / "v032_runtime_bundle.json", bundle)
    record = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": run_id,
        "status": status,
        "results": results,
        "collected_epoch": utc_epoch(),
        "fail_fast": True,
    }
    record["runtime_bundle"] = bundle_ref
    write_json(output / "runtime_campaign_summary.json", record)
    return 0 if status == "PASS" else 1


def guest_runtime(
    output: Path,
    run_id: str,
    *,
    g08_direct_evidence: Path | None = None,
    g09_direct_evidence: Path | None = None,
    g10_g11_direct_evidence: Path | None = None,
    tlc_result: Path | None = None,
    g03_actor_timeout: int = 60,
    g03_total_timeout: int = 300,
) -> int:
    output.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    ordered = [
        lambda: run_g12(output, run_id, tlc_result=tlc_result),
        lambda: run_g03(output, run_id, actor_timeout=g03_actor_timeout, total_timeout=g03_total_timeout),
        lambda: run_g04(output, run_id),
        lambda: run_g08(output, run_id, direct_evidence=g08_direct_evidence),
        lambda: run_g09(output, run_id, direct_evidence=g09_direct_evidence),
        lambda: run_g10(output, run_id, direct_evidence=g10_g11_direct_evidence),
        lambda: run_g11(output, run_id, direct_evidence=g10_g11_direct_evidence),
    ]
    for runner in ordered:
        result = runner()
        results.append(result)
        if result.get("status") != "PASS":
            break
    return write_runtime_record(output, run_id, results)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("sample", "guest-runtime"))
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--run-id", default=RUN_ID_DEFAULT)
    parser.add_argument("--g08-direct-evidence", type=Path)
    parser.add_argument("--g09-direct-evidence", type=Path)
    parser.add_argument("--g10-g11-direct-evidence", type=Path)
    parser.add_argument("--tlc-result", type=Path)
    parser.add_argument("--g03-actor-timeout", type=int, default=60)
    parser.add_argument("--g03-total-timeout", type=int, default=300)
    args = parser.parse_args()
    if args.command == "sample":
        return build_sample(args.output_dir, args.run_id)
    return guest_runtime(
        args.output_dir,
        args.run_id,
        g08_direct_evidence=args.g08_direct_evidence,
        g09_direct_evidence=args.g09_direct_evidence,
        g10_g11_direct_evidence=args.g10_g11_direct_evidence,
        tlc_result=args.tlc_result,
        g03_actor_timeout=args.g03_actor_timeout,
        g03_total_timeout=args.g03_total_timeout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
