"""Host-side exact-QEMU controller for M4-G08.

The controller performs no process discovery.  The caller must supply one exact
QEMU PID, QMP socket, expected QMP name and active overlay path from the
reviewed Katy VM harness.  Before SIGKILL it validates all bindings twice,
atomically consumes one fresh signed guest checkpoint proof, opens a pidfd and
uses ``signal.pidfd_send_signal``.  There is no ``os.kill`` fallback.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import select
import signal
import socket
import stat
import time
from pathlib import Path
from typing import Any

from .g08_protocol import (
    EXPECTED_PHASES,
    G08ProtocolError,
    SCHEMA_VERSION,
    atomic_write_json,
    canonical_json,
    fsync_dir,
    load_json,
    sha256_file,
    sha256_text,
    verify_coordinator_journal,
    verify_signed_proof,
)


class G08ControllerError(G08ProtocolError):
    """Typed host-controller failure.  No signal should be sent before validation."""


class G08SignalOutcomeError(G08ControllerError):
    """Failure after pidfd SIGKILL with preserved partial controller evidence."""

    def __init__(self, message: str, *, evidence: dict[str, Any]):
        super().__init__(message)
        self.evidence = dict(evidence)


def proc_start_ticks(pid: int, *, proc_root: Path = Path("/proc")) -> int:
    raw = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
    end = raw.rfind(")")
    if end < 0:
        raise G08ControllerError("invalid /proc/PID/stat format")
    fields = raw[end + 2 :].split()
    # fields starts at stat field 3 (state); starttime is field 22 => index 19.
    if len(fields) <= 19:
        raise G08ControllerError("short /proc/PID/stat")
    return int(fields[19])


def proc_state(pid: int, *, proc_root: Path = Path("/proc")) -> str:
    raw = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
    end = raw.rfind(")")
    if end < 0:
        raise G08ControllerError("invalid /proc/PID/stat format")
    fields = raw[end + 2 :].split()
    if not fields:
        raise G08ControllerError("short /proc/PID/stat")
    return fields[0]


def proc_cmdline(pid: int, *, proc_root: Path = Path("/proc")) -> list[str]:
    raw = (proc_root / str(pid) / "cmdline").read_bytes()
    return [part.decode("utf-8", errors="surrogateescape") for part in raw.split(b"\0") if part]


def proc_exe(pid: int, *, proc_root: Path = Path("/proc")) -> str:
    return os.readlink(proc_root / str(pid) / "exe")


def _recv_qmp_json(stream: socket.SocketIO, *, deadline: float) -> dict[str, Any]:
    while time.monotonic() < deadline:
        raw = stream.readline()
        if not raw:
            raise G08ControllerError("QMP connection closed")
        try:
            payload = json.loads(raw.decode("utf-8", errors="strict"))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and "event" not in payload:
            return payload
    raise G08ControllerError("QMP response timeout")


def qmp_session(socket_path: Path, commands: list[str], *, timeout: float = 5.0) -> list[dict[str, Any]]:
    path = Path(socket_path)
    mode = path.stat().st_mode
    if not stat.S_ISSOCK(mode):
        raise G08ControllerError("QMP path is not a Unix socket")
    deadline = time.monotonic() + timeout
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(path))
        stream = client.makefile("rwb", buffering=0)
        greeting = _recv_qmp_json(stream, deadline=deadline)
        if "QMP" not in greeting:
            raise G08ControllerError("QMP greeting missing")
        stream.write(b'{"execute":"qmp_capabilities"}\r\n')
        capabilities = _recv_qmp_json(stream, deadline=deadline)
        if "return" not in capabilities:
            raise G08ControllerError("QMP capabilities rejected")
        responses: list[dict[str, Any]] = []
        for command in commands:
            stream.write((json.dumps({"execute": command}, separators=(",", ":")) + "\r\n").encode("utf-8"))
            responses.append(_recv_qmp_json(stream, deadline=deadline))
        return responses
    finally:
        client.close()


def qmp_identity(socket_path: Path, *, timeout: float = 5.0) -> dict[str, Any]:
    name_response, status_response = qmp_session(socket_path, ["query-name", "query-status"], timeout=timeout)
    name = (name_response.get("return") or {}).get("name")
    status = status_response.get("return") or {}
    if not isinstance(name, str) or not isinstance(status, dict):
        raise G08ControllerError("QMP identity response malformed")
    return {"name": name, "status": status}


def _cmdline_contains(cmdline: list[str], value: str) -> bool:
    return any(value == item or value in item for item in cmdline)


def validate_qemu_binding(
    *,
    pid: int,
    qmp_socket: Path,
    expected_qmp_name: str,
    overlay_path: Path,
    expected_start_ticks: int | None = None,
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    if pid <= 1:
        raise G08ControllerError("QEMU PID must be > 1")
    start_ticks = proc_start_ticks(pid, proc_root=proc_root)
    if expected_start_ticks is not None and start_ticks != expected_start_ticks:
        raise G08ControllerError("QEMU start ticks changed")
    exe = proc_exe(pid, proc_root=proc_root)
    if "qemu-system" not in Path(exe).name:
        raise G08ControllerError(f"target executable is not qemu-system: {exe}")
    cmdline = proc_cmdline(pid, proc_root=proc_root)
    if not _cmdline_contains(cmdline, str(qmp_socket)):
        raise G08ControllerError("QEMU cmdline does not contain QMP socket")
    if not _cmdline_contains(cmdline, str(overlay_path)):
        raise G08ControllerError("QEMU cmdline does not contain active Katy overlay")
    identity = qmp_identity(qmp_socket)
    if identity["name"] != expected_qmp_name:
        raise G08ControllerError(f"QMP name mismatch: {identity['name']} != {expected_qmp_name}")
    if identity["status"].get("running") is not True or identity["status"].get("status") != "running":
        raise G08ControllerError("QMP reports VM not running")
    sock_stat = qmp_socket.stat()
    return {
        "pid": pid,
        "start_ticks": start_ticks,
        "exe": exe,
        "cmdline_sha256": sha256_text("\0".join(cmdline)),
        "qmp_socket": str(qmp_socket),
        "qmp_socket_dev": sock_stat.st_dev,
        "qmp_socket_inode": sock_stat.st_ino,
        "qmp_name": identity["name"],
        "qmp_status": identity["status"],
        "overlay_path": str(overlay_path),
    }


def create_challenge(
    *,
    output: Path,
    run_id: str,
    lineage_id: str,
    fixture_id: str,
    pid: int,
    qmp_socket: Path,
    expected_qmp_name: str,
    overlay_path: Path,
    freshness_seconds: int = 180,
) -> dict[str, Any]:
    if fixture_id not in EXPECTED_PHASES:
        raise G08ControllerError("unsupported fixture")
    binding = validate_qemu_binding(
        pid=pid,
        qmp_socket=qmp_socket,
        expected_qmp_name=expected_qmp_name,
        overlay_path=overlay_path,
    )
    now = time.time()
    challenge = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": lineage_id,
        "fixture_id": fixture_id,
        "expected_phase": EXPECTED_PHASES[fixture_id],
        "nonce": secrets.token_hex(32),
        "issued_at_epoch": now,
        "expires_at_epoch": now + max(30, int(freshness_seconds)),
        "qemu_binding": {**binding, "start_nonce": secrets.token_hex(32)},
    }
    atomic_write_json(output, challenge)
    return challenge


def capture_start_context(
    *,
    output: Path,
    run_id: str,
    lineage_id: str,
    fixture_id: str,
    pid: int,
    qmp_socket: Path,
    expected_qmp_name: str,
    overlay_path: Path,
) -> dict[str, Any]:
    """Capture a fresh post-crash QEMU start identity for recovery validation."""

    if fixture_id not in EXPECTED_PHASES:
        raise G08ControllerError("unsupported fixture")
    binding = validate_qemu_binding(
        pid=pid,
        qmp_socket=qmp_socket,
        expected_qmp_name=expected_qmp_name,
        overlay_path=overlay_path,
    )
    context = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": lineage_id,
        "fixture_id": fixture_id,
        "captured_at_epoch": time.time(),
        "qemu_binding": {**binding, "start_nonce": secrets.token_hex(32)},
    }
    atomic_write_json(output, context)
    return context


def validate_checkpoint_binding(
    *,
    challenge_path: Path,
    proof_path: Path,
    journal_path: Path,
    expected_fixture_id: str,
    expected_run_id: str,
    expected_lineage_id: str,
    require_fresh: bool = True,
) -> dict[str, Any]:
    challenge = load_json(challenge_path)
    proof = load_json(proof_path)
    payload = verify_signed_proof(proof)
    journal = verify_coordinator_journal(journal_path)
    expected_phase = EXPECTED_PHASES.get(expected_fixture_id)
    required = (
        challenge.get("schema_version") == SCHEMA_VERSION,
        challenge.get("run_id") == expected_run_id,
        challenge.get("lineage_id") == expected_lineage_id,
        challenge.get("fixture_id") == expected_fixture_id,
        challenge.get("expected_phase") == expected_phase,
        payload.get("schema_version") == SCHEMA_VERSION,
        payload.get("run_id") == expected_run_id,
        payload.get("lineage_id") == expected_lineage_id,
        payload.get("fixture_id") == expected_fixture_id,
        payload.get("observed_phase") == expected_phase,
        payload.get("expected_phase") == expected_phase,
        payload.get("challenge_sha256") == sha256_file(challenge_path),
        payload.get("challenge_nonce") == challenge.get("nonce"),
        payload.get("qemu_binding") == challenge.get("qemu_binding"),
        payload.get("journal_sha256") == journal["journal_sha256"],
        payload.get("durable_record_hash") == journal["last_record_hash"],
        payload.get("journal_record_count") == journal["record_count"],
        payload.get("action_id") == journal["last_action_id"],
        journal["last_phase"] == expected_phase,
    )
    if not all(required):
        raise G08ControllerError("checkpoint/challenge/journal binding mismatch")
    issued = float(payload.get("issued_at_epoch", 0))
    challenge_issued = float(challenge.get("issued_at_epoch", 0))
    challenge_expires = float(challenge.get("expires_at_epoch", 0))
    if issued < challenge_issued or issued > challenge_expires:
        raise G08ControllerError("checkpoint proof outside challenge validity window")
    if require_fresh and challenge_expires <= time.time():
        raise G08ControllerError("checkpoint challenge expired")
    return {"challenge": challenge, "proof": proof, "payload": payload, "journal": journal}


def atomic_consume_proof(proof_path: Path, consumed_root: Path, *, claim_material: dict[str, Any]) -> tuple[str, Path]:
    proof_path = Path(proof_path)
    consumed_root = Path(consumed_root)
    claim_id = sha256_text(canonical_json(claim_material))
    destination = consumed_root / claim_id / proof_path.name
    destination.parent.mkdir(parents=True, exist_ok=False)
    os.replace(proof_path, destination)
    fsync_dir(destination.parent)
    fsync_dir(consumed_root)
    return claim_id, destination


def _pidfd_kill_and_wait(pid: int, *, expected_start_ticks: int, timeout: float = 30.0) -> dict[str, Any]:
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise G08ControllerError("pidfd signal mechanism unavailable")
    if proc_start_ticks(pid) != expected_start_ticks:
        raise G08ControllerError("PID reused before pidfd open")
    pidfd = os.pidfd_open(pid, 0)
    evidence: dict[str, Any] = {"pidfd_opened": True, "pidfd_send_signal": None, "process_exited": False}
    try:
        if proc_start_ticks(pid) != expected_start_ticks:
            raise G08ControllerError("PID reused after pidfd open")
        evidence.update({"signal_epoch": time.time(), "signal_monotonic_ns": time.monotonic_ns()})
        signal.pidfd_send_signal(pidfd, signal.SIGKILL, None, 0)
        evidence["pidfd_send_signal"] = "SIGKILL"
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        events = poller.poll(max(1, int(timeout * 1000)))
        if not events:
            raise G08SignalOutcomeError("QEMU did not exit after pidfd SIGKILL", evidence=evidence)
        process_gone = not Path(f"/proc/{pid}").exists()
        zombie_observed = False
        if not process_gone:
            try:
                state = proc_state(pid)
                zombie_observed = state == "Z"
                process_gone = zombie_observed or proc_start_ticks(pid) != expected_start_ticks
            except OSError:
                process_gone = True
        evidence["zombie_observed_before_parent_reap"] = zombie_observed
        if not process_gone:
            raise G08SignalOutcomeError(
                "QEMU PID still refers to a live original process after pidfd signal",
                evidence=evidence,
            )
        evidence["process_exited"] = True
        return evidence
    finally:
        os.close(pidfd)


def append_control_ledger(path: Path, record: dict[str, Any]) -> str:
    path = Path(path)
    prior = "0" * 64
    if path.exists():
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if lines:
            try:
                previous = json.loads(lines[-1])
                prior = str(previous["ledger_record_hash"])
            except Exception as exc:
                raise G08ControllerError("control ledger tail is invalid") from exc
    row = {**record, "prior_ledger_hash": prior}
    row["ledger_record_hash"] = sha256_text(canonical_json(row))
    path.parent.mkdir(parents=True, exist_ok=True)
    created = not path.exists()
    with path.open("a", encoding="utf-8") as handle:
        handle.write(canonical_json(row) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    if created:
        fsync_dir(path.parent)
    return row["ledger_record_hash"]


def execute_checkpoint_power_cut(
    *,
    challenge_path: Path,
    proof_path: Path,
    journal_path: Path,
    consumed_root: Path,
    output_path: Path,
    ledger_path: Path,
    fixture_id: str,
    run_id: str,
    lineage_id: str,
    pid: int,
    qmp_socket: Path,
    expected_qmp_name: str,
    overlay_path: Path,
    wait_timeout: float = 30.0,
) -> dict[str, Any]:
    """Validate and kill exactly one QEMU process, writing evidence atomically."""

    signal_delivered = False
    armed_ledger_hash: str | None = None
    result: dict[str, Any]
    try:
        binding = validate_checkpoint_binding(
            challenge_path=challenge_path,
            proof_path=proof_path,
            journal_path=journal_path,
            expected_fixture_id=fixture_id,
            expected_run_id=run_id,
            expected_lineage_id=lineage_id,
        )
        challenge = binding["challenge"]
        expected_binding = challenge["qemu_binding"]
        live = validate_qemu_binding(
            pid=pid,
            qmp_socket=qmp_socket,
            expected_qmp_name=expected_qmp_name,
            overlay_path=overlay_path,
            expected_start_ticks=int(expected_binding["start_ticks"]),
        )
        for key in ("pid", "start_ticks", "qmp_socket", "qmp_socket_dev", "qmp_socket_inode", "qmp_name", "overlay_path", "cmdline_sha256"):
            if live.get(key) != expected_binding.get(key):
                raise G08ControllerError(f"live QEMU binding changed at field {key}")
        proof_sha = sha256_file(proof_path)
        journal_sha = sha256_file(journal_path)
        claim_material = {
            "run_id": run_id,
            "lineage_id": lineage_id,
            "fixture_id": fixture_id,
            "phase": EXPECTED_PHASES[fixture_id],
            "qemu_pid": pid,
            "qemu_start_ticks": live["start_ticks"],
            "qemu_start_nonce": expected_binding["start_nonce"],
            "checkpoint_proof_sha256": proof_sha,
            "journal_sha256": journal_sha,
        }
        claim_id, consumed = atomic_consume_proof(proof_path, consumed_root, claim_material=claim_material)
        try:
            consumed_relpath = consumed.relative_to(output_path.parent).as_posix()
        except ValueError as exc:
            raise G08ControllerError("consumed proof must remain inside the fixture evidence directory") from exc
        armed_ledger_hash = append_control_ledger(
            ledger_path,
            {
                "event": "ARMED",
                "run_id": run_id,
                "lineage_id": lineage_id,
                "fixture_id": fixture_id,
                "claim_id": claim_id,
                "checkpoint_proof_sha256": proof_sha,
                "journal_sha256": journal_sha,
                "qemu_pid": pid,
                "qemu_start_ticks": live["start_ticks"],
                "qemu_start_nonce": expected_binding["start_nonce"],
                "timestamp_epoch": time.time(),
            },
        )
        kill = _pidfd_kill_and_wait(pid, expected_start_ticks=int(live["start_ticks"]), timeout=wait_timeout)
        signal_delivered = True
        qmp_unreachable = False
        try:
            qmp_identity(qmp_socket, timeout=1.0)
        except Exception:
            qmp_unreachable = True
        if not qmp_unreachable:
            raise G08ControllerError("QMP remained reachable after QEMU exit")
        result = {
            "schema_version": SCHEMA_VERSION,
            "status": "PASS",
            "run_id": run_id,
            "lineage_id": lineage_id,
            "fixture_id": fixture_id,
            "checkpoint_phase": EXPECTED_PHASES[fixture_id],
            "controller_bound": True,
            "qmp_socket_bound": True,
            "qmp_unreachable_after_exit": True,
            "checkpoint_proof_hash": proof_sha,
            "journal_copy_hash": journal_sha,
            "durable_record_hash": binding["journal"]["last_record_hash"],
            "checkpoint_public_key_sha256": sha256_text(binding["proof"]["public_key_hex"]),
            "claim_id": claim_id,
            "consumed_proof_relpath": consumed_relpath,
            "armed_control_ledger_record_hash": armed_ledger_hash,
            "qemu_binding": live,
            **kill,
        }
    except Exception as exc:  # typed fail; never claim PASS
        partial = dict(exc.evidence) if isinstance(exc, G08SignalOutcomeError) else {}
        signal_delivered = signal_delivered or partial.get("pidfd_send_signal") == "SIGKILL"
        result = {
            "schema_version": SCHEMA_VERSION,
            "status": "FAIL_CONTROLLER_AFTER_SIGNAL" if signal_delivered else "FAIL_CONTROLLER_BEFORE_SIGNAL",
            "run_id": run_id,
            "lineage_id": lineage_id,
            "fixture_id": fixture_id,
            "signal_delivered": signal_delivered,
            "error_type": type(exc).__name__,
            "error": str(exc),
            **partial,
        }
    result_payload_sha256 = sha256_text(canonical_json(result))
    ledger_hash = append_control_ledger(
        ledger_path,
        {
            "event": "TERMINAL",
            "run_id": run_id,
            "lineage_id": lineage_id,
            "fixture_id": fixture_id,
            "result_status": result["status"],
            "signal_delivered": signal_delivered,
            "result_payload_sha256": result_payload_sha256,
            "timestamp_epoch": time.time(),
        },
    )
    result["result_payload_sha256"] = result_payload_sha256
    result["control_ledger_record_hash"] = ledger_hash
    atomic_write_json(output_path, result)
    return result
