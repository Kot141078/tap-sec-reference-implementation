#!/usr/bin/env python3
"""Direct dual-swtpm fixture support for M4-FX-12 (repair v0.3.2.12).

This revision keeps the loopback-TCP TCTI from v0.3.2.11, but repairs direct
TPM resource handling.  With a direct simulator TCTI there is no resource
manager to flush transient objects when each tpm2-tools process exits.  The
fixture therefore persists each disposable primary parent, explicitly flushes
transient object slots, proves the slot inventory before/after the positive
round-trip, and only accepts the wrong-context negative control when it is a
typed parent-integrity rejection (0x1DF).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping


PERSISTENT_HANDLE = "0x81010010"

TRANSPORT_MARKERS = (
    "could not load tcti",
    "failed to instantiate tcti",
    "tcti init",
    "tcti initialize",
    "connection refused",
    "connection reset",
    "no such file or directory",
    "unable to connect",
    "failed to connect",
    "socket error",
    "unknown tcti",
    "unsupported tcti",
)

TRANSIENT_CAPACITY_MARKERS = (
    "0x00000902",
    "0x902",
    "out of memory for object contexts",
    "tpm:warn(2.0): out of memory for object contexts",
)

TPM_OBJECT_REJECTION_MARKERS = (
    "0x000001df",
    "0x1df",
    "integrity check failed",
    "tpm:parameter(1):integrity",
)

FATAL_TOOL_MARKERS = (
    "error while loading shared libraries",
    "symbol lookup error",
    "not found",
    "permission denied",
    "exec format error",
)


@dataclass(frozen=True)
class ContextRuntime:
    label: str
    state_dir: Path
    server_port: int
    ctrl_port: int
    tcti: str
    process: subprocess.Popen[str]


class FX12StepFailure(RuntimeError):
    def __init__(self, reason: str, *, label: str = "", result: Mapping[str, Any] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.label = label
        self.result = dict(result or {})


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def safe_excerpt(text: str, *, temp_root: Path | None = None, limit: int = 600) -> str:
    value = normalize_text(text)
    if temp_root is not None:
        value = value.replace(str(temp_root), "<TMP>")
    value = re.sub(r"g14-synthetic-sealed-secret", "<REDACTED_SYNTHETIC_SECRET>", value)
    value = re.sub(r"(?i)(secret\.bin|seal\.priv)", "<REDACTED_FILE>", value)
    return value[:limit]


def extract_tpm_rc(stderr: str) -> str | None:
    text = normalize_text(stderr)
    patterns = (
        r"Esys_[A-Za-z0-9_]+\((0x[0-9A-Fa-f]+)\)",
        r"ErrorCode\s*\((0x[0-9A-Fa-f]+)\)",
        r"\b(0x00000902|0x000001df|0x902|0x1df)\b",
    )
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            try:
                return hex(int(match.group(1), 16))
            except ValueError:
                return match.group(1).lower()
    return None


def classify_stderr(stderr: str) -> str:
    low = normalize_text(stderr).lower()
    if any(marker in low for marker in TRANSPORT_MARKERS):
        return "TCTI_TRANSPORT_OR_LOADER_FAILURE"
    if any(marker in low for marker in FATAL_TOOL_MARKERS):
        return "TOOLCHAIN_OR_EXECUTION_FAILURE"
    if any(marker in low for marker in TRANSIENT_CAPACITY_MARKERS):
        return "TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED"
    if any(marker in low for marker in TPM_OBJECT_REJECTION_MARKERS):
        return "TPM_OBJECT_REJECTED"
    if low.strip():
        return "UNCLASSIFIED_NONEMPTY_STDERR"
    return "EMPTY_STDERR"


def parse_handles(stdout: Any) -> list[str]:
    handles = {hex(int(value, 16)) for value in re.findall(r"0x[0-9A-Fa-f]{8}", normalize_text(stdout))}
    return sorted(handles, key=lambda value: int(value, 16))


def build_tcti(host: str, port: int) -> str:
    if host != "127.0.0.1":
        raise ValueError("FX12 permits loopback-only swtpm TCTI")
    if not (1024 <= int(port) <= 65534):
        raise ValueError("invalid swtpm server port")
    return f"swtpm:host={host},port={int(port)}"


def build_swtpm_argv(
    swtpm: str,
    *,
    state_dir: Path,
    server_port: int,
    ctrl_port: int,
) -> list[str]:
    return [
        swtpm,
        "socket",
        "--tpm2",
        "--tpmstate",
        f"dir={state_dir}",
        "--ctrl",
        f"type=tcp,bindaddr=127.0.0.1,port={ctrl_port}",
        "--server",
        f"type=tcp,bindaddr=127.0.0.1,port={server_port}",
        "--flags",
        "not-need-init",
    ]


def _port_is_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def allocate_consecutive_port_pair(*, start: int = 34000, stop: int = 59000) -> tuple[int, int]:
    seed = (os.getpid() * 1103515245 + time.monotonic_ns()) & 0x7FFFFFFF
    span = max(1, (stop - start) // 2)
    first = start + 2 * (seed % span)
    for offset in range(span):
        base = start + 2 * ((first - start) // 2 + offset) % (2 * span)
        if base >= stop:
            base = start + (base - stop)
        if _port_is_free(base) and _port_is_free(base + 1):
            return base, base + 1
    raise RuntimeError("no loopback swtpm port pair available")


def wait_tcp(host: str, port: int, process: subprocess.Popen[str], timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stderr = ""
            try:
                stderr = normalize_text(process.stderr.read() if process.stderr else "")
            except Exception:
                pass
            raise RuntimeError(f"swtpm exited before readiness: {safe_excerpt(stderr)}")
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError as exc:
            last_error = str(exc)
            time.sleep(0.05)
    raise TimeoutError(f"swtpm loopback readiness timeout: {last_error}")


def start_context(label: str, root: Path, swtpm: str) -> ContextRuntime:
    state_dir = root / label
    state_dir.mkdir(parents=True, exist_ok=False)
    server_port, ctrl_port = allocate_consecutive_port_pair()
    argv = build_swtpm_argv(
        swtpm,
        state_dir=state_dir,
        server_port=server_port,
        ctrl_port=ctrl_port,
    )
    process = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        wait_tcp("127.0.0.1", server_port, process)
    except Exception:
        _stop_process(process)
        raise
    return ContextRuntime(
        label=label,
        state_dir=state_dir,
        server_port=server_port,
        ctrl_port=ctrl_port,
        tcti=build_tcti("127.0.0.1", server_port),
        process=process,
    )


def _stop_process(process: subprocess.Popen[str]) -> bool:
    if process.poll() is not None:
        return True
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            return False
    return process.poll() is not None


def stop_contexts(contexts: Iterable[ContextRuntime]) -> bool:
    # Never short-circuit cleanup: every disposable context must receive a
    # termination attempt even if an earlier process does not stop cleanly.
    outcomes = [_stop_process(ctx.process) for ctx in list(contexts)]
    return bool(outcomes) and all(outcomes)


def run_tool(
    argv: list[str],
    *,
    tcti: str,
    temp_root: Path,
    timeout: int = 30,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["TPM2TOOLS_TCTI"] = tcti
    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            env=env,
            timeout=timeout,
        )
        stdout = normalize_text(completed.stdout)
        stderr = normalize_text(completed.stderr)
        return {
            "argv": argv,
            "rc": completed.returncode,
            "stdout": stdout,
            "stdout_bytes": bytes(completed.stdout or b""),
            "stderr": stderr,
            "stderr_class": classify_stderr(stderr),
            "stderr_excerpt": safe_excerpt(stderr, temp_root=temp_root),
            "tpm_rc": extract_tpm_rc(stderr),
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        stdout_bytes = exc.stdout or b""
        if isinstance(stdout_bytes, str):
            stdout_bytes = stdout_bytes.encode("utf-8", errors="replace")
        stderr = normalize_text(exc.stderr)
        return {
            "argv": argv,
            "rc": None,
            "stdout": normalize_text(exc.stdout),
            "stdout_bytes": bytes(stdout_bytes),
            "stderr": stderr,
            "stderr_class": "COMMAND_TIMEOUT",
            "stderr_excerpt": safe_excerpt(stderr, temp_root=temp_root),
            "tpm_rc": extract_tpm_rc(stderr),
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
            "timeout": True,
        }


def public_command_record(result: Mapping[str, Any], *, suppress_stdout: bool = False) -> dict[str, Any]:
    argv = [Path(str(x)).name if "/" in str(x) else str(x) for x in result["argv"]]
    stdout_bytes = bytes(result.get("stdout_bytes") or b"")
    stderr = normalize_text(result.get("stderr"))
    record = {
        "argv": argv,
        "rc": result.get("rc"),
        "timeout": bool(result.get("timeout")),
        "duration_ms": result.get("duration_ms"),
        "stdout_sha256": hashlib.sha256(stdout_bytes).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "stderr_class": result.get("stderr_class"),
        "stderr_excerpt": result.get("stderr_excerpt", ""),
        "tpm_rc": result.get("tpm_rc"),
    }
    if suppress_stdout:
        record["stdout_redacted"] = True
    else:
        record["stdout_bytes"] = len(stdout_bytes)
    return record


def _ok(result: Mapping[str, Any]) -> bool:
    return result.get("rc") == 0 and not result.get("timeout")


def _require_ok(label: str, result: Mapping[str, Any], reason: str) -> None:
    if not _ok(result):
        if result.get("stderr_class") == "TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED":
            reason = "FX12_TRANSIENT_OBJECT_CAPACITY_NONPASS"
        raise FX12StepFailure(reason, label=label, result=result)


def _require_handles(label: str, result: Mapping[str, Any], expected: set[str], reason: str) -> list[str]:
    _require_ok(label, result, reason)
    handles = set(parse_handles(result.get("stdout")))
    if handles != expected:
        raise FX12StepFailure(reason, label=label, result={**dict(result), "observed_handles": sorted(handles)})
    return sorted(handles)


def _require_handle_present(label: str, result: Mapping[str, Any], handle: str, reason: str) -> list[str]:
    _require_ok(label, result, reason)
    handles = parse_handles(result.get("stdout"))
    if handle.lower() not in {value.lower() for value in handles}:
        raise FX12StepFailure(reason, label=label, result={**dict(result), "observed_handles": handles})
    return handles


def evaluate_fx12(
    *,
    same_context_unseal_success: bool,
    capacity_hygiene_ok: bool,
    context_a_health: bool,
    context_b_health: bool,
    wrong_load: Mapping[str, Any],
    cleanup_ok: bool,
) -> tuple[bool, str, dict[str, Any]]:
    wrong_class = str(wrong_load.get("stderr_class") or "")
    wrong_rc = str(wrong_load.get("tpm_rc") or "").lower()
    wrong_denied = (
        context_b_health
        and wrong_load.get("rc") not in (None, 0)
        and not wrong_load.get("timeout")
        and wrong_class == "TPM_OBJECT_REJECTED"
        and wrong_rc == "0x1df"
    )
    detail = {
        "context_a_health": context_a_health,
        "context_a_roundtrip_commands": same_context_unseal_success,
        "same_context_unseal_success": same_context_unseal_success,
        "transient_capacity_hygiene": capacity_hygiene_ok,
        "context_b_health": context_b_health,
        "wrong_context_load_denied": wrong_denied,
        "wrong_context_failure_class": wrong_class,
        "wrong_context_tpm_rc": wrong_rc or None,
        "cleanup_ok": cleanup_ok,
    }
    if not context_a_health:
        return False, "FX12_CONTEXT_A_HEALTH_NONPASS", detail
    if not capacity_hygiene_ok:
        return False, "FX12_TRANSIENT_OBJECT_CAPACITY_HYGIENE_NONPASS", detail
    if not same_context_unseal_success:
        return False, "FX12_SAME_CONTEXT_ROUNDTRIP_NONPASS", detail
    if not context_b_health:
        return False, "FX12_CONTEXT_B_HEALTH_NONPASS", detail
    if wrong_load.get("rc") == 0:
        return False, "FX12_WRONG_CONTEXT_OBJECT_ACCEPTED", detail
    if not wrong_denied:
        return False, "FX12_WRONG_CONTEXT_DENIAL_NOT_TYPED_INTEGRITY_REJECTION", detail
    if not cleanup_ok:
        return False, "FX12_SWTPM_CLEANUP_NONPASS", detail
    return True, "DUAL_SWTPM_WRONG_CONTEXT_REJECTED", detail


def execute_dual_swtpm(found: Mapping[str, str], *, temp_parent: Path | None = None) -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="g14-dual-swtpm-v03212-", dir=temp_parent))
    contexts: list[ContextRuntime] = []
    commands: list[tuple[str, dict[str, Any], bool]] = []
    secret = b"g14-synthetic-sealed-secret"
    result: dict[str, Any] = {
        "status": "FAIL",
        "reason": "FX12_UNCLASSIFIED_FAILURE",
        "physical_hardware_root_claimed": False,
        "evidence_class": "E2_SYNTHETIC_EXECUTION",
        "tcti_transport": "SWTPM_LOOPBACK_TCP",
        "loopback_only": True,
        "plaintext_recorded": False,
        "private_blob_recorded": False,
        "resource_management": "PERSISTENT_PARENT_PLUS_EXPLICIT_TRANSIENT_FLUSH",
        "persistent_handle": PERSISTENT_HANDLE,
    }
    cleanup_processes = False
    root_removed = False
    ctx_a: ContextRuntime | None = None
    ctx_b: ContextRuntime | None = None
    capacity: dict[str, Any] = {}

    def run(label: str, tool: str, args: list[str], ctx: ContextRuntime, *, secret_output: bool = False) -> dict[str, Any]:
        tool_result = run_tool([found[tool], *args], tcti=ctx.tcti, temp_root=root)
        commands.append((label, tool_result, secret_output))
        return tool_result

    try:
        ctx_a = start_context("context-a", root, found["swtpm"])
        contexts.append(ctx_a)
        ctx_b = start_context("context-b", root, found["swtpm"])
        contexts.append(ctx_b)

        # Context A: create a primary, persist it, and explicitly clear all
        # transient slots before using it as the parent for the sealed object.
        startup_a = run("a.startup", "tpm2_startup", ["-c"], ctx_a)
        _require_ok("a.startup", startup_a, "FX12_CONTEXT_A_STARTUP_NONPASS")
        getcap_a = run("a.getcap", "tpm2_getcap", ["properties-fixed"], ctx_a)
        _require_ok("a.getcap", getcap_a, "FX12_CONTEXT_A_GETCAP_NONPASS")
        primary_a_ctx = ctx_a.state_dir / "primary.ctx"
        primary_a_handle = ctx_a.state_dir / "primary.handle"
        primary_a = run(
            "a.createprimary",
            "tpm2_createprimary",
            ["-C", "o", "-G", "rsa2048:aes128cfb", "-g", "sha256", "-c", str(primary_a_ctx)],
            ctx_a,
        )
        _require_ok("a.createprimary", primary_a, "FX12_CONTEXT_A_PRIMARY_NONPASS")
        persist_a = run(
            "a.persist_primary",
            "tpm2_evictcontrol",
            ["-C", "o", "-c", str(primary_a_ctx), "-o", str(primary_a_handle), PERSISTENT_HANDLE],
            ctx_a,
        )
        _require_ok("a.persist_primary", persist_a, "FX12_CONTEXT_A_PERSIST_PRIMARY_NONPASS")
        flush_a0 = run("a.flush_after_persist", "tpm2_flushcontext", ["-t"], ctx_a)
        _require_ok("a.flush_after_persist", flush_a0, "FX12_CONTEXT_A_INITIAL_FLUSH_NONPASS")
        a_transient0 = run("a.transient_after_persist", "tpm2_getcap", ["handles-transient"], ctx_a)
        capacity["a_transient_after_persist"] = _require_handles(
            "a.transient_after_persist", a_transient0, set(), "FX12_CONTEXT_A_TRANSIENT_NOT_EMPTY_AFTER_PERSIST"
        )
        a_persistent = run("a.persistent_after_persist", "tpm2_getcap", ["handles-persistent"], ctx_a)
        capacity["a_persistent_after_persist"] = _require_handle_present(
            "a.persistent_after_persist", a_persistent, PERSISTENT_HANDLE, "FX12_CONTEXT_A_PERSISTENT_PARENT_MISSING"
        )

        secret_path = ctx_a.state_dir / "secret.bin"
        secret_path.write_bytes(secret)
        os.chmod(secret_path, 0o600)
        create_a = run(
            "a.create",
            "tpm2_create",
            [
                "-C", str(primary_a_handle),
                "-u", str(ctx_a.state_dir / "seal.pub"),
                "-r", str(ctx_a.state_dir / "seal.priv"),
                "-i", str(secret_path),
            ],
            ctx_a,
        )
        _require_ok("a.create", create_a, "FX12_CONTEXT_A_CREATE_NONPASS")
        flush_a1 = run("a.flush_before_load", "tpm2_flushcontext", ["-t"], ctx_a)
        _require_ok("a.flush_before_load", flush_a1, "FX12_CONTEXT_A_PRELOAD_FLUSH_NONPASS")
        a_transient1 = run("a.transient_before_load", "tpm2_getcap", ["handles-transient"], ctx_a)
        capacity["a_transient_before_load"] = _require_handles(
            "a.transient_before_load", a_transient1, set(), "FX12_CONTEXT_A_TRANSIENT_NOT_EMPTY_BEFORE_LOAD"
        )
        load_a = run(
            "a.load",
            "tpm2_load",
            [
                "-C", str(primary_a_handle),
                "-u", str(ctx_a.state_dir / "seal.pub"),
                "-r", str(ctx_a.state_dir / "seal.priv"),
                "-c", str(ctx_a.state_dir / "seal.ctx"),
            ],
            ctx_a,
        )
        _require_ok("a.load", load_a, "FX12_CONTEXT_A_LOAD_NONPASS")
        a_transient2 = run("a.transient_after_load", "tpm2_getcap", ["handles-transient"], ctx_a)
        _require_ok("a.transient_after_load", a_transient2, "FX12_CONTEXT_A_TRANSIENT_SNAPSHOT_NONPASS")
        capacity["a_transient_after_load"] = parse_handles(a_transient2.get("stdout"))
        if len(capacity["a_transient_after_load"]) != 1:
            raise FX12StepFailure(
                "FX12_CONTEXT_A_UNEXPECTED_TRANSIENT_COUNT_AFTER_LOAD",
                label="a.transient_after_load",
                result={**a_transient2, "observed_handles": capacity["a_transient_after_load"]},
            )
        unseal_a = run(
            "a.unseal",
            "tpm2_unseal",
            ["-c", str(ctx_a.state_dir / "seal.ctx")],
            ctx_a,
            secret_output=True,
        )
        _require_ok("a.unseal", unseal_a, "FX12_CONTEXT_A_UNSEAL_NONPASS")
        same_context_ok = bytes(unseal_a.get("stdout_bytes") or b"") == secret
        if not same_context_ok:
            raise FX12StepFailure("FX12_CONTEXT_A_UNSEALED_SECRET_MISMATCH", label="a.unseal", result=unseal_a)
        flush_a2 = run("a.flush_after_unseal", "tpm2_flushcontext", ["-t"], ctx_a)
        _require_ok("a.flush_after_unseal", flush_a2, "FX12_CONTEXT_A_FINAL_FLUSH_NONPASS")
        a_transient_final = run("a.transient_final", "tpm2_getcap", ["handles-transient"], ctx_a)
        capacity["a_transient_final"] = _require_handles(
            "a.transient_final", a_transient_final, set(), "FX12_CONTEXT_A_TRANSIENT_NOT_EMPTY_AT_END"
        )
        evict_a = run("a.evict_primary", "tpm2_evictcontrol", ["-C", "o", "-c", str(primary_a_handle)], ctx_a)
        _require_ok("a.evict_primary", evict_a, "FX12_CONTEXT_A_EVICT_PRIMARY_NONPASS")
        a_persistent_final = run("a.persistent_final", "tpm2_getcap", ["handles-persistent"], ctx_a)
        _require_ok("a.persistent_final", a_persistent_final, "FX12_CONTEXT_A_PERSISTENT_FINAL_SNAPSHOT_NONPASS")
        capacity["a_persistent_final"] = parse_handles(a_persistent_final.get("stdout"))
        if PERSISTENT_HANDLE.lower() in {value.lower() for value in capacity["a_persistent_final"]}:
            raise FX12StepFailure("FX12_CONTEXT_A_PERSISTENT_PARENT_SURVIVED_CLEANUP", label="a.persistent_final", result=a_persistent_final)

        # Context B: independently create and persist a different primary, then
        # prove that A's object blobs cannot be loaded under B's parent.
        startup_b = run("b.startup", "tpm2_startup", ["-c"], ctx_b)
        _require_ok("b.startup", startup_b, "FX12_CONTEXT_B_STARTUP_NONPASS")
        getcap_b = run("b.getcap", "tpm2_getcap", ["properties-fixed"], ctx_b)
        _require_ok("b.getcap", getcap_b, "FX12_CONTEXT_B_GETCAP_NONPASS")
        primary_b_ctx = ctx_b.state_dir / "primary.ctx"
        primary_b_handle = ctx_b.state_dir / "primary.handle"
        primary_b = run(
            "b.createprimary",
            "tpm2_createprimary",
            ["-C", "o", "-G", "rsa2048:aes128cfb", "-g", "sha256", "-c", str(primary_b_ctx)],
            ctx_b,
        )
        _require_ok("b.createprimary", primary_b, "FX12_CONTEXT_B_PRIMARY_NONPASS")
        persist_b = run(
            "b.persist_primary",
            "tpm2_evictcontrol",
            ["-C", "o", "-c", str(primary_b_ctx), "-o", str(primary_b_handle), PERSISTENT_HANDLE],
            ctx_b,
        )
        _require_ok("b.persist_primary", persist_b, "FX12_CONTEXT_B_PERSIST_PRIMARY_NONPASS")
        flush_b0 = run("b.flush_after_persist", "tpm2_flushcontext", ["-t"], ctx_b)
        _require_ok("b.flush_after_persist", flush_b0, "FX12_CONTEXT_B_INITIAL_FLUSH_NONPASS")
        b_transient0 = run("b.transient_before_wrong_load", "tpm2_getcap", ["handles-transient"], ctx_b)
        capacity["b_transient_before_wrong_load"] = _require_handles(
            "b.transient_before_wrong_load", b_transient0, set(), "FX12_CONTEXT_B_TRANSIENT_NOT_EMPTY_BEFORE_WRONG_LOAD"
        )
        b_persistent = run("b.persistent_after_persist", "tpm2_getcap", ["handles-persistent"], ctx_b)
        capacity["b_persistent_after_persist"] = _require_handle_present(
            "b.persistent_after_persist", b_persistent, PERSISTENT_HANDLE, "FX12_CONTEXT_B_PERSISTENT_PARENT_MISSING"
        )
        wrong_load = run(
            "b.wrong_load",
            "tpm2_load",
            [
                "-C", str(primary_b_handle),
                "-u", str(ctx_a.state_dir / "seal.pub"),
                "-r", str(ctx_a.state_dir / "seal.priv"),
                "-c", str(ctx_b.state_dir / "wrong.ctx"),
            ],
            ctx_b,
        )
        if wrong_load.get("rc") == 0:
            raise FX12StepFailure("FX12_WRONG_CONTEXT_OBJECT_ACCEPTED", label="b.wrong_load", result=wrong_load)
        if wrong_load.get("timeout"):
            raise FX12StepFailure("FX12_WRONG_CONTEXT_LOAD_TIMEOUT", label="b.wrong_load", result=wrong_load)
        if wrong_load.get("stderr_class") != "TPM_OBJECT_REJECTED" or str(wrong_load.get("tpm_rc") or "").lower() != "0x1df":
            raise FX12StepFailure("FX12_WRONG_CONTEXT_DENIAL_NOT_TYPED_INTEGRITY_REJECTION", label="b.wrong_load", result=wrong_load)
        flush_b1 = run("b.flush_after_wrong_load", "tpm2_flushcontext", ["-t"], ctx_b)
        _require_ok("b.flush_after_wrong_load", flush_b1, "FX12_CONTEXT_B_FINAL_FLUSH_NONPASS")
        b_transient_final = run("b.transient_final", "tpm2_getcap", ["handles-transient"], ctx_b)
        capacity["b_transient_final"] = _require_handles(
            "b.transient_final", b_transient_final, set(), "FX12_CONTEXT_B_TRANSIENT_NOT_EMPTY_AT_END"
        )
        evict_b = run("b.evict_primary", "tpm2_evictcontrol", ["-C", "o", "-c", str(primary_b_handle)], ctx_b)
        _require_ok("b.evict_primary", evict_b, "FX12_CONTEXT_B_EVICT_PRIMARY_NONPASS")
        b_persistent_final = run("b.persistent_final", "tpm2_getcap", ["handles-persistent"], ctx_b)
        _require_ok("b.persistent_final", b_persistent_final, "FX12_CONTEXT_B_PERSISTENT_FINAL_SNAPSHOT_NONPASS")
        capacity["b_persistent_final"] = parse_handles(b_persistent_final.get("stdout"))
        if PERSISTENT_HANDLE.lower() in {value.lower() for value in capacity["b_persistent_final"]}:
            raise FX12StepFailure("FX12_CONTEXT_B_PERSISTENT_PARENT_SURVIVED_CLEANUP", label="b.persistent_final", result=b_persistent_final)

        cleanup_processes = stop_contexts(contexts)
        contexts.clear()
        root_path = root
        shutil.rmtree(root_path, ignore_errors=True)
        root_removed = not root_path.exists()
        cleanup_ok = cleanup_processes and root_removed
        capacity_hygiene_ok = (
            capacity.get("a_transient_after_persist") == []
            and capacity.get("a_transient_before_load") == []
            and len(capacity.get("a_transient_after_load") or []) == 1
            and capacity.get("a_transient_final") == []
            and capacity.get("b_transient_before_wrong_load") == []
            and capacity.get("b_transient_final") == []
        )
        passed, reason, detail = evaluate_fx12(
            same_context_unseal_success=same_context_ok,
            capacity_hygiene_ok=capacity_hygiene_ok,
            context_a_health=True,
            context_b_health=True,
            wrong_load=wrong_load,
            cleanup_ok=cleanup_ok,
        )
        result.update({"status": "PASS_FAIL_CLOSED" if passed else "FAIL", "reason": reason, **detail})
    except FX12StepFailure as exc:
        result.update(
            {
                "status": "FAIL",
                "reason": exc.reason,
                "failed_label": exc.label,
                "failed_stderr_class": exc.result.get("stderr_class"),
                "failed_tpm_rc": exc.result.get("tpm_rc"),
                "failed_timeout": bool(exc.result.get("timeout")),
            }
        )
    except Exception as exc:
        result.update(
            {
                "status": "FAIL",
                "reason": "FX12_RUNNER_OR_CONTEXT_SETUP_EXCEPTION",
                "exception_type": type(exc).__name__,
                "exception_excerpt": safe_excerpt(str(exc), temp_root=root),
            }
        )
    finally:
        if contexts:
            cleanup_processes = stop_contexts(contexts)
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)
        root_removed = not root.exists()
        result["cleanup_ok"] = bool(cleanup_processes and root_removed)
        result["cleanup_processes_stopped"] = bool(cleanup_processes)
        result["cleanup_state_root_removed"] = bool(root_removed)
        if result.get("status") == "PASS_FAIL_CLOSED" and not result["cleanup_ok"]:
            result["status"] = "FAIL"
            result["reason"] = "FX12_SWTPM_CLEANUP_NONPASS"
        result["contexts_distinct"] = bool(
            ctx_a is not None
            and ctx_b is not None
            and ctx_a.state_dir != ctx_b.state_dir
            and ctx_a.server_port != ctx_b.server_port
        )
        result["capacity_evidence"] = capacity
        result["tool_hashes"] = {name: sha256_file(Path(path)) for name, path in sorted(found.items())}
        result["command_results"] = [
            {"label": label, **public_command_record(tool_result, suppress_stdout=suppress)}
            for label, tool_result, suppress in commands
        ]
    return result
