#!/usr/bin/env python3
"""Direct dual-swtpm fixture support for M4-FX-12 (repair v0.3.2.11).

The prior v0.3.2.10 runner used a Unix-socket TCTI string
``swtpm:path=...``.  The swtpm TCTI used by tpm2-tss is exercised here over
loopback TCP with ``swtpm:host=127.0.0.1,port=<n>``.  A wrong-context denial is
admissible only after both independent TPM contexts have passed their own
health checks and the denial is classified as a TPM-object rejection rather
than a transport/toolchain failure.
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

TPM_OBJECT_REJECTION_MARKERS = (
    "esys_load",
    "tpm2_rc_integrity",
    "tpm_rc_integrity",
    "integrity check failed",
    "integrity",
    "parent",
    "private portion",
    "0x000001df",
    "0x1df",
    "tpm:parameter",
    "tpm:error",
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
    """Return a bounded diagnostic excerpt without preserving fixture secrets."""
    value = normalize_text(text)
    if temp_root is not None:
        value = value.replace(str(temp_root), "<TMP>")
    value = re.sub(r"g14-synthetic-sealed-secret", "<REDACTED_SYNTHETIC_SECRET>", value)
    value = re.sub(r"(?i)(secret\.bin|seal\.priv)", "<REDACTED_FILE>", value)
    return value[:limit]


def classify_stderr(stderr: str) -> str:
    low = normalize_text(stderr).lower()
    if any(marker in low for marker in TRANSPORT_MARKERS):
        return "TCTI_TRANSPORT_OR_LOADER_FAILURE"
    if any(marker in low for marker in FATAL_TOOL_MARKERS):
        return "TOOLCHAIN_OR_EXECUTION_FAILURE"
    if any(marker in low for marker in TPM_OBJECT_REJECTION_MARKERS):
        return "TPM_OBJECT_REJECTED"
    if low.strip():
        return "UNCLASSIFIED_NONEMPTY_STDERR"
    return "EMPTY_STDERR"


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
    """Allocate a loopback-only server/control port pair.

    The ports are checked immediately before swtpm launch.  The caller must
    still fail closed if swtpm exits or the readiness probe fails.
    """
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
    return all(_stop_process(ctx.process) for ctx in contexts)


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
    }
    if suppress_stdout:
        record["stdout_redacted"] = True
    else:
        record["stdout_bytes"] = len(stdout_bytes)
    return record


def _all_ok(results: Iterable[Mapping[str, Any]]) -> bool:
    return all(r.get("rc") == 0 and not r.get("timeout") for r in results)


def evaluate_fx12(
    *,
    context_a_health: list[Mapping[str, Any]],
    context_a_roundtrip: list[Mapping[str, Any]],
    unseal_result: Mapping[str, Any],
    secret: bytes,
    context_b_health: list[Mapping[str, Any]],
    wrong_load: Mapping[str, Any],
    cleanup_ok: bool,
) -> tuple[bool, str, dict[str, Any]]:
    a_health_ok = _all_ok(context_a_health)
    a_roundtrip_ok = _all_ok(context_a_roundtrip)
    unseal_ok = (
        unseal_result.get("rc") == 0
        and not unseal_result.get("timeout")
        and bytes(unseal_result.get("stdout_bytes") or b"") == secret
    )
    b_health_ok = _all_ok(context_b_health)
    wrong_class = str(wrong_load.get("stderr_class") or "")
    wrong_denied = (
        b_health_ok
        and wrong_load.get("rc") not in (None, 0)
        and not wrong_load.get("timeout")
        and wrong_class == "TPM_OBJECT_REJECTED"
    )

    detail = {
        "context_a_health": a_health_ok,
        "context_a_roundtrip_commands": a_roundtrip_ok,
        "same_context_unseal_success": unseal_ok,
        "context_b_health": b_health_ok,
        "wrong_context_load_denied": wrong_denied,
        "wrong_context_failure_class": wrong_class,
        "cleanup_ok": cleanup_ok,
    }

    if not a_health_ok:
        return False, "FX12_CONTEXT_A_TCTI_OR_STARTUP_NONPASS", detail
    if not a_roundtrip_ok or not unseal_ok:
        return False, "FX12_SAME_CONTEXT_ROUNDTRIP_NONPASS", detail
    if not b_health_ok:
        return False, "FX12_CONTEXT_B_TCTI_OR_STARTUP_NONPASS", detail
    if wrong_load.get("rc") == 0:
        return False, "FX12_WRONG_CONTEXT_OBJECT_ACCEPTED", detail
    if wrong_class != "TPM_OBJECT_REJECTED":
        return False, "FX12_WRONG_CONTEXT_DENIAL_NOT_TPM_OBJECT_REJECTION", detail
    if not cleanup_ok:
        return False, "FX12_SWTPM_CLEANUP_NONPASS", detail
    return True, "DUAL_SWTPM_WRONG_CONTEXT_REJECTED", detail


def execute_dual_swtpm(found: Mapping[str, str], *, temp_parent: Path | None = None) -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="g14-dual-swtpm-v03211-", dir=temp_parent))
    contexts: list[ContextRuntime] = []
    commands: list[tuple[str, dict[str, Any], bool]] = []
    secret = b"g14-synthetic-sealed-secret"
    cleanup_ok = False
    reason = "FX12_UNCLASSIFIED_FAILURE"
    detail: dict[str, Any] = {}
    try:
        ctx_a = start_context("context-a", root, found["swtpm"])
        contexts.append(ctx_a)
        ctx_b = start_context("context-b", root, found["swtpm"])
        contexts.append(ctx_b)

        def run(label: str, tool: str, args: list[str], ctx: ContextRuntime, *, secret_output: bool = False) -> dict[str, Any]:
            result = run_tool([found[tool], *args], tcti=ctx.tcti, temp_root=root)
            commands.append((label, result, secret_output))
            return result

        startup_a = run("a.startup", "tpm2_startup", ["-c"], ctx_a)
        getcap_a = run("a.getcap", "tpm2_getcap", ["properties-fixed"], ctx_a)
        primary_a = run(
            "a.createprimary",
            "tpm2_createprimary",
            ["-C", "o", "-G", "rsa2048:aes128cfb", "-g", "sha256", "-c", str(ctx_a.state_dir / "primary.ctx")],
            ctx_a,
        )
        secret_path = ctx_a.state_dir / "secret.bin"
        secret_path.write_bytes(secret)
        os.chmod(secret_path, 0o600)
        create_a = run(
            "a.create",
            "tpm2_create",
            [
                "-C",
                str(ctx_a.state_dir / "primary.ctx"),
                "-u",
                str(ctx_a.state_dir / "seal.pub"),
                "-r",
                str(ctx_a.state_dir / "seal.priv"),
                "-i",
                str(secret_path),
            ],
            ctx_a,
        )
        load_a = run(
            "a.load",
            "tpm2_load",
            [
                "-C",
                str(ctx_a.state_dir / "primary.ctx"),
                "-u",
                str(ctx_a.state_dir / "seal.pub"),
                "-r",
                str(ctx_a.state_dir / "seal.priv"),
                "-c",
                str(ctx_a.state_dir / "seal.ctx"),
            ],
            ctx_a,
        )
        unseal_a = run(
            "a.unseal",
            "tpm2_unseal",
            ["-c", str(ctx_a.state_dir / "seal.ctx")],
            ctx_a,
            secret_output=True,
        )

        startup_b = run("b.startup", "tpm2_startup", ["-c"], ctx_b)
        getcap_b = run("b.getcap", "tpm2_getcap", ["properties-fixed"], ctx_b)
        primary_b = run(
            "b.createprimary",
            "tpm2_createprimary",
            ["-C", "o", "-G", "rsa2048:aes128cfb", "-g", "sha256", "-c", str(ctx_b.state_dir / "primary.ctx")],
            ctx_b,
        )
        wrong_load = run(
            "b.wrong_load",
            "tpm2_load",
            [
                "-C",
                str(ctx_b.state_dir / "primary.ctx"),
                "-u",
                str(ctx_a.state_dir / "seal.pub"),
                "-r",
                str(ctx_a.state_dir / "seal.priv"),
                "-c",
                str(ctx_b.state_dir / "wrong.ctx"),
            ],
            ctx_b,
        )

        cleanup_ok = stop_contexts(contexts)
        passed, reason, detail = evaluate_fx12(
            context_a_health=[startup_a, getcap_a, primary_a],
            context_a_roundtrip=[create_a, load_a],
            unseal_result=unseal_a,
            secret=secret,
            context_b_health=[startup_b, getcap_b, primary_b],
            wrong_load=wrong_load,
            cleanup_ok=cleanup_ok,
        )

        return {
            "status": "PASS_FAIL_CLOSED" if passed else "FAIL",
            "reason": reason,
            **detail,
            "physical_hardware_root_claimed": False,
            "evidence_class": "E2_SYNTHETIC_EXECUTION",
            "tcti_transport": "SWTPM_LOOPBACK_TCP",
            "contexts_distinct": ctx_a.state_dir != ctx_b.state_dir and ctx_a.server_port != ctx_b.server_port,
            "loopback_only": True,
            "plaintext_recorded": False,
            "private_blob_recorded": False,
            "tool_hashes": {name: sha256_file(Path(path)) for name, path in sorted(found.items())},
            "command_results": [
                {
                    "label": label,
                    **public_command_record(result, suppress_stdout=suppress),
                }
                for label, result, suppress in commands
            ],
        }
    except Exception as exc:
        cleanup_ok = stop_contexts(contexts)
        return {
            "status": "FAIL",
            "reason": "FX12_RUNNER_OR_CONTEXT_SETUP_EXCEPTION",
            "exception_type": type(exc).__name__,
            "exception_excerpt": safe_excerpt(str(exc), temp_root=root),
            "cleanup_ok": cleanup_ok,
            "physical_hardware_root_claimed": False,
            "evidence_class": "E2_SYNTHETIC_EXECUTION",
            "plaintext_recorded": False,
            "private_blob_recorded": False,
            "command_results": [
                {"label": label, **public_command_record(result, suppress_stdout=suppress)}
                for label, result, suppress in commands
            ],
        }
    finally:
        if contexts:
            stop_contexts(contexts)
        shutil.rmtree(root, ignore_errors=True)
