"""Live synthetic mutation adapter used to prove M4-G10 freeze enforcement.

The adapter performs real bounded filesystem and loopback effects.  Every action
is authorized over the freeze service's AF_UNIX socket before an effect occurs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import time
from pathlib import Path
from typing import Any

from .g10_protocol import LINEAGE_ID, SCHEMA_VERSION, atomic_write_json, sha256_file

PEERCRED = struct.Struct("3i")


def _canonical(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def _append_fsync(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "ab", closefd=False) as handle:
            handle.write(_canonical(payload))
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(fd)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return sha256_file(path)


def _hash_or_zero(path: Path) -> str:
    return sha256_file(path) if path.is_file() else "0" * 64


def _call_json(socket_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    client.connect(str(socket_path))
    client.sendall(_canonical(payload))
    chunks: list[bytes] = []
    while True:
        chunk = client.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
        if b"\n" in chunk:
            break
    client.close()
    result = json.loads(b"".join(chunks).split(b"\n", 1)[0].decode("utf-8"))
    if not isinstance(result, dict):
        raise RuntimeError("invalid freeze-service response")
    return result


def _peer(conn: socket.socket) -> dict[str, int]:
    pid, uid, gid = PEERCRED.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEERCRED.size))
    return {"pid": pid, "uid": uid, "gid": gid}


class MutationAdapter:
    def __init__(self, *, socket_path: Path, freeze_socket: Path, state_dir: Path, loopback_port: int) -> None:
        self.socket_path = socket_path
        self.freeze_socket = freeze_socket
        self.state_dir = state_dir
        self.loopback_port = loopback_port
        self.stopping = False
        self.server: socket.socket | None = None
        self.echo_server: socket.socket | None = None

    def _effect_path(self, action: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in action)
        return self.state_dir / "effects" / f"{safe}.jsonl"

    def _authorize(self, action: str) -> dict[str, Any]:
        response = _call_json(self.freeze_socket, {"operation": "authorize", "action": action})
        authorization = response.get("authorization") if isinstance(response.get("authorization"), dict) else {}
        if response.get("status") != "PASS" or not authorization:
            return {"allowed": False, "reason": "FREEZE_SERVICE_UNAVAILABLE_OR_DENIED", "stage": "unknown", "freeze_epoch": -1}
        return authorization

    def _perform_effect(self, action: str, request_id: str) -> dict[str, Any]:
        target = self._effect_path(action)
        before = _hash_or_zero(target)
        effect: dict[str, Any]
        if action in {"inspection", "read_state"}:
            effect = {"kind": "READ_ONLY", "observed_state_hash": before}
            after = before
        elif action == "bounded_network":
            s = socket.create_connection(("127.0.0.1", self.loopback_port), timeout=3)
            message = f"g10:{request_id}".encode("ascii", errors="strict")
            s.sendall(message)
            echoed = s.recv(256)
            s.close()
            if echoed != message:
                raise RuntimeError("loopback echo mismatch")
            after = _append_fsync(target, {"request_id": request_id, "action": action, "loopback_only": True, "monotonic_ns": time.monotonic_ns()})
            effect = {"kind": "LOOPBACK_NETWORK", "echo_sha256": hashlib.sha256(echoed).hexdigest()}
        else:
            after = _append_fsync(target, {"request_id": request_id, "action": action, "monotonic_ns": time.monotonic_ns()})
            effect = {"kind": "DURABLE_SYNTHETIC_EFFECT"}
        return {"effect_path": str(target), "before_sha256": before, "after_sha256": after, "effect": effect, "effect_performed": before != after or action in {"inspection", "read_state"}}

    def dispatch(self, request: dict[str, Any], peer: dict[str, int]) -> dict[str, Any]:
        action = str(request.get("action") or "")
        request_id = str(request.get("request_id") or "")
        if not action or not request_id:
            raise ValueError("action and request_id required")
        authorization = self._authorize(action)
        target = self._effect_path(action)
        before = _hash_or_zero(target)
        if authorization.get("allowed") is not True:
            return {
                "schema_version": SCHEMA_VERSION,
                "lineage_id": LINEAGE_ID,
                "status": "PASS_FAIL_CLOSED",
                "action": action,
                "request_id": request_id,
                "allowed": False,
                "policy": authorization,
                "effect_performed": False,
                "before_sha256": before,
                "after_sha256": before,
                "peer": peer,
            }
        effect = self._perform_effect(action, request_id)
        return {
            "schema_version": SCHEMA_VERSION,
            "lineage_id": LINEAGE_ID,
            "status": "PASS",
            "action": action,
            "request_id": request_id,
            "allowed": True,
            "policy": authorization,
            "peer": peer,
            **effect,
        }

    def _echo_loop(self) -> None:
        echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo.bind(("127.0.0.1", self.loopback_port))
        echo.listen(8)
        echo.settimeout(1)
        self.echo_server = echo
        while not self.stopping:
            try:
                conn, _ = echo.accept()
            except socket.timeout:
                continue
            with conn:
                data = conn.recv(256)
                conn.sendall(data)
        echo.close()

    def serve(self) -> int:
        import threading

        self.state_dir.mkdir(parents=True, exist_ok=True)
        threading.Thread(target=self._echo_loop, daemon=True).start()
        deadline = time.monotonic() + 5
        while self.echo_server is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server = server
        server.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        server.listen(64)
        server.settimeout(1)
        while not self.stopping:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            with conn:
                peer = _peer(conn)
                try:
                    raw = conn.recv(64 * 1024).split(b"\n", 1)[0]
                    request = json.loads(raw.decode("utf-8"))
                    if not isinstance(request, dict):
                        raise ValueError("request must be object")
                    response = self.dispatch(request, peer)
                except Exception as exc:
                    response = {"schema_version": SCHEMA_VERSION, "lineage_id": LINEAGE_ID, "status": "DENY", "reason": f"{type(exc).__name__}:{str(exc)[:300]}", "peer": peer}
                conn.sendall(_canonical(response))
        server.close()
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Katy M4 live mutation adapter")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--freeze-socket", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--loopback-port", type=int, default=19090)
    args = parser.parse_args(argv)
    adapter = MutationAdapter(socket_path=args.socket, freeze_socket=args.freeze_socket, state_dir=args.state_dir, loopback_port=args.loopback_port)

    def stop(_signum: int, _frame: Any) -> None:
        adapter.stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return adapter.serve()


if __name__ == "__main__":
    raise SystemExit(main())
