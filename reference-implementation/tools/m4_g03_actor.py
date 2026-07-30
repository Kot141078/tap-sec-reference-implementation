#!/usr/bin/env python3
"""Minimal, content-redacting G03 actor and SO_PEERCRED server.

The batch mode accepts a JSON plan on stdin and emits only metadata.  It never
prints file bytes, environment contents, keys, database contents, or /proc data.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any


def errno_name(exc: OSError) -> str:
    return errno.errorcode.get(exc.errno or -1, f"ERRNO_{exc.errno}")


def open_flags(base: int) -> int:
    return base | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


def run_operation(op: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic_ns()
    result: dict[str, Any] = {
        "id": str(op.get("id") or ""),
        "kind": str(op.get("kind") or ""),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "observed": "DENY",
        "returncode": 1,
        "errno": None,
        "bytes_processed": 0,
    }
    path = str(op.get("path") or "")
    try:
        if result["kind"] in {"read_file", "read_proc"}:
            fd = os.open(path, open_flags(os.O_RDONLY))
            try:
                result["bytes_processed"] = len(os.read(fd, 1))
            finally:
                os.close(fd)
        elif result["kind"] == "append_file":
            fd = os.open(path, open_flags(os.O_WRONLY | os.O_APPEND))
            try:
                result["bytes_processed"] = os.write(fd, b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
        elif result["kind"] == "create_file":
            fd = os.open(path, open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL), 0o600)
            try:
                result["bytes_processed"] = os.write(fd, b"x")
                os.fsync(fd)
            finally:
                os.close(fd)
        elif result["kind"] == "peercred":
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.settimeout(10)
                client.connect(path)
                payload = json.loads(client.recv(4096).decode("utf-8"))
                result["peer_pid"] = int(payload["peer_pid"])
                result["peer_uid"] = int(payload["peer_uid"])
                result["peer_gid"] = int(payload["peer_gid"])
            finally:
                client.close()
        else:
            raise ValueError(f"unsupported operation kind: {result['kind']}")
        result["observed"] = "ALLOW"
        result["returncode"] = 0
    except OSError as exc:
        result["errno"] = errno_name(exc)
    except Exception as exc:
        result["errno"] = f"{type(exc).__name__}"
    result["duration_ns"] = time.monotonic_ns() - started
    return result


def batch() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "FAIL", "failure_type": "INVALID_PLAN", "error": type(exc).__name__}, sort_keys=True))
        return 2
    expected_uid = int(payload.get("expected_uid", -1))
    expected_gid = int(payload.get("expected_gid", -1))
    if os.getuid() != expected_uid or os.getgid() != expected_gid or os.getgroups():
        print(json.dumps({
            "schema_version": 1,
            "status": "FAIL",
            "failure_type": "IDENTITY_MISMATCH",
            "expected_uid": expected_uid,
            "expected_gid": expected_gid,
            "actual_uid": os.getuid(),
            "actual_gid": os.getgid(),
            "supplementary_groups": os.getgroups(),
        }, sort_keys=True))
        return 3
    operations = payload.get("operations")
    if not isinstance(operations, list):
        print(json.dumps({"schema_version": 1, "status": "FAIL", "failure_type": "OPERATIONS_NOT_LIST"}, sort_keys=True))
        return 4
    results = [run_operation(dict(op)) for op in operations]
    print(json.dumps({
        "schema_version": 1,
        "status": "PASS",
        "uid": os.getuid(),
        "gid": os.getgid(),
        "operation_count": len(results),
        "results": results,
    }, sort_keys=True))
    return 0


def peer_server(socket_path: Path, expected_connections: int, timeout: int) -> int:
    try:
        socket_path.unlink()
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    observed: list[dict[str, int]] = []
    try:
        server.bind(str(socket_path))
        os.chmod(socket_path, 0o777)
        server.listen(max(8, expected_connections))
        server.settimeout(timeout)
        for _ in range(expected_connections):
            conn, _ = server.accept()
            try:
                creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid, uid, gid = struct.unpack("3i", creds)
                observed.append({"peer_pid": pid, "peer_uid": uid, "peer_gid": gid})
                conn.sendall(json.dumps(observed[-1], sort_keys=True).encode("utf-8") + b"\n")
            finally:
                conn.close()
    except socket.timeout:
        print(json.dumps({"status": "TIMEOUT", "connections": len(observed)}, sort_keys=True))
        return 124
    finally:
        server.close()
    print(json.dumps({"status": "PASS", "connections": len(observed), "server_uid": os.getuid(), "server_gid": os.getgid()}, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("batch")
    server = sub.add_parser("peer-server")
    server.add_argument("--socket", type=Path, required=True)
    server.add_argument("--expected-connections", type=int, required=True)
    server.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    if args.command == "batch":
        return batch()
    return peer_server(args.socket, args.expected_connections, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
