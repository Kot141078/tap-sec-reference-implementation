"""AF_UNIX live owner-freeze service for M4-G10."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
from pathlib import Path
from typing import Any

from .g10_protocol import DurableFreezeStore, G10ProtocolError, LINEAGE_ID, SCHEMA_VERSION

PEERCRED = struct.Struct("3i")


def peer_credentials(conn: socket.socket) -> dict[str, int]:
    pid, uid, gid = PEERCRED.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEERCRED.size))
    return {"pid": pid, "uid": uid, "gid": gid}


def recv_json(conn: socket.socket, *, limit: int = 64 * 1024) -> dict[str, Any]:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = conn.recv(min(4096, limit - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if b"\n" in chunk:
            break
        if size >= limit:
            raise G10ProtocolError("request too large")
    raw = b"".join(chunks).split(b"\n", 1)[0]
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise G10ProtocolError("request must be object")
    return payload


def send_json(conn: socket.socket, payload: dict[str, Any]) -> None:
    conn.sendall((json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))


class FreezeServer:
    def __init__(self, *, socket_path: Path, store: DurableFreezeStore, controller_uids: set[int]) -> None:
        self.socket_path = socket_path
        self.store = store
        self.controller_uids = controller_uids
        self.stopping = False
        self.server: socket.socket | None = None

    def _controller_required(self, peer: dict[str, int]) -> None:
        if peer["uid"] not in self.controller_uids:
            raise PermissionError("controller peer UID denied")

    def dispatch(self, request: dict[str, Any], peer: dict[str, int]) -> dict[str, Any]:
        operation = str(request.get("operation") or "")
        if operation == "status":
            return {"status": "PASS", "peer": peer, "freeze": self.store.status()}
        if operation == "authorize":
            action = str(request.get("action") or "")
            if not action:
                raise G10ProtocolError("action required")
            return {"status": "PASS", "peer": peer, "authorization": self.store.authorize(action)}
        if operation == "apply_owner_decision":
            self._controller_required(peer)
            envelope = request.get("decision")
            if not isinstance(envelope, dict):
                raise G10ProtocolError("signed decision required")
            return {"status": "PASS", "peer": peer, "result": self.store.apply_signed_decision(envelope)}
        if operation == "record_observation":
            self._controller_required(peer)
            stage = str(request.get("stage") or "")
            probe_hash = str(request.get("probe_hash") or "")
            if len(probe_hash) != 64:
                raise G10ProtocolError("probe hash required")
            return {
                "status": "PASS",
                "peer": peer,
                "result": self.store.record_observation(
                    stage=stage,
                    ok=bool(request.get("ok")),
                    probe_hash=probe_hash,
                    detail=str(request.get("detail") or ""),
                ),
            }
        raise G10ProtocolError("unsupported operation")

    def serve(self) -> int:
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
        server.settimeout(1.0)
        while not self.stopping:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            with conn:
                peer = peer_credentials(conn)
                try:
                    request = recv_json(conn)
                    response = self.dispatch(request, peer)
                except Exception as exc:  # typed fail-closed response, no process crash
                    response = {
                        "status": "DENY",
                        "error_type": type(exc).__name__,
                        "reason": str(exc)[:400],
                        "peer": peer,
                        "lineage_id": LINEAGE_ID,
                        "schema_version": SCHEMA_VERSION,
                    }
                send_json(conn, response)
        server.close()
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Katy M4 live owner-freeze service")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--owner-public-key", type=Path, required=True)
    parser.add_argument("--controller-uid", type=int, action="append", default=[])
    args = parser.parse_args(argv)
    owner_public = args.owner_public_key.read_text(encoding="utf-8").strip()
    if len(owner_public) != 64:
        raise SystemExit("owner public key invalid")
    store = DurableFreezeStore(args.state_dir, run_id=args.run_id, owner_public_key_hex=owner_public)
    allowed = set(args.controller_uid or []) | {0}
    service = FreezeServer(socket_path=args.socket, store=store, controller_uids=allowed)

    def stop(_signum: int, _frame: Any) -> None:
        service.stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return service.serve()


if __name__ == "__main__":
    raise SystemExit(main())
