from __future__ import annotations

import errno
import json
import os
import socket
import socketserver
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..errors import (
    AuthorizationDenied,
    IPCAuthenticationError,
    IPCReplayError,
    TapSecError,
)
from ..ipc.crypto import load_ed25519_private, load_ed25519_public
from ..ipc.protocol import IPCErrorPayload, IPCRequest, IPCResponse
from .config import ClientPolicy, ServiceConfig
from .store import SQLiteServiceStore
from ..host.security import inspect_security_status


class ServiceApplication:
    service_id: str
    method_roles: dict[str, set[str]] = {}

    def dispatch(self, method: str, params: dict[str, Any], *, request: IPCRequest) -> Any:
        allowed = self.method_roles.get(method)
        if allowed is None:
            raise AuthorizationDenied(f"unknown or unavailable method {method!r}")
        if request.role not in allowed:
            raise AuthorizationDenied(
                f"role {request.role!r} cannot invoke {self.service_id}.{method}"
            )
        handler = getattr(self, f"rpc_{method}")
        return handler(params, request=request)

    def health(self) -> dict[str, Any]:
        raise NotImplementedError


class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False


class IPCRequestHandler(socketserver.StreamRequestHandler):
    server: "AuthenticatedServiceServer"  # type: ignore[assignment]

    def handle(self) -> None:
        data = self.rfile.readline(self.server.config.max_message_bytes + 1)
        if not data or len(data) > self.server.config.max_message_bytes:
            return
        peer = self.server.peer_credentials(self.request)
        self.server.handle_bytes(data, self.wfile, peer_credentials=peer)


class AuthenticatedServiceServer(ThreadingUnixServer):
    def __init__(
        self,
        config: ServiceConfig,
        store: SQLiteServiceStore,
        app: ServiceApplication,
    ):
        self.config = config
        self.store = store
        self.app = app
        self.client_policies: dict[str, ClientPolicy] = {
            policy.client_id: policy for policy in config.clients
        }
        self.client_keys = {
            policy.client_id: load_ed25519_public(Path(policy.public_key_path))
            for policy in config.clients
        }
        self.response_signing_key = load_ed25519_private(Path(config.response_signing_key_path))
        self.response_public_key = self.response_signing_key.public_key()
        self._shutdown_requested = threading.Event()
        socket_path = Path(config.socket_path).resolve()
        runtime_dir = Path(config.runtime_dir).resolve()
        hardening = config.host_hardening
        runtime_dir.mkdir(parents=True, exist_ok=True, mode=hardening.runtime_dir_mode)
        os.chmod(runtime_dir, hardening.runtime_dir_mode)
        if hardening.runtime_dir_gid is not None:
            os.chown(runtime_dir, -1, hardening.runtime_dir_gid)
        self._prepare_socket_path(socket_path)
        old_umask = os.umask(0o077)
        try:
            super().__init__(str(socket_path), IPCRequestHandler)
        finally:
            os.umask(old_umask)
        os.chmod(socket_path, hardening.socket_mode)
        if hardening.socket_gid is not None:
            os.chown(socket_path, -1, hardening.socket_gid)
        self.socket_path = socket_path

    @staticmethod
    def _prepare_socket_path(path: Path) -> None:
        if not path.exists() and not path.is_symlink():
            return
        mode = path.lstat().st_mode
        if not stat.S_ISSOCK(mode):
            raise RuntimeError(f"refusing to replace non-socket path: {path}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.2)
            probe.connect(str(path))
        except OSError as exc:
            if exc.errno in {errno.ECONNREFUSED, errno.ENOENT}:
                path.unlink()
                return
            raise RuntimeError(f"cannot establish whether socket is stale: {path}: {exc}") from exc
        else:
            raise RuntimeError(f"refusing to replace active service socket: {path}")
        finally:
            probe.close()

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            try:
                if self.socket_path.exists() and stat.S_ISSOCK(self.socket_path.lstat().st_mode):
                    self.socket_path.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def peer_credentials(sock: socket.socket) -> dict[str, int]:
        if not hasattr(socket, "SO_PEERCRED"):
            return {"pid": -1, "uid": -1, "gid": -1}
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": int(pid), "uid": int(uid), "gid": int(gid)}

    def _policy_and_key(
        self,
        request: IPCRequest,
        peer_credentials: dict[str, int],
    ) -> tuple[ClientPolicy, object]:
        policy = self.client_policies.get(request.client_id)
        key = self.client_keys.get(request.client_id)
        if policy is None or key is None:
            raise IPCAuthenticationError("unknown IPC client")
        if policy.role != request.role:
            raise IPCAuthenticationError("claimed role does not match key-bound role")
        if request.service != self.config.service_id:
            raise IPCAuthenticationError("request addressed to wrong service")
        if self.config.host_hardening.require_peer_credentials:
            if not policy.allowed_uids:
                raise IPCAuthenticationError("peer UID policy is missing for authenticated client")
            if peer_credentials.get("uid") not in policy.allowed_uids:
                raise IPCAuthenticationError(
                    f"peer UID is not bound to client identity: uid={peer_credentials.get('uid')}"
                )
            if policy.allowed_gids and peer_credentials.get("gid") not in policy.allowed_gids:
                raise IPCAuthenticationError(
                    f"peer GID is not bound to client identity: gid={peer_credentials.get('gid')}"
                )
        if abs(time.time() - request.sent_at) > self.config.max_clock_skew_seconds:
            raise IPCAuthenticationError("request timestamp is outside admissible skew")
        request.verify(key)
        return policy, key

    def _send(self, wfile: Any, response: IPCResponse) -> None:
        wfile.write(
            json.dumps(response.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
            + b"\n"
        )
        wfile.flush()

    def handle_bytes(
        self,
        data: bytes,
        wfile: Any,
        *,
        peer_credentials: dict[str, int],
    ) -> None:
        request: IPCRequest | None = None
        key: object | None = None
        try:
            request = IPCRequest.model_validate_json(data)
            _, key = self._policy_and_key(request, peer_credentials)
            cached = self.store.cached_response(request.request_id)
            if cached is not None:
                if cached["request_hash"] != request.request_hash:
                    raise IPCReplayError("request ID reused with a different authenticated body")
                response = IPCResponse.model_validate(cached["response"])
                response.verify(self.response_public_key)
                self._send(wfile, response)
                return
            self.store.assert_fresh_sequence(request.client_id, request.sequence)
            if request.method == "__health__":
                result = self.app.health()
                result["host_security"] = inspect_security_status(
                    self.config.host_hardening
                ).as_dict()
                result["peer_credential_enforcement"] = {
                    "required": self.config.host_hardening.require_peer_credentials,
                    "request_peer": peer_credentials,
                }
            elif request.method == "__shutdown__":
                if request.role != "supervisor":
                    raise AuthorizationDenied("only supervisor may request service shutdown")
                result = {"shutdown": "accepted"}
                threading.Thread(target=self.shutdown, daemon=True).start()
            else:
                result = self.app.dispatch(request.method, request.params, request=request)
            response = IPCResponse(
                request_id=request.request_id,
                service=self.config.service_id,
                server_sequence=self.store.next_server_sequence(),
                status="OK",
                result=result,
                request_hash=request.request_hash,
            ).sign(self.response_signing_key)
        except (ValidationError, IPCAuthenticationError, IPCReplayError):
            # Do not emit an authenticated oracle for malformed, unknown, or replayed clients.
            return
        except Exception as exc:
            if request is None or key is None:
                return
            retryable = exc.__class__.__name__ in {
                "IPCUnavailable",
                "ServiceRecoveryRequired",
                "RecoveryRequired",
            }
            response = IPCResponse(
                request_id=request.request_id,
                service=self.config.service_id,
                server_sequence=self.store.next_server_sequence(),
                status="ERROR",
                error=IPCErrorPayload(
                    code=exc.__class__.__name__,
                    message=str(exc),
                    retryable=retryable,
                ),
                request_hash=request.request_hash,
            ).sign(self.response_signing_key)
        assert request is not None and key is not None
        try:
            self.store.record_response(
                request_id=request.request_id,
                client_id=request.client_id,
                request_sequence=request.sequence,
                request_hash=request.request_hash,
                response=response.model_dump(mode="json"),
                response_signature=response.signature,
            )
        except IPCReplayError:
            cached = self.store.cached_response(request.request_id)
            if cached is None:
                return
            response = IPCResponse.model_validate(cached["response"])
            response.verify(self.response_public_key)
        self._send(wfile, response)
