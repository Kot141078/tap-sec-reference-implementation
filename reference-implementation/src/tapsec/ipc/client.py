from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

from ..errors import IPCAuthenticationError, IPCError, IPCUnavailable
from .crypto import AtomicSequence, load_ed25519_private, load_ed25519_public
from .protocol import IPCRequest, IPCResponse


class IPCClient:
    """Authenticated JSON-lines client for one local Unix-domain service.

    Requests are signed by a client-specific Ed25519 key. Responses are
    verified with the service public key, so a client cannot forge a service
    receipt merely because it can authenticate its own request.
    """

    def __init__(
        self,
        *,
        service: str,
        socket_path: Path | str,
        client_id: str,
        role: str,
        key_path: Path | str,
        service_public_key_path: Path | str,
        sequence_path: Path | str,
        timeout: float = 5.0,
        max_message_bytes: int = 1_048_576,
        durable_sequence: bool = True,
    ):
        self.service = service
        self.socket_path = Path(socket_path)
        self.client_id = client_id
        self.role = role
        self.key_path = Path(key_path)
        self.service_public_key_path = Path(service_public_key_path)
        self.key = load_ed25519_private(self.key_path)
        self.service_public_key = load_ed25519_public(self.service_public_key_path)
        self.sequence = AtomicSequence(Path(sequence_path), durable=durable_sequence)
        self.timeout = timeout
        self.max_message_bytes = max_message_bytes

    def build_request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        request_id: str | None = None,
        sequence: int | None = None,
        sent_at: float | None = None,
        nonce: str | None = None,
    ) -> IPCRequest:
        payload: dict[str, Any] = {
            "client_id": self.client_id,
            "role": self.role,
            "service": self.service,
            "method": method,
            "sequence": sequence if sequence is not None else self.sequence.next(),
            "params": params or {},
        }
        if request_id is not None:
            payload["request_id"] = request_id
        if sent_at is not None:
            payload["sent_at"] = sent_at
        if nonce is not None:
            payload["nonce"] = nonce
        return IPCRequest.model_validate(payload).sign(self.key)

    def send_request(self, request: IPCRequest) -> IPCResponse:
        raw = json.dumps(request.model_dump(mode="json"), separators=(",", ":")).encode("utf-8") + b"\n"
        if len(raw) > self.max_message_bytes:
            raise IPCError("IPC request exceeds configured message limit")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(str(self.socket_path))
                sock.sendall(raw)
                chunks = bytearray()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.extend(chunk)
                    if len(chunks) > self.max_message_bytes:
                        raise IPCAuthenticationError("IPC response exceeds configured limit")
                    if b"\n" in chunk:
                        break
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, socket.timeout, OSError) as exc:
            raise IPCUnavailable(f"service {self.service} unavailable: {exc}") from exc
        line = bytes(chunks).split(b"\n", 1)[0]
        if not line:
            raise IPCUnavailable(f"service {self.service} closed connection without response")
        try:
            response = IPCResponse.model_validate_json(line)
        except Exception as exc:
            raise IPCAuthenticationError(f"invalid IPC response: {exc}") from exc
        response.verify(self.service_public_key)
        if response.request_id != request.request_id:
            raise IPCAuthenticationError("response request_id mismatch")
        if response.request_hash != request.request_hash:
            raise IPCAuthenticationError("response is not bound to exact request hash")
        return response

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        **request_overrides: Any,
    ) -> Any:
        request = self.build_request(method, params, **request_overrides)
        response = self.send_request(request)
        if response.status == "ERROR":
            assert response.error is not None
            raise IPCError(f"{response.error.code}: {response.error.message}")
        return response.result
