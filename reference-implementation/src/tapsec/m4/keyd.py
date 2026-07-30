"""Authenticated local key-broker protocol model.

No socket is opened here.  A deployment adapter must obtain ``PeerCredentials``
from ``SO_PEERCRED`` on AF_UNIX and pass those kernel-observed values to
``LocalKeyBroker.handle``.  Values asserted by a request are never substitutes
for peer credentials.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .key_provider import KeyDescriptor, KeyProvider
from .remote_protocol import canonical_json


KEYD_PROTOCOL_VERSION = 1
SIGNING_CONTEXT = b"tapsec-m4-keyd-sign-digest-v1\0"


class KeydError(RuntimeError):
    code = "KEYD_ERROR"


class KeydAuthenticationError(KeydError):
    code = "KEYD_AUTHENTICATION_ERROR"


class KeydPeerBindingError(KeydError):
    code = "KEYD_PEER_BINDING_ERROR"


class KeydReplayError(KeydError):
    code = "KEYD_REPLAY_ERROR"


class KeydRequestConflict(KeydError):
    code = "KEYD_REQUEST_CONFLICT"


class KeydOperationDenied(KeydError):
    code = "KEYD_OPERATION_DENIED"


class KeydOperation(StrEnum):
    DESCRIBE_KEY = "DESCRIBE_KEY"
    GET_PUBLIC_KEY = "GET_PUBLIC_KEY"
    SIGN_DIGEST = "SIGN_DIGEST"


class PeerCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    uid: int = Field(ge=0)
    gid: int = Field(ge=0)
    pid: int = Field(gt=0)


class KeydClientPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    client_id: str = Field(min_length=1)
    allowed_uids: frozenset[int]
    allowed_gids: frozenset[int]
    allowed_key_ids: frozenset[str]
    allowed_operations: frozenset[KeydOperation] = frozenset(
        {
            KeydOperation.DESCRIBE_KEY,
            KeydOperation.GET_PUBLIC_KEY,
            KeydOperation.SIGN_DIGEST,
        }
    )

    @model_validator(mode="after")
    def _nonempty_bindings(self) -> "KeydClientPolicy":
        if not self.allowed_uids or not self.allowed_gids:
            raise ValueError("keyd policy requires explicit UID and GID bindings")
        if not self.allowed_key_ids:
            raise ValueError("keyd policy requires explicit key IDs")
        return self


class KeydRequestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    protocol_version: int = Field(default=KEYD_PROTOCOL_VERSION, ge=1, le=1)
    request_id: UUID = Field(default_factory=uuid4)
    client_id: str = Field(min_length=1)
    key_id: str = Field(min_length=1)
    operation: KeydOperation
    sequence: int = Field(ge=1)
    request_nonce: str = Field(default_factory=lambda: secrets.token_hex(32))
    payload_sha256: str | None = None

    @field_validator("request_nonce")
    @classmethod
    def _nonce(cls, value: str) -> str:
        if len(value) != 64:
            raise ValueError("keyd nonce must be a 256-bit hex value")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("keyd nonce must be hexadecimal") from exc
        return value.lower()

    @field_validator("payload_sha256")
    @classmethod
    def _digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) != 64:
            raise ValueError("payload_sha256 must be a SHA-256 hex digest")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("payload_sha256 must be hexadecimal") from exc
        return value.lower()

    @model_validator(mode="after")
    def _operation_payload(self) -> "KeydRequestPayload":
        if self.operation is KeydOperation.SIGN_DIGEST and self.payload_sha256 is None:
            raise ValueError("SIGN_DIGEST requires payload_sha256")
        if self.operation is not KeydOperation.SIGN_DIGEST and self.payload_sha256 is not None:
            raise ValueError("only SIGN_DIGEST accepts payload_sha256")
        return self

    def authentication_bytes(self) -> bytes:
        return canonical_json(self.model_dump(mode="json"))

    def authenticated(self, key: bytes) -> "KeydRequest":
        mac = hmac.new(key, self.authentication_bytes(), hashlib.sha256).hexdigest()
        return KeydRequest(**self.model_dump(), client_authentication=mac)


class KeydRequest(KeydRequestPayload):
    client_authentication: str

    @field_validator("client_authentication")
    @classmethod
    def _mac(cls, value: str) -> str:
        if len(value) != 64:
            raise ValueError("client_authentication must be an HMAC-SHA256 hex digest")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("client_authentication must be hexadecimal") from exc
        return value.lower()

    def authentication_bytes(self) -> bytes:
        return canonical_json(
            self.model_dump(mode="json", exclude={"client_authentication"})
        )

    def authenticated_hash(self) -> str:
        return hashlib.sha256(
            canonical_json(self.model_dump(mode="json"))
        ).hexdigest()


class KeydResponsePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: int = Field(default=KEYD_PROTOCOL_VERSION, ge=1, le=1)
    request_id: UUID
    sequence: int = Field(ge=1)
    operation: KeydOperation
    descriptor: KeyDescriptor
    payload_sha256: str | None = None
    signature: str | None = None
    signing_context: str | None = None

    def authentication_bytes(self) -> bytes:
        return canonical_json(self.model_dump(mode="json"))

    def authenticated(self, broker_key: bytes) -> "KeydResponse":
        mac = hmac.new(
            broker_key, self.authentication_bytes(), hashlib.sha256
        ).hexdigest()
        return KeydResponse(**self.model_dump(), broker_authentication=mac)


class KeydResponse(KeydResponsePayload):
    broker_authentication: str

    def authentication_bytes(self) -> bytes:
        return canonical_json(
            self.model_dump(mode="json", exclude={"broker_authentication"})
        )

    def verify_authentication(self, broker_key: bytes) -> None:
        expected = hmac.new(
            broker_key, self.authentication_bytes(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, self.broker_authentication):
            raise KeydAuthenticationError("keyd response authentication failed")


class LocalKeyBroker:
    """Idempotent broker state machine bound to cryptographic key + UID/GID."""

    def __init__(
        self,
        *,
        providers: dict[str, KeyProvider],
        policies: dict[str, KeydClientPolicy],
        client_authentication_keys: dict[str, bytes],
        broker_authentication_key: bytes,
    ):
        self.providers = dict(providers)
        self.policies = dict(policies)
        self.client_authentication_keys = dict(client_authentication_keys)
        self.broker_authentication_key = broker_authentication_key
        if len(broker_authentication_key) < 32:
            raise ValueError("broker authentication key must be at least 256 bits")
        if set(self.policies) != set(self.client_authentication_keys):
            raise ValueError("every keyd policy requires exactly one authentication key")
        self._last_sequence: dict[str, int] = {}
        self._requests: dict[UUID, tuple[str, KeydResponse]] = {}
        self._nonces: dict[str, UUID] = {}

    def handle(self, request: KeydRequest, peer: PeerCredentials) -> KeydResponse:
        policy = self.policies.get(request.client_id)
        key = self.client_authentication_keys.get(request.client_id)
        if policy is None or key is None:
            raise KeydAuthenticationError("unknown keyd client")
        expected = hmac.new(
            key, request.authentication_bytes(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, request.client_authentication):
            raise KeydAuthenticationError("keyd request authentication failed")
        if peer.uid not in policy.allowed_uids or peer.gid not in policy.allowed_gids:
            raise KeydPeerBindingError(
                "valid client key presented from an unbound UID/GID"
            )

        request_hash = request.authenticated_hash()
        existing = self._requests.get(request.request_id)
        if existing is not None:
            if hmac.compare_digest(existing[0], request_hash):
                return existing[1]
            raise KeydRequestConflict(
                "keyd request_id reused with different authenticated input"
            )
        prior_nonce = self._nonces.get(request.request_nonce)
        if prior_nonce is not None:
            raise KeydReplayError("keyd nonce replay outside exact request retry")
        last = self._last_sequence.get(request.client_id, 0)
        if request.sequence <= last:
            raise KeydReplayError("keyd client sequence did not increase")
        if request.key_id not in policy.allowed_key_ids:
            raise KeydOperationDenied("client is not authorized for this key")
        if request.operation not in policy.allowed_operations:
            raise KeydOperationDenied("client is not authorized for this operation")
        provider = self.providers.get(request.key_id)
        if provider is None:
            raise KeydOperationDenied("requested key is unavailable")

        signature: str | None = None
        signing_context: str | None = None
        if request.operation is KeydOperation.SIGN_DIGEST:
            assert request.payload_sha256 is not None
            signing_input = SIGNING_CONTEXT + bytes.fromhex(request.payload_sha256)
            signature = provider.sign_hex(signing_input)
            signing_context = SIGNING_CONTEXT.rstrip(b"\0").decode("ascii")
        response = KeydResponsePayload(
            request_id=request.request_id,
            sequence=request.sequence,
            operation=request.operation,
            descriptor=provider.descriptor,
            payload_sha256=request.payload_sha256,
            signature=signature,
            signing_context=signing_context,
        ).authenticated(self.broker_authentication_key)
        self._requests[request.request_id] = (request_hash, response)
        self._nonces[request.request_nonce] = request.request_id
        self._last_sequence[request.client_id] = request.sequence
        return response


def verify_brokered_digest_signature(
    provider: KeyProvider,
    *,
    payload_sha256: str,
    signature: str,
) -> None:
    provider.verify_hex(
        SIGNING_CONTEXT + bytes.fromhex(payload_sha256),
        signature,
    )

