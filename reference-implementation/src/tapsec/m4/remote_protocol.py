"""Typed, hash-only M4 remote-witness protocol.

This module has no transport code.  It defines canonical signing bytes and the
exact request/receipt fields from ``M4_REMOTE_WITNESS_PROTOCOL.md``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .key_provider import (
    AttestationClaimClass,
    KeyProvider,
    SignatureVerificationError,
)


PROTOCOL_VERSION = 1


class RemoteProtocolError(RuntimeError):
    """Base fail-closed protocol error with a stable machine-readable code."""

    code = "REMOTE_PROTOCOL_ERROR"

    def __init__(self, message: str | None = None):
        super().__init__(message or self.code)


class MalformedSignature(RemoteProtocolError):
    code = "MALFORMED_SIGNATURE"


class CertificatePinMismatch(RemoteProtocolError):
    code = "CERTIFICATE_PIN_MISMATCH"


class LineageMismatch(RemoteProtocolError):
    code = "LINEAGE_MISMATCH"


class NodeBindingMismatch(RemoteProtocolError):
    code = "NODE_BINDING_MISMATCH"


class RequestAuthenticationFailed(RemoteProtocolError):
    code = "REQUEST_AUTHENTICATION_FAILED"


class ReceiptAuthenticationFailed(RemoteProtocolError):
    code = "RECEIPT_AUTHENTICATION_FAILED"


class RequestIdConflict(RemoteProtocolError):
    code = "REQUEST_ID_CONFLICT"


class NonceReplayConflict(RemoteProtocolError):
    code = "NONCE_REPLAY_CONFLICT"


class SequenceRegression(RemoteProtocolError):
    code = "SEQUENCE_REGRESSION"


class SequenceRootConflict(RemoteProtocolError):
    code = "SEQUENCE_ROOT_CONFLICT"


class SequenceAlreadyAnchored(RemoteProtocolError):
    code = "SEQUENCE_ALREADY_ANCHORED"


class PriorReceiptMismatch(RemoteProtocolError):
    code = "PRIOR_RECEIPT_MISMATCH"


class RemoteChainInvalid(RemoteProtocolError):
    code = "REMOTE_CHAIN_INVALID"


class RemoteUnavailable(RemoteProtocolError):
    code = "REMOTE_UNAVAILABLE"


class OutcomeUncertain(RemoteProtocolError):
    code = "OUTCOME_UNCERTAIN"

    def __init__(
        self,
        message: str | None = None,
        *,
        request: "RemoteAppendRequest | None" = None,
    ):
        super().__init__(message)
        self.request = request


def canonical_json(value: Any) -> bytes:
    """Serialize a JSON-compatible value for protocol hashing/signing."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _sha256(value: str) -> str:
    normalized = value.lower()
    if len(normalized) != 64:
        raise ValueError("value must be a SHA-256 hex digest")
    try:
        bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError("value must be hexadecimal") from exc
    return normalized


def _lineage(value: str) -> str:
    prefix = "urn:uuid:"
    if not value.startswith(prefix):
        raise ValueError("lineage_id must be a urn:uuid")
    canonical = prefix + str(UUID(value.removeprefix(prefix)))
    if value.lower() != canonical:
        raise ValueError("lineage_id must use canonical lowercase urn:uuid form")
    return canonical


def _nonce(value: str) -> str:
    raw: bytes
    if len(value) == 64:
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            raw = b""
    else:
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        except (ValueError, TypeError):
            raw = b""
    if len(raw) != 32:
        raise ValueError("request_nonce must encode exactly 256 random bits")
    return value


def _signature(value: str) -> str:
    if value == "":
        return value
    if len(value) % 2:
        raise ValueError("signature must contain an even number of hex characters")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("signature must be hexadecimal") from exc
    if not raw:
        raise ValueError("signature cannot be empty")
    return value.lower()


class RemoteAttestation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    claim_class: AttestationClaimClass
    evidence_hashes: tuple[str, ...] = ()

    _hashes = field_validator("evidence_hashes")(
        lambda values: tuple(_sha256(value) for value in values)
    )

    @model_validator(mode="after")
    def _evidence_required_for_nonsoftware(self) -> "RemoteAttestation":
        if self.claim_class is not AttestationClaimClass.SOFTWARE and not self.evidence_hashes:
            raise ValueError("non-software attestation claims require evidence hashes")
        if len(self.evidence_hashes) != len(set(self.evidence_hashes)):
            raise ValueError("attestation evidence hashes must be unique")
        return self


class RemoteAppendPayload(BaseModel):
    """Fields covered by the Katy client signature."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    protocol_version: int = Field(default=PROTOCOL_VERSION, ge=1, le=1)
    request_id: UUID = Field(default_factory=uuid4)
    lineage_id: str
    node_id: UUID
    boot_id: UUID
    local_witness_sequence: int = Field(ge=0)
    local_witness_root: str
    prior_remote_receipt_hash: str | None = None
    request_nonce: str = Field(default_factory=lambda: secrets.token_hex(32))
    monotonic_ns: int = Field(ge=0)
    wall_clock: datetime
    anchor_document_hash: str
    attestation: RemoteAttestation

    _lineage = field_validator("lineage_id")(_lineage)
    _hashes = field_validator(
        "local_witness_root", "anchor_document_hash"
    )(_sha256)
    _optional_hash = field_validator("prior_remote_receipt_hash")(
        lambda value: None if value is None else _sha256(value)
    )
    _request_nonce = field_validator("request_nonce")(_nonce)

    @field_validator("wall_clock")
    @classmethod
    def _aware_wall_clock(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("wall_clock must be RFC3339 with an explicit offset")
        return value

    def signing_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_dict())

    def signed(self, provider: KeyProvider) -> "RemoteAppendRequest":
        return RemoteAppendRequest(
            **self.model_dump(),
            client_signature=provider.sign_hex(self.signing_bytes()),
        )


class RemoteAppendRequest(RemoteAppendPayload):
    client_signature: str

    _client_signature = field_validator("client_signature")(_signature)

    @property
    def is_signed(self) -> bool:
        return bool(self.client_signature)

    def signing_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"client_signature"})

    def verify(self, provider: KeyProvider) -> None:
        if not self.client_signature:
            raise MalformedSignature("client_signature is absent")
        try:
            provider.verify_hex(self.signing_bytes(), self.client_signature)
        except SignatureVerificationError as exc:
            raise RequestAuthenticationFailed(str(exc)) from exc

    def request_hash(self) -> str:
        """Hash the complete authenticated request, including its signature."""

        return sha256_hex(self.model_dump(mode="json"))


class RemoteReceiptPayload(BaseModel):
    """Fields covered by the independent remote signature."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: int = Field(default=PROTOCOL_VERSION, ge=1, le=1)
    request_id: UUID
    remote_sequence: int = Field(ge=0)
    lineage_id: str
    node_id: UUID
    observed_client_certificate_fingerprint: str
    accepted_local_witness_sequence: int = Field(ge=0)
    accepted_local_witness_root: str
    prior_remote_record_hash: str | None = None
    remote_record_hash: str
    request_nonce: str
    received_at: datetime
    remote_host_identity_hash: str

    _lineage = field_validator("lineage_id")(_lineage)
    _hashes = field_validator(
        "observed_client_certificate_fingerprint",
        "accepted_local_witness_root",
        "remote_record_hash",
        "remote_host_identity_hash",
    )(_sha256)
    _optional_hash = field_validator("prior_remote_record_hash")(
        lambda value: None if value is None else _sha256(value)
    )
    _request_nonce = field_validator("request_nonce")(_nonce)

    @field_validator("received_at")
    @classmethod
    def _aware_received_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("received_at must be RFC3339 with an explicit offset")
        return value

    def signing_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_dict())

    def signed(self, provider: KeyProvider) -> "RemoteReceipt":
        return RemoteReceipt(
            **self.model_dump(),
            remote_signature=provider.sign_hex(self.signing_bytes()),
        )


class RemoteReceipt(RemoteReceiptPayload):
    remote_signature: str

    _remote_signature = field_validator("remote_signature")(_signature)

    @property
    def is_signed(self) -> bool:
        return bool(self.remote_signature)

    def signing_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"remote_signature"})

    def verify(self, provider: KeyProvider) -> None:
        if not self.remote_signature:
            raise MalformedSignature("remote_signature is absent")
        try:
            provider.verify_hex(self.signing_bytes(), self.remote_signature)
        except SignatureVerificationError as exc:
            raise ReceiptAuthenticationFailed(str(exc)) from exc

    def receipt_hash(self) -> str:
        return sha256_hex(self.model_dump(mode="json"))


def build_remote_record_hash(
    request: RemoteAppendRequest,
    *,
    remote_sequence: int,
    prior_remote_record_hash: str | None,
    observed_client_certificate_fingerprint: str,
    received_at: datetime,
    remote_host_identity_hash: str,
) -> str:
    """Hash the complete request into the server's append-only record chain."""

    record = {
        "protocol_version": PROTOCOL_VERSION,
        "remote_sequence": remote_sequence,
        "prior_remote_record_hash": prior_remote_record_hash,
        "request": request.model_dump(mode="json"),
        "observed_client_certificate_fingerprint": _sha256(
            observed_client_certificate_fingerprint
        ),
        "received_at": received_at.astimezone(timezone.utc).isoformat(),
        "remote_host_identity_hash": _sha256(remote_host_identity_hash),
    }
    return sha256_hex(record)


def verify_request_receipt_binding(
    request: RemoteAppendRequest,
    receipt: RemoteReceipt,
) -> None:
    """Reject any receipt that is not an exact response to ``request``."""

    mismatches: list[str] = []
    if receipt.protocol_version != request.protocol_version:
        mismatches.append("protocol_version")
    if receipt.request_id != request.request_id:
        mismatches.append("request_id")
    if receipt.lineage_id != request.lineage_id:
        mismatches.append("lineage_id")
    if receipt.node_id != request.node_id:
        mismatches.append("node_id")
    if receipt.accepted_local_witness_sequence != request.local_witness_sequence:
        mismatches.append("local_witness_sequence")
    if receipt.accepted_local_witness_root != request.local_witness_root:
        mismatches.append("local_witness_root")
    if receipt.request_nonce != request.request_nonce:
        mismatches.append("request_nonce")
    if mismatches:
        raise ReceiptAuthenticationFailed(
            "receipt/request binding mismatch: " + ", ".join(mismatches)
        )


def protocol_document_hash(document: Mapping[str, Any] | BaseModel) -> str:
    """Hash a typed protocol document in canonical JSON form."""

    if isinstance(document, BaseModel):
        value = document.model_dump(mode="json")
    else:
        value = dict(document)
    return sha256_hex(value)

