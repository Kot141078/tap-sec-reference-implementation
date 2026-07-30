"""Key-provider boundary with honest custody classifications.

The provider API intentionally exposes signing and public material only.
Private-key export is not part of the interface. A software provider remains
available for deterministic protocol tests, but its descriptor can only carry
the ``SOFTWARE`` wire claim.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from enum import StrEnum
from typing import Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AttestationClaimClass(StrEnum):
    """The exact claim strings permitted on the M4 remote protocol."""

    SOFTWARE = "SOFTWARE"
    VTPM_EMULATED = "VTPM_EMULATED"
    TPM_SEALED_CREDENTIAL = "TPM_SEALED_CREDENTIAL"
    TPM_NON_EXPORTABLE_SIGNING = "TPM_NON_EXPORTABLE_SIGNING"


# Concise compatibility name for callers that model protocol claims.
ClaimClass = AttestationClaimClass


class KeyCustodyMechanism(StrEnum):
    """Mechanism names from the TPM/key-custody claim discipline.

    ``SOFTWARE_KEY`` is deliberately not a wire-protocol claim. It maps to the
    protocol's ``SOFTWARE`` claim only through :func:`claim_for_mechanism`.
    """

    SOFTWARE_KEY = "SOFTWARE_KEY"
    VTPM_EMULATED = "VTPM_EMULATED"
    TPM_SEALED_CREDENTIAL = "TPM_SEALED_CREDENTIAL"
    TPM_NON_EXPORTABLE_SIGNING = "TPM_NON_EXPORTABLE_SIGNING"


def claim_for_mechanism(mechanism: KeyCustodyMechanism) -> AttestationClaimClass:
    if mechanism is KeyCustodyMechanism.SOFTWARE_KEY:
        return AttestationClaimClass.SOFTWARE
    return AttestationClaimClass(mechanism.value)


class KeyProviderError(RuntimeError):
    """Base error for the M4 signing boundary."""


class SignatureVerificationError(KeyProviderError):
    """A provider signature did not verify."""


class UnsupportedKeyOperation(KeyProviderError):
    """An operation is deliberately absent from the provider contract."""


class KeyDescriptor(BaseModel):
    """Public, evidence-safe description of one signing key."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    key_id: str = Field(min_length=1, max_length=256)
    provider_id: str = Field(min_length=1, max_length=256)
    algorithm: str = Field(min_length=1, max_length=128)
    claim_class: AttestationClaimClass
    public_key: str = Field(min_length=2)
    public_key_sha256: str
    evidence_hashes: tuple[str, ...] = ()
    signing_occurs_inside_provider: bool = False
    private_material_exportable: bool | None = None

    @field_validator("public_key_sha256")
    @classmethod
    def _sha256(cls, value: str) -> str:
        value = value.lower()
        if len(value) != 64:
            raise ValueError("public_key_sha256 must be a lowercase SHA-256 hex digest")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("public_key_sha256 must be hexadecimal") from exc
        return value

    @field_validator("evidence_hashes")
    @classmethod
    def _evidence_hashes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for value in values:
            item = value.lower()
            if len(item) != 64:
                raise ValueError("evidence hashes must be SHA-256 hex digests")
            try:
                bytes.fromhex(item)
            except ValueError as exc:
                raise ValueError("evidence hashes must be hexadecimal") from exc
            normalized.append(item)
        if len(normalized) != len(set(normalized)):
            raise ValueError("evidence hashes must be unique")
        return tuple(normalized)

    @model_validator(mode="after")
    def _claim_is_not_larger_than_descriptor(self) -> "KeyDescriptor":
        if self.claim_class is AttestationClaimClass.TPM_NON_EXPORTABLE_SIGNING:
            if not self.signing_occurs_inside_provider:
                raise ValueError(
                    "TPM_NON_EXPORTABLE_SIGNING requires signing inside the provider"
                )
            if self.private_material_exportable is not False:
                raise ValueError(
                    "TPM_NON_EXPORTABLE_SIGNING requires demonstrated non-exportability"
                )
            if not self.evidence_hashes:
                raise ValueError(
                    "TPM_NON_EXPORTABLE_SIGNING requires evidence hashes"
                )
        if self.claim_class is AttestationClaimClass.TPM_SEALED_CREDENTIAL:
            if self.private_material_exportable is False:
                # Sealing a credential is not evidence that the signing key is a
                # non-exportable TPM object. Keep that distinction explicit.
                raise ValueError(
                    "TPM_SEALED_CREDENTIAL describes software-visible key material"
                )
            if not self.evidence_hashes:
                raise ValueError("TPM_SEALED_CREDENTIAL requires evidence hashes")
        if (
            self.claim_class is AttestationClaimClass.VTPM_EMULATED
            and not self.evidence_hashes
        ):
            raise ValueError("VTPM_EMULATED requires evidence hashes")
        return self


class KeyProvider(ABC):
    """Minimal signing interface usable by software, TPM, HSM, or a broker."""

    @property
    @abstractmethod
    def descriptor(self) -> KeyDescriptor:
        """Return public metadata and the exact supported custody claim."""

    @abstractmethod
    def sign(self, payload: bytes) -> bytes:
        """Sign exactly ``payload`` without exporting private key material."""

    @abstractmethod
    def verify(self, payload: bytes, signature: bytes) -> None:
        """Raise :class:`SignatureVerificationError` on invalid signatures."""

    def sign_hex(self, payload: bytes) -> str:
        return self.sign(payload).hex()

    def verify_hex(self, payload: bytes, signature: str) -> None:
        try:
            raw = bytes.fromhex(signature)
        except ValueError as exc:
            raise SignatureVerificationError("signature is not hexadecimal") from exc
        self.verify(payload, raw)


class SoftwareEd25519KeyProvider(KeyProvider):
    """Ordinary software Ed25519 provider for tests and fallback operation."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        *,
        key_id: str = "software-ed25519",
        provider_id: str = "software",
    ):
        self._private_key = private_key
        public = private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self._descriptor = KeyDescriptor(
            key_id=key_id,
            provider_id=provider_id,
            algorithm="Ed25519",
            claim_class=AttestationClaimClass.SOFTWARE,
            public_key=public.hex(),
            public_key_sha256=hashlib.sha256(public).hexdigest(),
            evidence_hashes=(),
            signing_occurs_inside_provider=False,
            private_material_exportable=True,
        )

    @classmethod
    def generate(
        cls,
        *,
        key_id: str = "software-ed25519",
        provider_id: str = "software",
    ) -> "SoftwareEd25519KeyProvider":
        return cls(
            Ed25519PrivateKey.generate(),
            key_id=key_id,
            provider_id=provider_id,
        )

    @classmethod
    def from_private_bytes(
        cls,
        private_key: bytes,
        *,
        key_id: str = "software-ed25519",
        provider_id: str = "software",
    ) -> "SoftwareEd25519KeyProvider":
        return cls(
            Ed25519PrivateKey.from_private_bytes(private_key),
            key_id=key_id,
            provider_id=provider_id,
        )

    @property
    def descriptor(self) -> KeyDescriptor:
        return self._descriptor

    def sign(self, payload: bytes) -> bytes:
        return self._private_key.sign(payload)

    def verify(self, payload: bytes, signature: bytes) -> None:
        try:
            self._private_key.public_key().verify(signature, payload)
        except InvalidSignature as exc:
            raise SignatureVerificationError("Ed25519 signature verification failed") from exc


class PublicEd25519Verifier(KeyProvider):
    """Verification-only key provider."""

    def __init__(
        self,
        public_key: Ed25519PublicKey | bytes,
        *,
        key_id: str,
        provider_id: str = "public-verifier",
        claimed_class: AttestationClaimClass = AttestationClaimClass.SOFTWARE,
        evidence_hashes: Iterable[str] = (),
        signing_occurs_inside_provider: bool = False,
        private_material_exportable: bool | None = None,
    ):
        if isinstance(public_key, bytes):
            public_key = Ed25519PublicKey.from_public_bytes(public_key)
        self._public_key = public_key
        raw = public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self._descriptor = KeyDescriptor(
            key_id=key_id,
            provider_id=provider_id,
            algorithm="Ed25519",
            claim_class=claimed_class,
            public_key=raw.hex(),
            public_key_sha256=hashlib.sha256(raw).hexdigest(),
            evidence_hashes=tuple(evidence_hashes),
            signing_occurs_inside_provider=signing_occurs_inside_provider,
            private_material_exportable=private_material_exportable,
        )

    @property
    def descriptor(self) -> KeyDescriptor:
        return self._descriptor

    def sign(self, payload: bytes) -> bytes:
        del payload
        raise UnsupportedKeyOperation("verification-only provider cannot sign")

    def verify(self, payload: bytes, signature: bytes) -> None:
        try:
            self._public_key.verify(signature, payload)
        except InvalidSignature as exc:
            raise SignatureVerificationError("Ed25519 signature verification failed") from exc


class CallbackKeyProvider(KeyProvider):
    """Adapter for an external TPM/HSM/broker implementation."""

    def __init__(
        self,
        descriptor: KeyDescriptor,
        *,
        sign: Callable[[bytes], bytes],
        verify: Callable[[bytes, bytes], bool | None],
    ):
        self._descriptor = descriptor
        self._sign = sign
        self._verify = verify

    @property
    def descriptor(self) -> KeyDescriptor:
        return self._descriptor

    def sign(self, payload: bytes) -> bytes:
        signature = self._sign(payload)
        if not isinstance(signature, bytes) or not signature:
            raise KeyProviderError("external provider returned an invalid signature")
        return signature

    def verify(self, payload: bytes, signature: bytes) -> None:
        try:
            result = self._verify(payload, signature)
        except SignatureVerificationError:
            raise
        except Exception as exc:
            raise SignatureVerificationError(
                "external provider verification failed"
            ) from exc
        if result is False:
            raise SignatureVerificationError("external provider rejected signature")

