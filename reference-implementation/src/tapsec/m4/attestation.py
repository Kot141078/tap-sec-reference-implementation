"""Signed node attestation bound to boot, witness, anchor, and custody evidence."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .boot_identity import BootIdentity, ContinuityBinding
from .key_provider import KeyDescriptor, KeyProvider, SignatureVerificationError
from .remote_protocol import canonical_json
from .tpm import TPMClaimDecision


class AttestationStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"


def _hash(value: str) -> str:
    value = value.lower()
    if len(value) != 64:
        raise ValueError("value must be a SHA-256 hex digest")
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("value must be hexadecimal") from exc
    return value


class NodeAttestationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    attestation_version: int = Field(default=1, ge=1, le=1)
    attestation_id: UUID = Field(default_factory=uuid4)
    lineage_id: str
    node_id: UUID
    boot_id: UUID
    machine_id_hash: str
    guest_disk_uuid: UUID
    anchor_document_hash: str
    local_witness_sequence: int = Field(ge=0)
    local_witness_root: str
    key_descriptor: KeyDescriptor
    evidence_hashes: tuple[str, ...] = ()
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    _hashes = field_validator(
        "machine_id_hash", "anchor_document_hash", "local_witness_root"
    )(_hash)
    _evidence = field_validator("evidence_hashes")(
        lambda values: tuple(_hash(value) for value in values)
    )

    def signing_bytes(self) -> bytes:
        return canonical_json(self.model_dump(mode="json"))

    def signed(self, provider: KeyProvider) -> "NodeAttestation":
        if provider.descriptor != self.key_descriptor:
            raise ValueError("attestation signer does not match key descriptor")
        return NodeAttestation(
            **self.model_dump(),
            attestation_signature=provider.sign_hex(self.signing_bytes()),
        )


class NodeAttestation(NodeAttestationPayload):
    attestation_signature: str

    def signing_bytes(self) -> bytes:
        return canonical_json(
            self.model_dump(mode="json", exclude={"attestation_signature"})
        )

    def document_hash(self) -> str:
        return hashlib.sha256(
            canonical_json(self.model_dump(mode="json"))
        ).hexdigest()


class AttestationVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    status: AttestationStatus
    accepted: bool
    reasons: tuple[str, ...]
    attestation_hash: str


def build_node_attestation(
    identity: BootIdentity,
    *,
    anchor_document_hash: str,
    local_witness_sequence: int,
    local_witness_root: str,
    provider: KeyProvider,
    custody_decision: TPMClaimDecision,
) -> NodeAttestation:
    """Build only when provider and probe evidence claim the exact same class."""

    descriptor = provider.descriptor
    if descriptor.claim_class is not custody_decision.claim_class:
        raise ValueError(
            "provider claim exceeds or differs from classified custody evidence"
        )
    evidence = tuple(
        sorted(set(descriptor.evidence_hashes))
    )
    if descriptor.claim_class.value != "SOFTWARE" and not evidence:
        raise ValueError("non-software attestation requires evidence hashes")
    return NodeAttestationPayload(
        lineage_id=identity.lineage_id,
        node_id=identity.node_id,
        boot_id=identity.boot_id,
        machine_id_hash=identity.machine_id_hash,
        guest_disk_uuid=identity.guest_disk_uuid,
        anchor_document_hash=anchor_document_hash,
        local_witness_sequence=local_witness_sequence,
        local_witness_root=local_witness_root,
        key_descriptor=descriptor,
        evidence_hashes=evidence,
    ).signed(provider)


def verify_node_attestation(
    attestation: NodeAttestation,
    *,
    verifier: KeyProvider,
    continuity_binding: ContinuityBinding,
    custody_decision: TPMClaimDecision,
) -> AttestationVerdict:
    reasons: list[str] = []
    try:
        verifier.verify_hex(
            attestation.signing_bytes(), attestation.attestation_signature
        )
    except SignatureVerificationError:
        reasons.append("ATTESTATION_SIGNATURE_INVALID")
    if attestation.lineage_id != continuity_binding.lineage_id:
        reasons.append("LINEAGE_BINDING_MISMATCH")
    if attestation.node_id != continuity_binding.node_id:
        reasons.append("NODE_BINDING_MISMATCH")
    if attestation.machine_id_hash != continuity_binding.machine_id_hash:
        reasons.append("MACHINE_BINDING_MISMATCH")
    if attestation.guest_disk_uuid != continuity_binding.guest_disk_uuid:
        reasons.append("DISK_BINDING_MISMATCH")
    if attestation.anchor_document_hash != continuity_binding.anchor_document_hash:
        reasons.append("ANCHOR_DOCUMENT_MISMATCH")
    if attestation.key_descriptor.claim_class is not custody_decision.claim_class:
        reasons.append("HARDWARE_CLAIM_EXCEEDS_OR_DIFFERS_FROM_EVIDENCE")
    if (
        attestation.key_descriptor.claim_class.value != "SOFTWARE"
        and not attestation.evidence_hashes
    ):
        reasons.append("NON_SOFTWARE_CLAIM_HAS_NO_EVIDENCE")
    if reasons:
        return AttestationVerdict(
            status=AttestationStatus.FAIL,
            accepted=False,
            reasons=tuple(reasons),
            attestation_hash=attestation.document_hash(),
        )
    return AttestationVerdict(
        status=AttestationStatus.PASS,
        accepted=True,
        reasons=("ATTESTATION_SIGNATURE_AND_BINDINGS_VALID",),
        attestation_hash=attestation.document_hash(),
    )

