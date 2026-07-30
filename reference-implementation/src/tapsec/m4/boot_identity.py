"""Boot identity and continuity binding for a new Katy lineage."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from pathlib import Path
from typing import Iterable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator, model_validator


class ContinuityOutcome(StrEnum):
    NEW_LINEAGE_GENESIS = "NEW_LINEAGE_GENESIS"
    RESUME = "RESUME"
    ROLLBACK = "ROLLBACK"
    FORK = "FORK"
    REPLAY = "REPLAY"
    ARCHIVE = "ARCHIVE"
    RE_ANCHORED_CONTINUITY = "RE_ANCHORED_CONTINUITY"
    CONTINUITY_REVIEW = "CONTINUITY_REVIEW"
    CONTINUITY_UNRESOLVED = "CONTINUITY_UNRESOLVED"


def _validate_lineage(value: str) -> str:
    prefix = "urn:uuid:"
    if not value.startswith(prefix):
        raise ValueError("lineage_id must be a urn:uuid")
    parsed = UUID(value.removeprefix(prefix))
    canonical = prefix + str(parsed)
    if value.lower() != canonical:
        raise ValueError("lineage_id must use canonical lowercase urn:uuid form")
    return canonical


def _validate_sha256(value: str) -> str:
    normalized = value.lower()
    if len(normalized) != 64:
        raise ValueError("value must be a SHA-256 hex digest")
    try:
        bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError("value must be hexadecimal") from exc
    return normalized


class BootIdentity(BaseModel):
    """Observed immutable/stable and per-boot identity components."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    lineage_id: str
    node_id: UUID
    machine_id_hash: str
    boot_id: UUID
    guest_disk_uuid: UUID

    _lineage = field_validator("lineage_id")(_validate_lineage)
    _machine_hash = field_validator("machine_id_hash")(_validate_sha256)

    @classmethod
    def from_local_files(
        cls,
        *,
        lineage_id: str,
        node_id: UUID | str,
        guest_disk_uuid: UUID | str,
        machine_id_path: Path = Path("/etc/machine-id"),
        boot_id_path: Path = Path("/proc/sys/kernel/random/boot_id"),
    ) -> "BootIdentity":
        """Build an observation from explicit paths without retaining machine-id."""

        machine_id = machine_id_path.read_text(encoding="ascii").strip()
        if not machine_id:
            raise ValueError("machine-id is empty")
        boot_id = boot_id_path.read_text(encoding="ascii").strip()
        digest = hashlib.sha256(
            b"tapsec-m4-machine-id\0" + machine_id.encode("ascii")
        ).hexdigest()
        return cls(
            lineage_id=lineage_id,
            node_id=node_id,
            machine_id_hash=digest,
            boot_id=boot_id,
            guest_disk_uuid=guest_disk_uuid,
        )


class ContinuityBinding(BaseModel):
    """Genesis binding committed in local witness sequence zero."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    lineage_id: str
    node_id: UUID
    machine_id_hash: str
    first_boot_id: UUID
    guest_disk_uuid: UUID
    genesis_witness_root: str
    anchor_document_hash: str

    _lineage = field_validator("lineage_id")(_validate_lineage)
    _hashes = field_validator(
        "machine_id_hash", "genesis_witness_root", "anchor_document_hash"
    )(_validate_sha256)

    @classmethod
    def from_genesis(
        cls,
        identity: BootIdentity,
        *,
        genesis_witness_root: str,
        anchor_document_hash: str,
    ) -> "ContinuityBinding":
        return cls(
            lineage_id=identity.lineage_id,
            node_id=identity.node_id,
            machine_id_hash=identity.machine_id_hash,
            first_boot_id=identity.boot_id,
            guest_disk_uuid=identity.guest_disk_uuid,
            genesis_witness_root=genesis_witness_root,
            anchor_document_hash=anchor_document_hash,
        )


class ContinuityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    outcome: ContinuityOutcome
    service_available: bool
    continuity_established: bool
    append_allowed: bool
    critical_commit_allowed: bool
    reasons: tuple[str, ...] = ()
    anomalies: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _fail_closed(self) -> "ContinuityDecision":
        if not self.continuity_established and (
            self.append_allowed or self.critical_commit_allowed
        ):
            raise ValueError("unresolved continuity cannot permit append or critical commit")
        if self.critical_commit_allowed and not self.append_allowed:
            raise ValueError("critical commit requires append permission")
        return self


def assess_continuity(
    binding: ContinuityBinding | None,
    observed: BootIdentity,
    *,
    local_witness_sequence: int,
    remote_witness_sequence: int | None,
    remote_required: bool = True,
    original_node_active: bool = False,
    retained_remote_receipt_valid: bool = True,
    witness_chain_valid: bool = True,
    familiar_replay_detected: bool = False,
) -> ContinuityDecision:
    """Classify an observed boot without equating availability with continuity."""

    if local_witness_sequence < 0:
        raise ValueError("local_witness_sequence cannot be negative")
    if remote_witness_sequence is not None and remote_witness_sequence < 0:
        raise ValueError("remote_witness_sequence cannot be negative")

    anomalies: list[str] = []

    if binding is None:
        return ContinuityDecision(
            outcome=ContinuityOutcome.NEW_LINEAGE_GENESIS,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("GENESIS_BINDING_NOT_COMMITTED",),
        )

    if observed.lineage_id != binding.lineage_id:
        anomalies.append("LINEAGE_ID_MISMATCH")
    if observed.node_id != binding.node_id:
        anomalies.append("NODE_ID_MISMATCH")
    if observed.machine_id_hash != binding.machine_id_hash:
        anomalies.append("MACHINE_ID_HASH_MISMATCH")
    if observed.guest_disk_uuid != binding.guest_disk_uuid:
        anomalies.append("GUEST_DISK_UUID_MISMATCH")
    if original_node_active:
        anomalies.append("ORIGINAL_NODE_STILL_ACTIVE")
    if not witness_chain_valid:
        anomalies.append("LOCAL_WITNESS_CHAIN_INVALID")
    if not retained_remote_receipt_valid:
        anomalies.append("RETAINED_REMOTE_RECEIPT_INVALID")
    if familiar_replay_detected:
        anomalies.append("FAMILIAR_REPLAY_WITHOUT_WITNESS_RELATION")

    clone_markers = {
        "NODE_ID_MISMATCH",
        "MACHINE_ID_HASH_MISMATCH",
        "GUEST_DISK_UUID_MISMATCH",
        "ORIGINAL_NODE_STILL_ACTIVE",
    }
    if set(anomalies) & clone_markers:
        outcome = (
            ContinuityOutcome.FORK
            if "ORIGINAL_NODE_STILL_ACTIVE" in anomalies
            else ContinuityOutcome.CONTINUITY_REVIEW
        )
        return ContinuityDecision(
            outcome=outcome,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("CLONE_OR_MACHINE_BINDING_CHANGE_REQUIRES_REVIEW",),
            anomalies=tuple(anomalies),
        )

    if "LINEAGE_ID_MISMATCH" in anomalies:
        return ContinuityDecision(
            outcome=ContinuityOutcome.FORK,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("LINEAGE_BINDING_MISMATCH",),
            anomalies=tuple(anomalies),
        )

    if familiar_replay_detected:
        return ContinuityDecision(
            outcome=ContinuityOutcome.REPLAY,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("STYLE_OR_RESPONSE_FAMILIARITY_IS_NOT_CONTINUITY",),
            anomalies=tuple(anomalies),
        )

    if not witness_chain_valid or not retained_remote_receipt_valid:
        return ContinuityDecision(
            outcome=ContinuityOutcome.CONTINUITY_UNRESOLVED,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("WITNESS_OR_RECEIPT_INTEGRITY_UNRESOLVED",),
            anomalies=tuple(anomalies),
        )

    if (
        remote_witness_sequence is not None
        and local_witness_sequence < remote_witness_sequence
    ):
        return ContinuityDecision(
            outcome=ContinuityOutcome.ROLLBACK,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("ROLLBACK_DETECTED_LOCAL_BEHIND_REMOTE",),
            anomalies=("LOCAL_SEQUENCE_BEHIND_REMOTE",),
        )

    if (
        remote_witness_sequence is not None
        and local_witness_sequence > remote_witness_sequence
    ):
        return ContinuityDecision(
            outcome=ContinuityOutcome.CONTINUITY_UNRESOLVED,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("REMOTE_WITNESS_BEHIND_RETAINED_LOCAL_STATE",),
            anomalies=("REMOTE_SEQUENCE_BEHIND_LOCAL",),
        )

    if remote_required and remote_witness_sequence is None:
        return ContinuityDecision(
            outcome=ContinuityOutcome.CONTINUITY_UNRESOLVED,
            service_available=True,
            continuity_established=False,
            append_allowed=False,
            critical_commit_allowed=False,
            reasons=("REQUIRED_REMOTE_WITNESS_UNAVAILABLE",),
        )

    return ContinuityDecision(
        outcome=ContinuityOutcome.RESUME,
        service_available=True,
        continuity_established=True,
        append_allowed=True,
        critical_commit_allowed=True,
        reasons=("IDENTITY_AND_WITNESS_BINDINGS_CONSISTENT",),
        anomalies=tuple(anomalies),
    )


def duplicate_identity_components(
    identities: Iterable[BootIdentity],
) -> dict[UUID, tuple[BootIdentity, ...]]:
    """Return concurrently repeated node IDs for split-brain review."""

    groups: dict[UUID, list[BootIdentity]] = {}
    for identity in identities:
        groups.setdefault(identity.node_id, []).append(identity)
    return {
        node_id: tuple(items)
        for node_id, items in groups.items()
        if len(items) > 1
    }

