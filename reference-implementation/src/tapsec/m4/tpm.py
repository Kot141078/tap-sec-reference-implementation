"""TPM evidence model and conservative custody classification."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from .key_provider import AttestationClaimClass


class TPMDeviceClass(StrEnum):
    NONE = "NONE"
    SOFTWARE_ONLY = "SOFTWARE_ONLY"
    VTPM_EMULATED = "VTPM_EMULATED"
    PHYSICAL_TPM = "PHYSICAL_TPM"
    PHYSICAL_HSM = "PHYSICAL_HSM"


class TPMClassificationStatus(StrEnum):
    PASS = "PASS"
    BLOCKED_NO_PHYSICAL_HARDWARE_ROOT = "BLOCKED_NO_PHYSICAL_HARDWARE_ROOT"
    FAIL_EVIDENCE_INCONSISTENT = "FAIL_EVIDENCE_INCONSISTENT"


class TPMEvidence(BaseModel):
    """Evidence-safe facts from a TPM/HSM probe."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    device_class: TPMDeviceClass = TPMDeviceClass.NONE
    device_inventory: tuple[str, ...] = ()
    tcti_inventory: tuple[str, ...] = ()
    manufacturer: str | None = None
    firmware_version: str | None = None
    supported_algorithms: tuple[str, ...] = ()
    supported_commands: tuple[str, ...] = ()
    public_area: str | None = None
    object_name: str | None = None
    key_attributes: frozenset[str] = frozenset()
    sign_verify_success: bool = False
    signing_occurs_inside_device: bool = False
    export_attempted: bool = False
    export_denied: bool = False
    sealed_credential_used: bool = False
    sealed_round_trip_success: bool = False
    wrong_context_unseal_denied: bool = False
    pcr_policy_used: bool = False
    pcr_policy_negative_test_passed: bool = False
    private_material_present_in_evidence: bool = False
    evidence_hashes: tuple[str, ...] = ()

    @field_validator("evidence_hashes")
    @classmethod
    def _hashes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for value in values:
            item = value.lower()
            if len(item) != 64:
                raise ValueError("TPM evidence hashes must be SHA-256 hex digests")
            try:
                bytes.fromhex(item)
            except ValueError as exc:
                raise ValueError("TPM evidence hashes must be hexadecimal") from exc
            normalized.append(item)
        if len(normalized) != len(set(normalized)):
            raise ValueError("TPM evidence hashes must be unique")
        return tuple(normalized)

    @model_validator(mode="after")
    def _no_secret_or_impossible_flags(self) -> "TPMEvidence":
        if self.private_material_present_in_evidence:
            raise ValueError("private material must never be included in TPM evidence")
        if self.export_denied and not self.export_attempted:
            raise ValueError("export_denied requires a recorded export attempt")
        if self.pcr_policy_negative_test_passed and not self.pcr_policy_used:
            raise ValueError("PCR negative result requires a PCR policy")
        if self.sealed_round_trip_success and not self.sealed_credential_used:
            raise ValueError("sealed round trip requires a sealed credential")
        return self


class TPMClaimDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    claim_class: AttestationClaimClass
    status: TPMClassificationStatus
    physical_hardware_root_demonstrated: bool
    reasons: tuple[str, ...]
    missing_evidence: tuple[str, ...] = ()


_NON_EXPORTABLE_ATTRIBUTES = frozenset(
    {"fixedTPM", "fixedParent", "sensitiveDataOrigin", "sign"}
)


def classify_tpm_evidence(evidence: TPMEvidence) -> TPMClaimDecision:
    """Return the highest claim actually demonstrated by ``evidence``."""

    if evidence.device_class in {
        TPMDeviceClass.PHYSICAL_TPM,
        TPMDeviceClass.PHYSICAL_HSM,
    }:
        missing: list[str] = []
        if not evidence.public_area:
            missing.append("key_public_area")
        if not evidence.object_name:
            missing.append("object_name")
        if not _NON_EXPORTABLE_ATTRIBUTES.issubset(evidence.key_attributes):
            missing.append("fixed_non_exportable_signing_attributes")
        if not evidence.sign_verify_success:
            missing.append("successful_sign_verify")
        if not evidence.signing_occurs_inside_device:
            missing.append("signing_inside_physical_device")
        if not evidence.export_attempted or not evidence.export_denied:
            missing.append("failed_export_or_migration_attempt")
        if not evidence.evidence_hashes:
            missing.append("evidence_hashes")
        if not missing:
            return TPMClaimDecision(
                claim_class=AttestationClaimClass.TPM_NON_EXPORTABLE_SIGNING,
                status=TPMClassificationStatus.PASS,
                physical_hardware_root_demonstrated=True,
                reasons=("PHYSICAL_NON_EXPORTABLE_SIGNING_DEMONSTRATED",),
            )

        sealed_missing = _sealed_missing(evidence)
        if not sealed_missing:
            return TPMClaimDecision(
                claim_class=AttestationClaimClass.TPM_SEALED_CREDENTIAL,
                status=TPMClassificationStatus.PASS,
                physical_hardware_root_demonstrated=True,
                reasons=(
                    "PHYSICAL_TPM_SEALING_DEMONSTRATED",
                    "NON_EXPORTABLE_SIGNING_NOT_DEMONSTRATED",
                ),
                missing_evidence=tuple(missing),
            )
        return TPMClaimDecision(
            claim_class=AttestationClaimClass.SOFTWARE,
            status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
            physical_hardware_root_demonstrated=False,
            reasons=("PHYSICAL_DEVICE_PRESENT_BUT_CUSTODY_CLAIM_INCOMPLETE",),
            missing_evidence=tuple(sorted(set(missing + sealed_missing))),
        )

    if evidence.device_class is TPMDeviceClass.VTPM_EMULATED:
        missing = []
        if not evidence.device_inventory:
            missing.append("device_inventory")
        if not evidence.tcti_inventory:
            missing.append("tcti_inventory")
        if not evidence.evidence_hashes:
            missing.append("evidence_hashes")
        if missing:
            return TPMClaimDecision(
                claim_class=AttestationClaimClass.SOFTWARE,
                status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
                physical_hardware_root_demonstrated=False,
                reasons=("VTPM_INVENTORY_INCOMPLETE",),
                missing_evidence=tuple(missing),
            )
        return TPMClaimDecision(
            claim_class=AttestationClaimClass.VTPM_EMULATED,
            status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
            physical_hardware_root_demonstrated=False,
            reasons=(
                "VTPM_PROTOCOL_PATH_DEMONSTRATED",
                "VTPM_IS_NOT_A_PHYSICAL_HARDWARE_ROOT",
            ),
        )

    if evidence.sealed_credential_used:
        missing = _sealed_missing(evidence)
        if not missing:
            return TPMClaimDecision(
                claim_class=AttestationClaimClass.TPM_SEALED_CREDENTIAL,
                status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
                physical_hardware_root_demonstrated=False,
                reasons=(
                    "SEALED_CREDENTIAL_PROTOCOL_DEMONSTRATED",
                    "PHYSICAL_FAILURE_DOMAIN_NOT_DEMONSTRATED",
                ),
            )

    return TPMClaimDecision(
        claim_class=AttestationClaimClass.SOFTWARE,
        status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
        physical_hardware_root_demonstrated=False,
        reasons=("NO_USABLE_PHYSICAL_HARDWARE_ROOT",),
    )


def _sealed_missing(evidence: TPMEvidence) -> list[str]:
    missing: list[str] = []
    if not evidence.sealed_credential_used:
        missing.append("sealed_credential")
    if not evidence.sealed_round_trip_success:
        missing.append("successful_seal_unseal")
    if not evidence.wrong_context_unseal_denied:
        missing.append("wrong_context_negative_test")
    if evidence.pcr_policy_used and not evidence.pcr_policy_negative_test_passed:
        missing.append("pcr_policy_negative_test")
    if not evidence.evidence_hashes:
        missing.append("evidence_hashes")
    return missing


classify_key_custody = classify_tpm_evidence
