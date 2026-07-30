from uuid import uuid4

from tapsec.m4.attestation import (
    AttestationStatus,
    build_node_attestation,
    verify_node_attestation,
)
from tapsec.m4.boot_identity import BootIdentity, ContinuityBinding
from tapsec.m4.evidence import (
    FailureDomainEvidence,
    RemoteFailureDomainClaim,
    Verdict,
    classify_remote_failure_domain,
)
from tapsec.m4.fixtures import (
    DestructiveScope,
    FixtureDefinition,
    classify_fixture,
)
from tapsec.m4.key_provider import AttestationClaimClass, SoftwareEd25519KeyProvider
from tapsec.m4.tpm import (
    TPMClassificationStatus,
    TPMClaimDecision,
    TPMDeviceClass,
    TPMEvidence,
    classify_tpm_evidence,
)


LINEAGE = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


def test_vtpm_never_upgrades_to_physical_hardware_root():
    decision = classify_tpm_evidence(
        TPMEvidence(
            device_class=TPMDeviceClass.VTPM_EMULATED,
            device_inventory=("guest:/dev/tpmrm0",),
            tcti_inventory=("device",),
            evidence_hashes=("1" * 64,),
        )
    )
    assert decision.claim_class is AttestationClaimClass.VTPM_EMULATED
    assert (
        decision.status
        is TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT
    )
    assert not decision.physical_hardware_root_demonstrated


def test_physical_nonexportable_claim_requires_full_direct_evidence():
    decision = classify_tpm_evidence(
        TPMEvidence(
            device_class=TPMDeviceClass.PHYSICAL_TPM,
            device_inventory=("redacted-device",),
            tcti_inventory=("device",),
            public_area="redacted-public-area",
            object_name="redacted-object-name",
            key_attributes=frozenset(
                {"fixedTPM", "fixedParent", "sensitiveDataOrigin", "sign"}
            ),
            sign_verify_success=True,
            signing_occurs_inside_device=True,
            export_attempted=True,
            export_denied=True,
            evidence_hashes=("2" * 64,),
        )
    )
    assert decision.claim_class is AttestationClaimClass.TPM_NON_EXPORTABLE_SIGNING
    assert decision.status is TPMClassificationStatus.PASS
    assert decision.physical_hardware_root_demonstrated


def test_signed_software_attestation_binds_genesis_identity():
    provider = SoftwareEd25519KeyProvider.generate(key_id="katy-attest")
    identity = BootIdentity(
        lineage_id=LINEAGE,
        node_id=uuid4(),
        machine_id_hash="3" * 64,
        boot_id=uuid4(),
        guest_disk_uuid=uuid4(),
    )
    binding = ContinuityBinding.from_genesis(
        identity,
        genesis_witness_root="4" * 64,
        anchor_document_hash="5" * 64,
    )
    custody = TPMClaimDecision(
        claim_class=AttestationClaimClass.SOFTWARE,
        status=TPMClassificationStatus.BLOCKED_NO_PHYSICAL_HARDWARE_ROOT,
        physical_hardware_root_demonstrated=False,
        reasons=("NO_USABLE_PHYSICAL_HARDWARE_ROOT",),
    )
    attestation = build_node_attestation(
        identity,
        anchor_document_hash="5" * 64,
        local_witness_sequence=0,
        local_witness_root="4" * 64,
        provider=provider,
        custody_decision=custody,
    )
    verdict = verify_node_attestation(
        attestation,
        verifier=provider,
        continuity_binding=binding,
        custody_decision=custody,
    )
    assert verdict.status is AttestationStatus.PASS
    assert verdict.accepted


def test_failure_domain_and_fixture_blockers_are_not_pass():
    unresolved = classify_remote_failure_domain(FailureDomainEvidence())
    assert unresolved.verdict is Verdict.BLOCKED
    same_host = classify_remote_failure_domain(
        FailureDomainEvidence(
            client_physical_domain_hash="a" * 64,
            witness_physical_domain_hash="a" * 64,
        )
    )
    assert same_host.claim is RemoteFailureDomainClaim.REMOTE_WITNESS_SAME_PHYSICAL_HOST

    fixture = FixtureDefinition(
        id="M4-FX-20",
        category="remote",
        name="remote outage",
        required=True,
        destructive=True,
        action="stop remote witness",
        expected="critical commit held",
    )
    result = classify_fixture(
        fixture,
        executed=False,
        destructive_scope=DestructiveScope.LIYA_PHYSICAL_HOST,
    )
    assert result.verdict is Verdict.BLOCKED
    assert not result.executed

