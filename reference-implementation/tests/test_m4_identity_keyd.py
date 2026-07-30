from uuid import uuid4

import pytest

from tapsec.m4.boot_identity import (
    BootIdentity,
    ContinuityBinding,
    ContinuityOutcome,
    assess_continuity,
)
from tapsec.m4.key_provider import (
    AttestationClaimClass,
    KeyCustodyMechanism,
    SoftwareEd25519KeyProvider,
    claim_for_mechanism,
)
from tapsec.m4.keyd import (
    KeydClientPolicy,
    KeydOperation,
    KeydPeerBindingError,
    KeydRequestPayload,
    LocalKeyBroker,
    PeerCredentials,
    verify_brokered_digest_signature,
)


LINEAGE = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


def _identity() -> BootIdentity:
    return BootIdentity(
        lineage_id=LINEAGE,
        node_id=uuid4(),
        machine_id_hash="1" * 64,
        boot_id=uuid4(),
        guest_disk_uuid=uuid4(),
    )


def test_clone_and_rollback_cannot_silently_resume():
    original = _identity()
    binding = ContinuityBinding.from_genesis(
        original,
        genesis_witness_root="2" * 64,
        anchor_document_hash="3" * 64,
    )
    clone = original.model_copy(update={"guest_disk_uuid": uuid4(), "boot_id": uuid4()})
    clone_decision = assess_continuity(
        binding,
        clone,
        local_witness_sequence=5,
        remote_witness_sequence=5,
    )
    assert clone_decision.outcome is ContinuityOutcome.CONTINUITY_REVIEW
    assert not clone_decision.append_allowed

    reboot = original.model_copy(update={"boot_id": uuid4()})
    rollback = assess_continuity(
        binding,
        reboot,
        local_witness_sequence=4,
        remote_witness_sequence=5,
    )
    assert rollback.outcome is ContinuityOutcome.ROLLBACK
    assert not rollback.critical_commit_allowed


def test_software_key_mechanism_maps_only_to_software_wire_claim():
    assert (
        claim_for_mechanism(KeyCustodyMechanism.SOFTWARE_KEY)
        is AttestationClaimClass.SOFTWARE
    )
    provider = SoftwareEd25519KeyProvider.generate()
    assert provider.descriptor.claim_class is AttestationClaimClass.SOFTWARE
    assert provider.descriptor.private_material_exportable is True


def test_keyd_binds_valid_authentication_to_kernel_peer_uid_gid():
    provider = SoftwareEd25519KeyProvider.generate(key_id="katy-sign")
    client_key = b"c" * 32
    broker_key = b"b" * 32
    policy = KeydClientPolicy(
        client_id="katy-witness",
        allowed_uids=frozenset({42001}),
        allowed_gids=frozenset({42001}),
        allowed_key_ids=frozenset({"katy-sign"}),
    )
    broker = LocalKeyBroker(
        providers={"katy-sign": provider},
        policies={"katy-witness": policy},
        client_authentication_keys={"katy-witness": client_key},
        broker_authentication_key=broker_key,
    )
    request = KeydRequestPayload(
        client_id="katy-witness",
        key_id="katy-sign",
        operation=KeydOperation.SIGN_DIGEST,
        sequence=1,
        payload_sha256="a" * 64,
    ).authenticated(client_key)
    with pytest.raises(KeydPeerBindingError):
        broker.handle(
            request,
            PeerCredentials(uid=42002, gid=42002, pid=10),
        )
    response = broker.handle(
        request,
        PeerCredentials(uid=42001, gid=42001, pid=11),
    )
    retry = broker.handle(
        request,
        PeerCredentials(uid=42001, gid=42001, pid=11),
    )
    assert retry == response
    response.verify_authentication(broker_key)
    assert response.signature is not None
    verify_brokered_digest_signature(
        provider,
        payload_sha256="a" * 64,
        signature=response.signature,
    )

