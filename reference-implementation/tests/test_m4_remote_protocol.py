from datetime import datetime, timezone
from uuid import uuid4

import pytest

from tapsec.m4.key_provider import SoftwareEd25519KeyProvider
from tapsec.m4.remote_client import (
    InProcessRemoteTransport,
    RemoteHealthState,
    RemoteWitnessClient,
)
from tapsec.m4.remote_protocol import (
    PriorReceiptMismatch,
    RemoteAppendPayload,
    RemoteChainInvalid,
    RequestIdConflict,
    SequenceRegression,
    SequenceRootConflict,
)
from tapsec.m4.remote_server import RemoteWitnessServer, RemoteWitnessStore


LINEAGE = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


@pytest.fixture
def remote_stack():
    client_key = SoftwareEd25519KeyProvider.generate(key_id="katy-client")
    remote_key = SoftwareEd25519KeyProvider.generate(key_id="remote-witness")
    node_id = uuid4()
    server = RemoteWitnessServer(
        lineage_id=LINEAGE,
        node_id=node_id,
        pinned_client_certificate_fingerprint="1" * 64,
        client_verifier=client_key,
        remote_signer=remote_key,
        remote_host_identity_hash="2" * 64,
    )
    transport = InProcessRemoteTransport(
        server,
        client_certificate_fingerprint="1" * 64,
        server_certificate_fingerprint="3" * 64,
    )
    client = RemoteWitnessClient(
        lineage_id=LINEAGE,
        node_id=node_id,
        boot_id=uuid4(),
        anchor_document_hash="4" * 64,
        signer=client_key,
        remote_verifier=remote_key,
        transport=transport,
        pinned_server_certificate_fingerprint="3" * 64,
    )
    return client, transport, server, client_key


def test_exact_authenticated_retry_is_idempotent(remote_stack):
    client, _, server, _ = remote_stack
    request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    first = client.append(request)
    second = client.append(request)
    assert first == second
    assert len(server.store.records) == 1


def test_lost_response_is_recovered_by_lookup_without_duplicate(remote_stack):
    client, transport, server, _ = remote_stack
    request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    transport.drop_next_response_after_append = True
    receipt = client.append_with_recovery(request)
    assert receipt.request_id == request.request_id
    assert len(server.store.records) == 1


def test_store_startup_verifier_normalizes_serialized_node_id(remote_stack):
    client, _, server, _ = remote_stack
    request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    client.append(request)
    server.store.verify_chain(
        client_verifier=server.client_verifier,
        remote_verifier=server.remote_signer,
        expected_lineage_id=server.lineage_id,
        expected_node_id=str(server.node_id),
        expected_client_certificate_fingerprint=(
            server.pinned_client_certificate_fingerprint
        ),
        expected_remote_host_identity_hash=server.remote_host_identity_hash,
    )


def test_read_only_store_loads_without_metadata_write_and_rejects_append(
    remote_stack, tmp_path
):
    client, _, server, _ = remote_stack
    request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    client.append(request)
    store_path = tmp_path / "remote-store"
    writable = RemoteWitnessStore(store_path)
    writable.append(server.store.records[0])
    store_path.chmod(0o500)
    read_only = RemoteWitnessStore(store_path, read_only=True)
    assert len(read_only.records) == 1
    with pytest.raises(RemoteChainInvalid, match="read-only"):
        read_only.append(server.store.records[0])


def test_modified_request_id_replay_is_rejected_and_witnessed(remote_stack):
    client, _, server, client_key = remote_stack
    request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    client.append(request)
    modified = RemoteAppendPayload(
        **request.model_dump(
            exclude={"client_signature", "local_witness_root"}
        ),
        local_witness_root="b" * 64,
    ).signed(client_key)
    with pytest.raises(RequestIdConflict):
        client.append(modified)
    assert server.store.security_events[-1].event_type == "REQUEST_ID_CONFLICT"


def test_sequence_regression_and_same_sequence_root_conflict_fail_closed(remote_stack):
    client, _, server, client_key = remote_stack
    first_request = client.build_request(
        local_witness_sequence=1,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    receipt = client.append(first_request)

    conflict = client.build_request(
        local_witness_sequence=1,
        local_witness_root="b" * 64,
        prior_remote_receipt=receipt,
    )
    with pytest.raises(SequenceRootConflict):
        client.append(conflict)

    regression = client.build_request(
        local_witness_sequence=0,
        local_witness_root="c" * 64,
        prior_remote_receipt=receipt,
    )
    with pytest.raises(SequenceRegression):
        client.append(regression)
    assert len(server.store.records) == 1
    assert len(server.store.security_events) == 2


def test_prior_receipt_mismatch_and_local_rollback_health(remote_stack):
    client, _, _, _ = remote_stack
    request = client.build_request(
        local_witness_sequence=2,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    receipt = client.append(request)
    wrong_prior = client.build_request(
        local_witness_sequence=3,
        local_witness_root="b" * 64,
        prior_remote_receipt=None,
    )
    with pytest.raises(PriorReceiptMismatch):
        client.append(wrong_prior)
    health = client.health(retained_receipt=receipt, local_witness_sequence=1)
    assert health.state is RemoteHealthState.LOCAL_BEHIND_REMOTE
    assert not health.critical_commit_allowed


def test_health_requires_retained_receipt_membership_after_remote_regrowth(
    remote_stack, monkeypatch
):
    client, transport, _, _ = remote_stack
    first_request = client.build_request(
        local_witness_sequence=0,
        local_witness_root="a" * 64,
        prior_remote_receipt=None,
    )
    retained = client.append(first_request)
    second_request = client.build_request(
        local_witness_sequence=1,
        local_witness_root="b" * 64,
        prior_remote_receipt=retained,
    )
    client.append(second_request)

    # A remote store that was rolled back and then regrown on another valid
    # internal chain can have a later sequence without containing the locally
    # retained receipt. Sequence comparison alone must never call this healthy.
    monkeypatch.setattr(transport, "lookup", lambda _request_id: None)
    health = client.health(retained_receipt=retained, local_witness_sequence=1)
    assert health.state is RemoteHealthState.REMOTE_ROLLBACK_OR_CONFLICT
    assert health.reasons == ("RETAINED_RECEIPT_NOT_IN_REMOTE_CHAIN",)
    assert not health.append_allowed
    assert not health.critical_commit_allowed
