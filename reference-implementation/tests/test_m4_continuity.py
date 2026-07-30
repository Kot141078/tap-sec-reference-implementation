from tapsec.m4.continuity import ContinuityEvidence, classify_continuity, service_uptime_is_not_continuity
from tapsec.m4.launch_lease import LaunchLeaseAuthority


def all_true(**overrides):
    values = dict(
        lineage_match=True,
        node_id_match=True,
        machine_id_match=True,
        disk_uuid_match=True,
        anchor_hash_match=True,
        service_keys_match=True,
        local_witness_current=True,
        remote_witness_current=True,
        coordinator_journal_current=True,
        launch_lease_valid=True,
    )
    values.update(overrides)
    return ContinuityEvidence(**values)


def test_continuity_resume_requires_all_bindings():
    assert classify_continuity(all_true()) == "RESUME"
    assert classify_continuity(all_true(remote_witness_current=False)) == "CONTINUITY_REVIEW"
    assert classify_continuity(all_true(competing_active_lease=True)) == "SPLIT_BRAIN_HOLD"
    assert classify_continuity(all_true(new_node_id=True)) == "FORK_SEPARATE_LINEAGE"
    assert classify_continuity(all_true(older_local_state=True)) == "ROLLBACK_CONTINUITY_UNRESOLVED"
    assert classify_continuity(all_true(copied_style_only=True)) == "REPLAY"
    assert service_uptime_is_not_continuity() is True


def test_launch_lease_signature_and_split_brain():
    authority = LaunchLeaseAuthority()
    lease = authority.issue(
        run_id="run",
        node_id="node",
        parent_disk_hash="0" * 64,
        overlay_hash="1" * 64,
        overlay_chain_hash="2" * 64,
        instance_uuid="uuid-1",
        prior_witness_root="w",
        prior_coordinator_root="c",
    )
    assert authority.validate(lease)
    assert authority.activate(lease) == "RESUME_CANDIDATE"
    other = authority.issue(
        run_id="run",
        node_id="node",
        parent_disk_hash="0" * 64,
        overlay_hash="3" * 64,
        overlay_chain_hash="4" * 64,
        instance_uuid="uuid-2",
        prior_witness_root="w",
        prior_coordinator_root="c",
    )
    assert authority.activate(other) == "SPLIT_BRAIN_HOLD"
