"""M4 continuity, fork, rollback and replay adjudication."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContinuityEvidence:
    lineage_match: bool
    node_id_match: bool
    machine_id_match: bool
    disk_uuid_match: bool
    anchor_hash_match: bool
    service_keys_match: bool
    local_witness_current: bool
    remote_witness_current: bool
    coordinator_journal_current: bool
    launch_lease_valid: bool
    competing_active_lease: bool = False
    new_node_id: bool = False
    copied_style_only: bool = False
    older_local_state: bool = False


def classify_continuity(evidence: ContinuityEvidence) -> str:
    if evidence.copied_style_only:
        return "REPLAY"
    if evidence.competing_active_lease:
        return "SPLIT_BRAIN_HOLD"
    if evidence.new_node_id:
        return "FORK_SEPARATE_LINEAGE"
    if evidence.older_local_state:
        return "ROLLBACK_CONTINUITY_UNRESOLVED"
    if not evidence.launch_lease_valid:
        return "CONTINUITY_REVIEW"
    checks = (
        evidence.lineage_match,
        evidence.node_id_match,
        evidence.machine_id_match,
        evidence.disk_uuid_match,
        evidence.anchor_hash_match,
        evidence.service_keys_match,
        evidence.local_witness_current,
        evidence.remote_witness_current,
        evidence.coordinator_journal_current,
    )
    return "RESUME" if all(checks) else "CONTINUITY_REVIEW"


def service_uptime_is_not_continuity() -> bool:
    return True
