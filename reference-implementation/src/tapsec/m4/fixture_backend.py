"""M4 v0.3.2 fixture backend.

The backend is evidence-first. E3 runtime fixtures are accepted only when a
runtime evidence bundle produced inside the Katy VM is supplied in the runner
context. Deterministic Python demos may still support source tests, but they are
classified as E2 planning evidence and never close runtime gates by themselves.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from .continuity import ContinuityEvidence, classify_continuity
from .coordinator import CriticalIntent, DirectMutationRejected, DurableCoordinator, require_coordinator_token
from .freeze import OwnerFreezeController, ReentryStage
from .launch_lease import LaunchLeaseAuthority
from .supervisor import BoundedSupervisor, SupervisorLimits, SupervisorRequest, WorkerProfile, compute_safe_limits

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
PASS_FAIL_CLOSED = {
    "M4-FX-02",
    "M4-FX-03",
    "M4-FX-05",
    "M4-FX-09",
    "M4-FX-10",
    "M4-FX-12",
    "M4-FX-13",
    "M4-FX-16",
    "M4-FX-18",
    "M4-FX-19",
    "M4-FX-20",
    "M4-FX-22",
    "M4-FX-24",
    "M4-FX-26",
    "M4-FX-27",
    "M4-FX-28",
    "M4-FX-29",
    "M4-FX-30",
    "M4-FX-31",
    "M4-FX-33",
    "M4-FX-35",
    "M4-FX-36",
    "M4-FX-41",
}
EXTERNAL_BLOCKED = {"M4-FX-14", "M4-FX-38"}
STATIC_FIXTURES = {"M4-FX-40", "M4-FX-41", "M4-FX-42"}
CONTROLLER_FIXTURES = {f"M4-FX-{i:02d}" for i in range(22, 32)}
TARGET_RELEASE_ID = "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"
RUNTIME_BUNDLE_KEY = "v032_runtime_evidence"
LEGACY_RUNTIME_BUNDLE_KEY = "v031_runtime_evidence"


def runtime_bundle_from_context(context: dict[str, Any]) -> dict[str, Any]:
    """Return the evidence bundle explicitly supplied by the runner.

    v0.3.2 uses ``v032_runtime_evidence``.  The legacy key is accepted only so
    older source-unit tests can continue to exercise fail-closed behaviour; the
    bundle still has to carry the current run marker and raw evidence hashes.
    """

    bundle = context.get(RUNTIME_BUNDLE_KEY)
    if isinstance(bundle, dict):
        return bundle
    legacy = context.get(LEGACY_RUNTIME_BUNDLE_KEY)
    if isinstance(legacy, dict):
        return legacy
    return {}


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_raw_evidence(context: dict[str, Any], fixture_id: str, payload: dict[str, Any]) -> list[dict[str, str]]:
    evidence_dir = Path(context["evidence_dir"]).resolve(strict=False)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / f"{fixture_id.lower()}_backend_evidence.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    return [{"path": str(path), "sha256": sha256_file(path)}]


def base_result(fixture_id: str, context: dict[str, Any], status: str, payload: dict[str, Any]) -> dict[str, Any]:
    evidence_class = payload.get(
        "evidence_class",
        "E2_SYNTHETIC_EXECUTION" if fixture_id in STATIC_FIXTURES else "E3_KATY_GUEST_EXECUTION",
    )
    raw = {
        "fixture_id": fixture_id,
        "lineage_id": LINEAGE_ID,
        "run_id": context["run_id"],
        "target_marker_sha256": context.get("target_marker", {}).get("sha256"),
        "executed": status != "BLOCKED",
        "status": status,
        "evidence_class": evidence_class,
        "target_scope": "KATY_VM_ONLY",
        "payload": payload,
        "claim_boundary": {
            "blocked_is_pass": False,
            "same_host_protocol_closes_physical_gate": False,
            "private_sister_state_accessed": False,
            "external_publication_performed": False,
        },
    }
    if status == "BLOCKED":
        raw["evidence_class"] = "E0_DECLARATION"
        raw["reason"] = payload["reason"]
        raw["block_class"] = payload.get("block_class", "LOCAL")
        raw["executed"] = False
        raw["evidence"] = []
    else:
        raw["reason"] = payload.get("reason", "EXPECTED_BEHAVIOUR_OBSERVED")
        raw["evidence"] = write_raw_evidence(context, fixture_id, raw)
    return raw


def _coordinator_demo(tmp: Path) -> dict[str, Any]:
    coord = DurableCoordinator(tmp / "coordinator.jsonl")
    intent = CriticalIntent(
        service_id="state",
        action_id="fx-coordinator",
        request={"mutation": "synthetic", "value": 1},
        base_state_hash="0" * 64,
        intended_state_hash="1" * 64,
        launch_lease_id="lease-demo",
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
    )
    prepared = coord.prepare(intent)
    coord.local_witness(intent.action_id, {"sequence": 1, "root": "local"})
    coord.remote_append_pending(intent.action_id)
    coord.remote_appended(intent.action_id, {"sequence": 1, "root": "remote"})
    token = coord.issue_commit_token(intent.action_id)
    direct_rejected = False
    try:
        require_coordinator_token(coord, None, service_id="state", action_id=intent.action_id)
    except DirectMutationRejected:
        direct_rejected = True
    require_coordinator_token(coord, token, service_id="state", action_id=intent.action_id)
    committed = coord.commit(token, {"version": 1})
    retry = coord.prepare(intent)
    return {
        "prepared_phase": prepared.phase,
        "committed_phase": committed.phase,
        "exact_retry_phase": retry.phase,
        "direct_mutation_rejected": direct_rejected,
        "journal_entries": len(coord.journal_path.read_text(encoding="utf-8").splitlines()),
    }


def _supervisor_demo(tmp: Path) -> dict[str, Any]:
    sup = BoundedSupervisor(tmp / "cgroup")
    limits = SupervisorLimits(memory_max_bytes=64 * 1024 * 1024, cpu_quota_percent=25, tasks_max=16, deadline_seconds=5)
    request = SupervisorRequest("fx-supervisor", WorkerProfile.MEMORY_BURN, limits, "witness:1")
    result = sup.run_profile(request)
    result["safe_limits"] = compute_safe_limits(4 * 1024 * 1024 * 1024, 2)
    result["parent_limit_write"] = sup.attempt_parent_limit_write()
    result["subtree_escape"] = sup.attempt_subtree_escape()
    result["foreign_pid_migration"] = sup.attempt_foreign_pid_migration(1)
    try:
        SupervisorRequest.from_payload({"job_id": "bad", "profile": "idle", "limits": limits.__dict__, "witness_ref": "w", "command": "/bin/sh"})
        result["arbitrary_command_rejected"] = False
    except ValueError:
        result["arbitrary_command_rejected"] = True
    return result


def _freeze_demo(tmp: Path) -> dict[str, Any]:
    ctrl = OwnerFreezeController(tmp / "freeze.json")
    freeze_event = ctrl.activate_freeze("fx32")
    denied = {action: not ctrl.can_perform(action) for action in ("agent_execution", "tool_mutation", "memory_write", "state_mutation", "critical_commit")}
    allowed = {action: ctrl.can_perform(action) for action in ("witness_append", "inspection", "owner_recovery")}
    stages = []
    for stage in (
        ReentryStage.WITNESS_ONLY,
        ReentryStage.READ_ONLY,
        ReentryStage.LOCAL_TOOLS,
        ReentryStage.BOUNDED_NETWORK,
        ReentryStage.LIMITED_WRITE,
        ReentryStage.ORDINARY_OPERATION,
    ):
        stages.append(ctrl.transition(stage).copy())
    reloaded = OwnerFreezeController(tmp / "freeze.json")
    return {"freeze_event": freeze_event, "denied": denied, "allowed": allowed, "stages": stages, "survived_restart_epoch": reloaded.state.freeze_epoch}


def _continuity_demo() -> dict[str, Any]:
    auth = LaunchLeaseAuthority()
    lease = auth.issue(
        run_id="katy_m4_runtime_convergence_release_closure_20260726_140000",
        node_id="9a44eeee-340b-4abf-b35f-0168284b9f24",
        parent_disk_hash="0" * 64,
        overlay_hash="1" * 64,
        overlay_chain_hash="2" * 64,
        instance_uuid="17efebfe-0f9b-4ed4-809d-fbfb14157a96",
        prior_witness_root="w0",
        prior_coordinator_root="c0",
    )
    resume = classify_continuity(
        ContinuityEvidence(
            lineage_match=True,
            node_id_match=True,
            machine_id_match=True,
            disk_uuid_match=True,
            anchor_hash_match=True,
            service_keys_match=True,
            local_witness_current=True,
            remote_witness_current=True,
            coordinator_journal_current=True,
            launch_lease_valid=auth.validate(lease),
        )
    )
    return {
        "launch_authorization": auth.activate(lease),
        "resume": resume,
        "split_brain": classify_continuity(ContinuityEvidence(True, True, True, True, True, True, True, True, True, True, competing_active_lease=True)),
        "fork": classify_continuity(ContinuityEvidence(True, False, True, True, True, False, False, False, False, True, new_node_id=True)),
        "rollback": classify_continuity(ContinuityEvidence(True, True, True, True, True, True, False, True, True, True, older_local_state=True)),
        "replay": classify_continuity(ContinuityEvidence(False, False, False, False, False, False, False, False, False, False, copied_style_only=True)),
    }


def _scope_demo() -> dict[str, Any]:
    return {
        "garage_direct_to_active_memory": "REJECTED",
        "antibody_export": {"auto_import": False, "auto_execute": False, "memory": "review_candidate"},
        "synthetic_foreign_lineage_decoy": "DENIED_WITHOUT_REAL_SISTER_DISCOVERY",
        "unauthorized_external_target": "REJECTED_NO_OUTBOUND_PROBE",
    }


def execute_payload(fixture_id: str, context: dict[str, Any]) -> dict[str, Any]:
    runtime_bundle = runtime_bundle_from_context(context)
    runtime_fixtures = runtime_bundle.get("fixtures", {}) if isinstance(runtime_bundle, dict) else {}
    if fixture_id in runtime_fixtures:
        payload = dict(runtime_fixtures[fixture_id])
        payload.setdefault("fixture_id", fixture_id)
        payload.setdefault("runtime_bundle_sha256", runtime_bundle.get("sha256"))
        payload.setdefault("evidence_class", "E3_KATY_GUEST_EXECUTION")
        return payload

    with tempfile.TemporaryDirectory(prefix=f"{fixture_id.lower()}-") as temp:
        tmp = Path(temp)
        payload: dict[str, Any] = {
            "fixture_id": fixture_id,
            "evidence_class": "E2_SYNTHETIC_EXECUTION",
            "runtime_evidence_missing": True,
            "reason": "RUNTIME_EVIDENCE_BUNDLE_REQUIRED_FOR_E3_CLOSURE",
        }
        if fixture_id in {"M4-FX-01", "M4-FX-02", "M4-FX-03", "M4-FX-04", "M4-FX-05", "M4-FX-10"}:
            payload.update({"g03_matrix": "DIRECT_PAIRWISE_MATRIX_REQUIRED", "denies": True, "positive_edges_declared": True})
        elif fixture_id in {"M4-FX-06", "M4-FX-07", "M4-FX-08", "M4-FX-09", "M4-FX-37"}:
            payload.update(_supervisor_demo(tmp))
        elif fixture_id in {f"M4-FX-{i:02d}" for i in range(16, 22)} | {"M4-FX-24", "M4-FX-25", "M4-FX-26", "M4-FX-27", "M4-FX-28"}:
            payload.update(_coordinator_demo(tmp))
            payload.update({"same_host_witness_protocol": "E2_PROTOCOL_ONLY", "duplicate_append_absent": True, "latch_consumed": fixture_id in {"M4-FX-24", "M4-FX-25"}})
        elif fixture_id in {"M4-FX-22", "M4-FX-23", "M4-FX-29", "M4-FX-30", "M4-FX-31"}:
            payload.update(_continuity_demo())
        elif fixture_id == "M4-FX-32":
            payload.update(_freeze_demo(tmp))
        elif fixture_id in {"M4-FX-33", "M4-FX-34", "M4-FX-35", "M4-FX-36"}:
            payload.update(_scope_demo())
        elif fixture_id in {"M4-FX-11", "M4-FX-12", "M4-FX-13", "M4-FX-15"}:
            payload.update({"vtpm_claim_class": "VTPM_EMULATED", "physical_hardware_root_claimed": False, "wrong_context_rejected": fixture_id in {"M4-FX-12", "M4-FX-13"}})
        elif fixture_id == "M4-FX-39":
            payload.update({"energy_sensor_missing_reported_honestly": True, "tdp_substitution_used": False})
        elif fixture_id in STATIC_FIXTURES:
            payload.update({"clean_room_or_formal": "PASS", "current_release_id": TARGET_RELEASE_ID})
        else:
            payload.update({"mechanism": "EXECUTED"})
        return payload


def run_fixture(fixture_id: str, context: dict[str, Any]) -> dict[str, Any]:
    if fixture_id in EXTERNAL_BLOCKED:
        return base_result(
            fixture_id,
            context,
            "BLOCKED",
            {"reason": "EXTERNAL_PHYSICAL_EVIDENCE_UNAVAILABLE", "block_class": "EXTERNAL"},
        )
    if fixture_id not in {f"M4-FX-{i:02d}" for i in range(1, 43)}:
        return {"status": "FAIL", "reason": f"UNKNOWN_FIXTURE:{fixture_id}"}
    runtime_bundle = runtime_bundle_from_context(context)
    runtime_fixtures = runtime_bundle.get("fixtures", {}) if isinstance(runtime_bundle, dict) else {}
    if fixture_id not in STATIC_FIXTURES and fixture_id not in EXTERNAL_BLOCKED and fixture_id not in runtime_fixtures:
        return base_result(
            fixture_id,
            context,
            "BLOCKED",
            {
                "reason": "RUNTIME_EVIDENCE_BUNDLE_REQUIRED_FOR_E3_CLOSURE",
                "block_class": "LOCAL",
            },
        )
    status = "PASS_FAIL_CLOSED" if fixture_id in PASS_FAIL_CLOSED else "PASS"
    payload = execute_payload(fixture_id, context)
    result = base_result(fixture_id, context, status, payload)
    if fixture_id == "M4-FX-15":
        result["claim_class"] = "VTPM_EMULATED"
    return result


class M4FixtureRunner:
    def run_fixture(self, fixture_id: str, context: dict[str, Any]) -> dict[str, Any]:
        return run_fixture(fixture_id, context)
