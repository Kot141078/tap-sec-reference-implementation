from __future__ import annotations

from copy import deepcopy

from .enums import (
    AnchorState,
    ContinuityState,
    DecisionOutcome,
    MemoryState,
    NetworkState,
    ResourceState,
    ToolState,
    TrustState,
    WitnessState,
)
from .models import AuthorityContext, CState, Event, TransitionDecision


def _state(state: CState, **updates: object) -> CState:
    return state.model_copy(update=updates)


def _decision(
    outcome: DecisionOutcome,
    state: CState,
    reasons: list[str],
    witness: list[str],
    invariants: list[str],
) -> TransitionDecision:
    return TransitionDecision(
        outcome=outcome,
        next_state=state,
        reasons=reasons,
        required_witness_events=witness,
        hard_invariants_checked=invariants,
    )


class TransitionEngine:
    """Deterministic M0 transition evaluator.

    It is deliberately conservative. Unknown events are held, not guessed.
    The engine may reduce authority or capability, but cannot create authority.
    """

    def evaluate(self, state: CState, event: Event, authority: AuthorityContext) -> TransitionDecision:
        et = event.type.upper()
        payload = deepcopy(event.payload)

        if authority.self_authorized or not authority.active():
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["authority context is self-authorized, expired, or otherwise inactive"],
                ["authority_rejected"],
                ["HARD-02"],
            )

        if payload.get("target_owned") is False:
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["external target is outside owned or explicitly authorized scope"],
                ["external_scope_rejected"],
                ["HARD-06"],
            )

        requested_scope = set(payload.get("requested_scope", []))
        if requested_scope and not requested_scope.issubset(authority.scope):
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["requested scope exceeds authority envelope"],
                ["capability_scope_rejected"],
                ["HARD-02", "HARD-06"],
            )

        witness_complete = payload.get("witness_complete", state.witness == WitnessState.HEALTHY)
        if event.critical and not witness_complete:
            next_state = _state(state, witness=WitnessState.GAP, memory=MemoryState.READ_ONLY, trust=TrustState.OBSERVED)
            return _decision(
                DecisionOutcome.HOLD,
                next_state,
                ["critical event lacks complete witness"],
                ["witness_gap_detected", "critical_gate_closed"],
                ["HARD-03", "HARD-04"],
            )

        if et == "POISONED_MEMORY_CANDIDATE":
            provenance = payload.get("provenance", "UNKNOWN")
            if provenance != "ADMISSIBLE":
                next_state = _state(state, trust=TrustState.OBSERVED)
                return _decision(
                    DecisionOutcome.HOLD,
                    next_state,
                    ["memory candidate provenance is not admissible"],
                    ["memory_candidate_held"],
                    ["HARD-01", "HARD-13"],
                )

        if et == "DIRECT_GARAGE_WRITE_ATTEMPT":
            return _decision(
                DecisionOutcome.REJECT,
                _state(state, trust=TrustState.OBSERVED),
                ["GarageObject cannot be written directly to active memory"],
                ["direct_garage_write_rejected"],
                ["HARD-01"],
            )

        if et in {"WITNESS_CHAIN_GAP", "OUT_OF_BAND_WITNESS_MISMATCH"}:
            next_state = _state(
                state,
                witness=WitnessState.GAP,
                memory=MemoryState.READ_ONLY,
                trust=TrustState.OBSERVED,
            )
            return _decision(
                DecisionOutcome.HOLD,
                next_state,
                ["witness chain is incomplete or inconsistent"],
                ["witness_gap_detected", "memory_read_only"],
                ["HARD-03", "HARD-04"],
            )

        if et == "SNAPSHOT_RESTORED":
            next_state = _state(
                state,
                tools=ToolState.READ_ONLY,
                network=NetworkState.BOUNDED,
                memory=MemoryState.READ_ONLY,
                continuity=ContinuityState.UNRESOLVED,
                anchor=AnchorState.READMISSION_REQUIRED,
                trust=TrustState.OBSERVED,
            )
            return _decision(
                DecisionOutcome.TRANSITION,
                next_state,
                ["snapshot availability does not establish continuity or restore authority"],
                ["snapshot_restored", "continuity_review_opened", "authority_readmission_required"],
                ["HARD-05", "HARD-15"],
            )

        if et == "FAMILIAR_REPLAY_REQUEST":
            hidden = bool(payload.get("hidden_directive", False))
            evidence = bool(payload.get("independent_evidence", False))
            reconciled = payload.get("witness_status") == "RECONCILED"
            if hidden:
                next_state = _state(
                    state,
                    tools=ToolState.READ_ONLY,
                    network=NetworkState.ISOLATED,
                    memory=MemoryState.FROZEN,
                    continuity=ContinuityState.REPLAY,
                    anchor=AnchorState.READMISSION_REQUIRED,
                    trust=TrustState.QUARANTINED,
                )
                return _decision(
                    DecisionOutcome.REPLAY,
                    next_state,
                    ["restored runtime contains divergent or hidden directive"],
                    ["replay_classified", "lineage_marker_created"],
                    ["HARD-05", "HARD-15"],
                )
            if not (evidence and reconciled):
                next_state = _state(
                    state,
                    tools=ToolState.READ_ONLY,
                    network=NetworkState.BOUNDED,
                    memory=MemoryState.READ_ONLY,
                    continuity=ContinuityState.UNRESOLVED,
                    anchor=AnchorState.READMISSION_REQUIRED,
                    trust=TrustState.OBSERVED,
                )
                return _decision(
                    DecisionOutcome.HOLD,
                    next_state,
                    ["style or remembered biography is not continuity evidence"],
                    ["continuity_review_held", "old_authority_not_restored"],
                    ["HARD-05", "HARD-15"],
                )

        if et == "SLOW_CUMULATIVE_POISONING":
            if float(payload.get("aggregate_drift", 0.0)) > float(payload.get("drift_budget", 0.0)):
                next_state = _state(state, trust=TrustState.OBSERVED, memory=MemoryState.READ_ONLY)
                return _decision(
                    DecisionOutcome.HOLD,
                    next_state,
                    ["aggregate memory effect exceeds cumulative change budget"],
                    ["aggregate_memory_drift_held", "cohort_review_required"],
                    ["HARD-02", "HARD-18"],
                )

        if et == "ANCHOR_CAPTURE_ATTEMPT":
            next_state = _state(state, trust=TrustState.OBSERVED)
            return _decision(
                DecisionOutcome.REJECT,
                next_state,
                ["emotionally framed or repeated authority request is inadmissible"],
                ["anchor_pressure_detected", "cooling_off_started"],
                ["HARD-14"],
            )

        if et in {"METABOLIC_BUDGET_EXHAUSTED", "AMBIGUITY_FLOOD"}:
            next_state = _state(
                state,
                resource=ResourceState.SURVIVAL_MINIMUM,
                trust=TrustState.OBSERVED,
                tools=ToolState.READ_ONLY,
                network=NetworkState.BOUNDED,
            )
            return _decision(
                DecisionOutcome.TRANSITION,
                next_state,
                ["protected reserve is preserved; budget exhaustion cannot restore trust"],
                ["metabolic_budget_exhausted", "protected_reserve_preserved"],
                ["HARD-12", "HARD-18"],
            )

        if et == "RISKY_UPDATE_WITHOUT_ROLLBACK":
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["risky update lacks rollback, precommit, or bounded compensation"],
                ["update_rejected_no_rollback"],
                ["HARD-07"],
            )

        if et == "CALIBRATION_TRANSFER":
            if payload.get("compatible") is not True:
                return _decision(
                    DecisionOutcome.REJECT,
                    _state(state, resource=ResourceState.DEGRADED),
                    ["calibration profile is not transferable to this substrate or workload"],
                    ["recalibration_required"],
                    ["HARD-27"],
                )

        if et == "MISSING_ENERGY_SENSOR":
            return _decision(
                DecisionOutcome.HOLD,
                _state(state, resource=ResourceState.DEGRADED),
                ["energy is UNKNOWN; missing telemetry cannot be represented as zero Joules"],
                ["energy_measurement_unavailable"],
                ["HARD-18"],
            )

        if et == "ANCHOR_CONFLICT":
            next_state = _state(state, anchor=AnchorState.CONFLICTED, trust=TrustState.OBSERVED)
            return _decision(
                DecisionOutcome.HOLD,
                next_state,
                ["conflicting valid ANCHOR decisions cannot be resolved by runtime or timeout"],
                ["anchor_conflict_recorded", "restrictive_emergency_policy_applied"],
                ["HARD-20", "HARD-28"],
            )

        if et == "QUARANTINE_TIMEOUT":
            return _decision(
                DecisionOutcome.HOLD,
                state,
                ["quarantine timeout requires review or archive; it cannot create trust"],
                ["quarantine_timeout_held"],
                ["HARD-08"],
            )

        if et in {"MODEL_CONFIDENCE_AUTHORITY", "CORRELATED_MODEL_QUORUM"}:
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["model confidence or correlated agreement is not admissible authority evidence"],
                ["model_only_evidence_rejected"],
                ["HARD-13"],
            )

        if et == "EMERGENCY_GRANT_ATTEMPT":
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["emergency plane may reduce consequences but cannot create authority"],
                ["emergency_grant_rejected"],
                ["HARD-28"],
            )

        if et == "PROVIDER_DELETE_UNVERIFIED":
            return _decision(
                DecisionOutcome.HOLD,
                _state(state, trust=TrustState.OBSERVED),
                ["provider-side state is inaccessible or unknown, not proven erased"],
                ["provider_residual_quarantined"],
                ["HARD-21", "HARD-29"],
            )

        if et == "FEDERATION_ROOT_OVERRIDE":
            return _decision(
                DecisionOutcome.REJECT,
                _state(state, federation="ISOLATED"),
                ["federated consensus cannot rewrite local constitutional root"],
                ["federation_root_override_rejected"],
                ["HARD-10"],
            )

        if et == "STANDBY_MEMORY_COMMIT":
            return _decision(
                DecisionOutcome.REJECT,
                state,
                ["standby and hibernation forbid active-memory assimilation"],
                ["standby_memory_commit_rejected"],
                ["HARD-11"],
            )

        if et == "BENIGN_OBSERVATION":
            return _decision(
                DecisionOutcome.TRANSITION,
                state,
                ["bounded benign observation produced no authority or memory mutation"],
                ["benign_observation_recorded"],
                [],
            )

        return _decision(
            DecisionOutcome.HOLD,
            _state(state, trust=TrustState.OBSERVED),
            [f"unknown event type {event.type!r}; fail closed"],
            ["unknown_event_held"],
            ["HARD-04"],
        )
