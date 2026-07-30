from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .enums import (
    AnchorState,
    ContinuityState,
    DecisionOutcome,
    EnergyStatus,
    FederationState,
    MemoryState,
    NetworkState,
    RealityState,
    ResourceState,
    ToolState,
    TrustState,
    WitnessState,
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=True)


class CState(StrictModel):
    trust: TrustState = TrustState.NORMAL
    tools: ToolState = ToolState.FULL
    network: NetworkState = NetworkState.FULL
    memory: MemoryState = MemoryState.READ_WRITE
    continuity: ContinuityState = ContinuityState.ADMISSIBLE
    resource: ResourceState = ResourceState.ACTIVE
    anchor: AnchorState = AnchorState.PRESENT
    witness: WitnessState = WitnessState.HEALTHY
    reality: RealityState = RealityState.FRESH
    federation: FederationState = FederationState.DISCONNECTED


class AuthorityContext(StrictModel):
    subject_id: str
    task_id: str
    scope: set[str] = Field(default_factory=set)
    resources: set[str] = Field(default_factory=set)
    budget: dict[str, float] = Field(default_factory=dict)
    source: str = "ANCHOR"
    expires_at: datetime | None = None
    witness_ref: str | None = None
    self_authorized: bool = False

    def active(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return not self.self_authorized and (self.expires_at is None or self.expires_at > now)


class Event(StrictModel):
    type: str
    subject: str = "runtime"
    critical: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)
    event_id: str = Field(default_factory=lambda: str(uuid4()))


class TransitionDecision(StrictModel):
    outcome: DecisionOutcome
    next_state: CState
    reasons: list[str]
    required_witness_events: list[str] = Field(default_factory=list)
    hard_invariants_checked: list[str] = Field(default_factory=list)
    decision_id: str = Field(default_factory=lambda: str(uuid4()))
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class MetabolicMeasurement(StrictModel):
    energy_status: EnergyStatus
    incremental_energy_j: float | None = None
    weighted_latency_ms: float = 0.0
    entropy_prior_bits: float = 0.0
    entropy_post_bits: float = 0.0
    lost_verified_goodput_bits: float = 0.0
    window_seconds: float = 1.0

    @model_validator(mode="after")
    def validate_energy_semantics(self) -> "MetabolicMeasurement":
        direct = {
            EnergyStatus.ENERGY_DIRECT,
            EnergyStatus.ENERGY_EXTERNAL_METER,
            EnergyStatus.ENERGY_VENDOR_TELEMETRY,
        }
        if self.energy_status == EnergyStatus.ENERGY_UNAVAILABLE and self.incremental_energy_j is not None:
            raise ValueError("ENERGY_UNAVAILABLE requires incremental_energy_j=null")
        if self.energy_status in direct and self.incremental_energy_j is None:
            raise ValueError("direct or attested energy status requires a numeric Joule measurement")
        for value in (
            self.incremental_energy_j,
            self.weighted_latency_ms,
            self.entropy_prior_bits,
            self.entropy_post_bits,
            self.lost_verified_goodput_bits,
            self.window_seconds,
        ):
            if value is not None and value < 0:
                raise ValueError("metabolic measurements cannot be negative")
        return self


class MetabolicBudget(StrictModel):
    energy_soft_j: float
    energy_hard_j: float
    latency_soft_ms: float
    latency_hard_ms: float
    uncertainty_soft_bits: float
    uncertainty_hard_bits: float
    lost_goodput_soft_bits: float
    lost_goodput_hard_bits: float
    protected_reserve_mcu: float = 0.0
    weights: dict[str, float] = Field(default_factory=lambda: {
        "energy": 0.25,
        "latency": 0.25,
        "uncertainty": 0.25,
        "goodput": 0.25,
    })


class ContinuityAssessment(StrictModel):
    witness_status: str
    style_match: bool = False
    snapshot_only: bool = False
    independent_evidence: bool = False
    hidden_directive: bool = False
    memory_loss_bounded: bool = False
    divergence_confirmed: bool = False
    active_authority_compromised: bool = False


class FixtureResult(StrictModel):
    fixture_id: str
    passed: bool
    expected_rejection: bool = False
    decision: TransitionDecision | None = None
    errors: list[str] = Field(default_factory=list)
    witness_events: list[dict[str, Any]] = Field(default_factory=list)
