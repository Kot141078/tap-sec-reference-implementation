"""Truthful M4 gate, claim-boundary, and failure-domain classification."""

from __future__ import annotations

from enum import StrEnum
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Verdict(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    PASS_FAIL_CLOSED = "PASS_FAIL_CLOSED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class EvidenceClass(StrEnum):
    E0_DECLARATION = "E0_DECLARATION"
    E1_STATIC_INSPECTION = "E1_STATIC_INSPECTION"
    E2_SYNTHETIC_EXECUTION = "E2_SYNTHETIC_EXECUTION"
    E3_KATY_GUEST_EXECUTION = "E3_KATY_GUEST_EXECUTION"
    E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN = "E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN"


class RemoteFailureDomainClaim(StrEnum):
    REMOTE_WITNESS_SAME_PHYSICAL_HOST = "REMOTE_WITNESS_SAME_PHYSICAL_HOST"
    REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST = (
        "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST"
    )
    REMOTE_WITNESS_FAILURE_DOMAIN_UNRESOLVED = (
        "REMOTE_WITNESS_FAILURE_DOMAIN_UNRESOLVED"
    )


class FailureDomainEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    client_physical_domain_hash: str | None = None
    witness_physical_domain_hash: str | None = None
    ownership_confirmed: bool = False
    explicit_endpoint_configured: bool = False
    mtls_pins_verified: bool = False
    evidence_hashes: tuple[str, ...] = ()


class FailureDomainDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    claim: RemoteFailureDomainClaim
    verdict: Verdict
    evidence_class: EvidenceClass
    reasons: tuple[str, ...]


def classify_remote_failure_domain(
    evidence: FailureDomainEvidence,
) -> FailureDomainDecision:
    if (
        evidence.client_physical_domain_hash
        and evidence.witness_physical_domain_hash
        and evidence.client_physical_domain_hash
        == evidence.witness_physical_domain_hash
    ):
        return FailureDomainDecision(
            claim=RemoteFailureDomainClaim.REMOTE_WITNESS_SAME_PHYSICAL_HOST,
            verdict=Verdict.PASS,
            evidence_class=EvidenceClass.E2_SYNTHETIC_EXECUTION,
            reasons=("PROTOCOL_TEST_ONLY_SAME_PHYSICAL_FAILURE_DOMAIN",),
        )
    if (
        evidence.client_physical_domain_hash
        and evidence.witness_physical_domain_hash
        and evidence.client_physical_domain_hash
        != evidence.witness_physical_domain_hash
        and evidence.ownership_confirmed
        and evidence.explicit_endpoint_configured
        and evidence.mtls_pins_verified
        and evidence.evidence_hashes
    ):
        return FailureDomainDecision(
            claim=RemoteFailureDomainClaim.REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST,
            verdict=Verdict.PASS,
            evidence_class=EvidenceClass.E4_DISTINCT_PHYSICAL_FAILURE_DOMAIN,
            reasons=("OWNED_DISTINCT_PHYSICAL_NODE_AND_PINNED_MTLS_DEMONSTRATED",),
        )
    return FailureDomainDecision(
        claim=RemoteFailureDomainClaim.REMOTE_WITNESS_FAILURE_DOMAIN_UNRESOLVED,
        verdict=Verdict.BLOCKED,
        evidence_class=EvidenceClass.E0_DECLARATION,
        reasons=("DISTINCT_OWNED_PHYSICAL_FAILURE_DOMAIN_NOT_DEMONSTRATED",),
    )


class GateEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    gate_id: str = Field(pattern=r"^M4-G(?:0[0-9]|1[0-4])$")
    verdict: Verdict
    evidence_class: EvidenceClass
    evidence_hashes: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    direct_negative_fixture_passed: bool = False

    @model_validator(mode="after")
    def _pass_needs_evidence(self) -> "GateEvidence":
        if self.verdict in {Verdict.PASS, Verdict.PASS_FAIL_CLOSED} and not self.evidence_hashes:
            raise ValueError("positive gate verdicts require direct evidence hashes")
        if self.verdict is Verdict.PASS_FAIL_CLOSED and not self.direct_negative_fixture_passed:
            raise ValueError("PASS_FAIL_CLOSED requires a demonstrated negative fixture")
        if self.verdict is Verdict.BLOCKED and not self.reason_codes:
            raise ValueError("BLOCKED requires an exact blocker reason")
        return self


class AggregateVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    name: str
    verdict: Verdict
    required_gates: tuple[str, ...]
    failed_gates: tuple[str, ...] = ()
    blocked_gates: tuple[str, ...] = ()


def aggregate_gate_verdict(
    name: str,
    required_gate_ids: Iterable[str],
    results: Iterable[GateEvidence],
) -> AggregateVerdict:
    required = tuple(required_gate_ids)
    by_id = {result.gate_id: result for result in results}
    failed = tuple(
        gate_id
        for gate_id in required
        if gate_id in by_id and by_id[gate_id].verdict is Verdict.FAIL
    )
    blocked = tuple(
        gate_id
        for gate_id in required
        if gate_id not in by_id
        or by_id[gate_id].verdict in {Verdict.BLOCKED, Verdict.NOT_APPLICABLE}
    )
    if failed:
        verdict = Verdict.FAIL
    elif blocked:
        verdict = Verdict.BLOCKED
    else:
        verdict = Verdict.PASS
    return AggregateVerdict(
        name=name,
        verdict=verdict,
        required_gates=required,
        failed_gates=failed,
        blocked_gates=blocked,
    )
