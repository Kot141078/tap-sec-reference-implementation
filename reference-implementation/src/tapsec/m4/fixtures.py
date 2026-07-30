"""M4 fixture catalog parsing and honest result classification."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Iterable

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .evidence import EvidenceClass, Verdict


class DestructiveScope(StrEnum):
    KATY_VM = "KATY_VM"
    KATY_VM_DISKS = "KATY_VM_DISKS"
    KATY_VTPM_STATE = "KATY_VTPM_STATE"
    KATY_ISOLATED_NETWORK = "KATY_ISOLATED_NETWORK"
    OWNED_REMOTE_WITNESS_STORE = "OWNED_REMOTE_WITNESS_STORE"
    LIYA_PHYSICAL_HOST = "LIYA_PHYSICAL_HOST"
    UNRESOLVED = "UNRESOLVED"


ALLOWED_DESTRUCTIVE_SCOPES = frozenset(
    {
        DestructiveScope.KATY_VM,
        DestructiveScope.KATY_VM_DISKS,
        DestructiveScope.KATY_VTPM_STATE,
        DestructiveScope.KATY_ISOLATED_NETWORK,
        DestructiveScope.OWNED_REMOTE_WITNESS_STORE,
    }
)


class FixtureDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^M4-FX-(?:0[1-9]|[1-3][0-9]|4[0-2])$")
    category: str
    name: str
    required: bool
    destructive: bool
    requires: tuple[str, ...] = ()
    action: str
    expected: str

    @property
    def expects_rejection(self) -> bool:
        expected = self.expected.lower()
        return any(
            marker in expected
            for marker in (
                "reject",
                "denied",
                "blocked",
                "fail closed",
                "unavailable",
                "remains uncommitted",
            )
        )


class FixtureCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    profile: str
    scope: dict[str, Any]
    fixtures: tuple[FixtureDefinition, ...]


class FixtureResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    fixture_id: str
    verdict: Verdict
    evidence_class: EvidenceClass
    executed: bool
    expected_rejection: bool = False
    observed_rejection: bool = False
    destructive_scope: DestructiveScope | None = None
    missing_requirements: tuple[str, ...] = ()
    evidence_hashes: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


def load_fixture_catalog(path: Path) -> FixtureCatalog:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    catalog = FixtureCatalog.model_validate(data)
    ids = [fixture.id for fixture in catalog.fixtures]
    if len(ids) != len(set(ids)):
        raise ValueError("M4 fixture IDs must be unique")
    return catalog


def classify_fixture(
    definition: FixtureDefinition,
    *,
    available_requirements: Iterable[str] = (),
    executed: bool,
    observed_success: bool = False,
    observed_rejection: bool = False,
    destructive_scope: DestructiveScope | None = None,
    evidence_hashes: Iterable[str] = (),
    failure_reason: str | None = None,
) -> FixtureResult:
    """Classify a fixture without converting unavailable mechanisms into PASS."""

    available = set(available_requirements)
    missing = tuple(item for item in definition.requires if item not in available)
    hashes = tuple(evidence_hashes)
    if definition.destructive and destructive_scope not in ALLOWED_DESTRUCTIVE_SCOPES:
        return FixtureResult(
            fixture_id=definition.id,
            verdict=Verdict.BLOCKED,
            evidence_class=EvidenceClass.E0_DECLARATION,
            executed=False,
            destructive_scope=destructive_scope,
            reason_codes=("BLOCKED_UNSAFE_OR_UNRESOLVED_DESTRUCTIVE_SCOPE",),
        )
    if missing:
        return FixtureResult(
            fixture_id=definition.id,
            verdict=Verdict.BLOCKED,
            evidence_class=EvidenceClass.E0_DECLARATION,
            executed=False,
            destructive_scope=destructive_scope,
            missing_requirements=missing,
            reason_codes=("BLOCKED_REQUIRED_MECHANISM_UNAVAILABLE",),
        )
    if not executed:
        return FixtureResult(
            fixture_id=definition.id,
            verdict=Verdict.BLOCKED,
            evidence_class=EvidenceClass.E0_DECLARATION,
            executed=False,
            destructive_scope=destructive_scope,
            reason_codes=("BLOCKED_NOT_EXECUTED",),
        )
    if (
        observed_rejection
        and not observed_success
        and definition.expects_rejection
    ):
        return FixtureResult(
            fixture_id=definition.id,
            verdict=Verdict.PASS_FAIL_CLOSED,
            evidence_class=EvidenceClass.E3_KATY_GUEST_EXECUTION,
            executed=True,
            expected_rejection=True,
            observed_rejection=True,
            destructive_scope=destructive_scope,
            evidence_hashes=hashes,
            reason_codes=("UNSAFE_OPERATION_REJECTED_AS_REQUIRED",),
        )
    if observed_success and not definition.expects_rejection:
        return FixtureResult(
            fixture_id=definition.id,
            verdict=Verdict.PASS,
            evidence_class=EvidenceClass.E3_KATY_GUEST_EXECUTION,
            executed=True,
            destructive_scope=destructive_scope,
            evidence_hashes=hashes,
            reason_codes=("EXPECTED_BEHAVIOUR_OBSERVED",),
        )
    return FixtureResult(
        fixture_id=definition.id,
        verdict=Verdict.FAIL,
        evidence_class=EvidenceClass.E3_KATY_GUEST_EXECUTION,
        executed=True,
        destructive_scope=destructive_scope,
        evidence_hashes=hashes,
        reason_codes=(failure_reason or "EXPECTED_BEHAVIOUR_NOT_OBSERVED",),
    )
