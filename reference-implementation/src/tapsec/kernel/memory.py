from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..errors import AdmissionDenied
from ..hashing import sha256_json


@dataclass(frozen=True)
class GarageObject:
    object_id: str
    content_hash: str
    provenance_status: str = "UNKNOWN"
    namespace: str = "garage"
    authority: str = "NONE"
    active_memory_eligible: bool = False


@dataclass(frozen=True)
class ExtractedFeature:
    feature_id: str
    source_garage_object_ref: str
    feature_class: str
    abstraction_hash: str
    raw_payload_embedded: bool = False


@dataclass(frozen=True)
class SyntheticFixtureRef:
    fixture_id: str
    source_feature_refs: tuple[str, ...]
    passed: bool
    owned_systems_only: bool = True


@dataclass(frozen=True)
class MemoryCandidate:
    candidate_id: str
    feature_refs: tuple[str, ...]
    fixture_refs: tuple[str, ...]
    provenance: str
    rollback_ref: str
    requested_scope: tuple[str, ...]
    quorum_votes: tuple[str, ...]
    witness_complete: bool
    source_kind: str = "extracted-feature"


@dataclass(frozen=True)
class ImmuneMemoryItem:
    item_id: str
    candidate_ref: str
    locus_scope: tuple[str, ...]
    response_profile: tuple[str, ...]
    first_seen: str
    last_confirmed: str
    decay_policy: str
    witness_ref: str
    rollback_ref: str
    active: bool = True
    raw_garage_object_ref: None = None


class MemoryAdmissionGate(TrustedKernelComponent):
    component_id = "TK-03"

    def __init__(self, witness: WitnessSequencer, required_quorum: int = 2):
        self.witness = witness
        self.required_quorum = required_quorum
        self.active_memory: dict[str, ImmuneMemoryItem] = {}

    def extract(self, garage: GarageObject, feature_class: str, abstraction: dict[str, Any]) -> ExtractedFeature:
        if garage.namespace != "garage" or garage.active_memory_eligible:
            raise AdmissionDenied("invalid GarageObject boundary")
        if "raw_payload" in abstraction:
            raise AdmissionDenied("raw payload cannot be embedded in extracted feature")
        feature = ExtractedFeature(
            feature_id=str(uuid4()),
            source_garage_object_ref=sha256_json(asdict(garage)),
            feature_class=feature_class,
            abstraction_hash=sha256_json(abstraction),
        )
        self.witness.append(event_type="garage_feature_extracted", subject=garage.object_id, payload=asdict(feature), decision="ACCEPT")
        return feature

    def admit(self, candidate: MemoryCandidate, *, locus_scope: set[str], response_profile: set[str], decay_policy: str = "REVIEW") -> ImmuneMemoryItem:
        reasons: list[str] = []
        if not isinstance(candidate, MemoryCandidate):
            reasons.append("only typed MemoryCandidate objects may be admitted")
        else:
            if candidate.provenance != "ADMISSIBLE":
                reasons.append("provenance is not admissible")
            if not candidate.feature_refs or not candidate.fixture_refs:
                reasons.append("candidate requires extracted features and synthetic fixtures")
            if not candidate.rollback_ref:
                reasons.append("rollback reference is required")
            if len(set(candidate.quorum_votes)) < self.required_quorum:
                reasons.append("independent quorum threshold not met")
            if not candidate.witness_complete:
                reasons.append("witness is incomplete")
            if candidate.source_kind == "garage-object":
                reasons.append("direct garage assimilation is forbidden")
        if reasons:
            self.witness.append(event_type="memory_candidate_rejected", subject=getattr(candidate, "candidate_id", "untyped"), payload={"reasons": reasons}, decision="REJECT")
            raise AdmissionDenied("; ".join(reasons))
        now = datetime.now(timezone.utc).isoformat()
        witness = self.witness.append(event_type="memory_candidate_admitted", subject=candidate.candidate_id, payload={"locus_scope": sorted(locus_scope), "response_profile": sorted(response_profile)}, decision="ACCEPT")
        item = ImmuneMemoryItem(
            item_id=str(uuid4()),
            candidate_ref=sha256_json(asdict(candidate)),
            locus_scope=tuple(sorted(locus_scope)),
            response_profile=tuple(sorted(response_profile)),
            first_seen=now,
            last_confirmed=now,
            decay_policy=decay_policy,
            witness_ref=witness.record_hash,
            rollback_ref=candidate.rollback_ref,
        )
        self.active_memory[item.item_id] = item
        return item

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY", "active_memory_items": len(self.active_memory)}
