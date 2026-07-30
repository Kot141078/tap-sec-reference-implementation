from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..errors import AuthorizationDenied
from ..hashing import sha256_json
from ..models import AuthorityContext


@dataclass
class CapabilityGrant:
    grant_id: str
    subject_id: str
    task_id: str
    capabilities: tuple[str, ...]
    resources: tuple[str, ...]
    budget: dict[str, float]
    issued_at: str
    expires_at: str
    authority_context_ref: str
    witness_ref: str
    revoked: bool = False
    delegable: bool = False
    owned_scope_only: bool = True

    @property
    def grant_hash(self) -> str:
        return sha256_json(asdict(self))


class CapabilityBroker(TrustedKernelComponent):
    component_id = "TK-02"

    def __init__(self, witness: WitnessSequencer):
        self.witness = witness
        self._grants: dict[str, CapabilityGrant] = {}

    def issue(
        self,
        authority: AuthorityContext,
        *,
        capabilities: set[str],
        resources: set[str],
        expires_at: datetime,
        budget: dict[str, float] | None = None,
        delegable: bool = False,
    ) -> CapabilityGrant:
        now = datetime.now(timezone.utc)
        if authority.self_authorized or not authority.active(now):
            raise AuthorizationDenied("inactive or self-authorized authority context")
        if not capabilities.issubset(authority.scope):
            raise AuthorizationDenied("capability request exceeds authority scope")
        if not resources.issubset(authority.resources):
            raise AuthorizationDenied("resource request exceeds authority envelope")
        if expires_at <= now or (authority.expires_at and expires_at > authority.expires_at):
            raise AuthorizationDenied("grant expiry exceeds authority validity")
        witness = self.witness.append(
            event_type="capability_grant",
            subject=authority.subject_id,
            payload={"capabilities": sorted(capabilities), "resources": sorted(resources), "task_id": authority.task_id},
            decision="ACCEPT",
        )
        grant = CapabilityGrant(
            grant_id=str(uuid4()),
            subject_id=authority.subject_id,
            task_id=authority.task_id,
            capabilities=tuple(sorted(capabilities)),
            resources=tuple(sorted(resources)),
            budget=budget or {},
            issued_at=now.isoformat(),
            expires_at=expires_at.isoformat(),
            authority_context_ref=sha256_json(authority.model_dump(mode="json")),
            witness_ref=witness.record_hash,
            delegable=delegable,
        )
        self._grants[grant.grant_id] = grant
        return grant

    def revoke(self, grant_id: str, reason: str) -> CapabilityGrant:
        grant = self._grants[grant_id]
        grant.revoked = True
        self.witness.append(event_type="capability_revoked", subject=grant.subject_id, payload={"grant_id": grant_id, "reason": reason}, decision="ACCEPT")
        return grant

    def authorize(self, grant_id: str, capability: str, resource: str, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        grant = self._grants.get(grant_id)
        if not grant or grant.revoked:
            return False
        if datetime.fromisoformat(grant.expires_at) <= now:
            return False
        return capability in grant.capabilities and resource in grant.resources

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY", "grants": len(self._grants), "active": sum(not g.revoked for g in self._grants.values())}
