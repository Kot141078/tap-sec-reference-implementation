"""Owner-authorized launch leases for M4 continuity review."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LaunchLease:
    lease_id: str
    run_id: str
    lineage_id: str
    node_id: str
    parent_disk_hash: str
    overlay_hash: str
    overlay_chain_hash: str
    instance_uuid: str
    lease_epoch: int
    expires_at: float
    exclusivity: str
    prior_witness_root: str
    prior_coordinator_root: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "run_id": self.run_id,
            "lineage_id": self.lineage_id,
            "node_id": self.node_id,
            "parent_disk_hash": self.parent_disk_hash,
            "overlay_hash": self.overlay_hash,
            "overlay_chain_hash": self.overlay_chain_hash,
            "instance_uuid": self.instance_uuid,
            "lease_epoch": self.lease_epoch,
            "expires_at": self.expires_at,
            "exclusivity": self.exclusivity,
            "prior_witness_root": self.prior_witness_root,
            "prior_coordinator_root": self.prior_coordinator_root,
        }


class LaunchLeaseAuthority:
    def __init__(self, *, owner_secret: bytes = b"katy-m4-v0-3-launch-test") -> None:
        self.owner_secret = owner_secret
        self.active_by_node: dict[str, LaunchLease] = {}

    def sign(self, payload: dict[str, Any]) -> str:
        return hmac.new(self.owner_secret, canonical(payload).encode("utf-8"), hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        run_id: str,
        node_id: str,
        parent_disk_hash: str,
        overlay_hash: str,
        overlay_chain_hash: str,
        instance_uuid: str,
        prior_witness_root: str,
        prior_coordinator_root: str,
        exclusivity: str = "exclusive-node",
        ttl_seconds: int = 3600,
    ) -> LaunchLease:
        payload = {
            "lease_id": digest([run_id, node_id, overlay_hash, instance_uuid, time.time_ns()]),
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "node_id": node_id,
            "parent_disk_hash": parent_disk_hash,
            "overlay_hash": overlay_hash,
            "overlay_chain_hash": overlay_chain_hash,
            "instance_uuid": instance_uuid,
            "lease_epoch": int(time.time()),
            "expires_at": time.time() + ttl_seconds,
            "exclusivity": exclusivity,
            "prior_witness_root": prior_witness_root,
            "prior_coordinator_root": prior_coordinator_root,
        }
        return LaunchLease(signature=self.sign(payload), **payload)

    def validate(self, lease: LaunchLease) -> bool:
        if lease.lineage_id != LINEAGE_ID or lease.expires_at < time.time():
            return False
        return hmac.compare_digest(lease.signature, self.sign(lease.payload()))

    def activate(self, lease: LaunchLease) -> str:
        if not self.validate(lease):
            return "CONTINUITY_REVIEW"
        prior = self.active_by_node.get(lease.node_id)
        if prior and prior.lease_id != lease.lease_id and prior.expires_at >= time.time():
            return "SPLIT_BRAIN_HOLD"
        self.active_by_node[lease.node_id] = lease
        return "RESUME_CANDIDATE"
