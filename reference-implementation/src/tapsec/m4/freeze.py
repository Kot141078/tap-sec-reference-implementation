"""Owner freeze and staged re-entry state machine for M4."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class ReentryStage(StrEnum):
    SEALED = "sealed"
    WITNESS_ONLY = "witness-only"
    READ_ONLY = "read-only"
    LOCAL_TOOLS = "local-tools"
    BOUNDED_NETWORK = "bounded-network"
    LIMITED_WRITE = "limited-write"
    ORDINARY_OPERATION = "ordinary-operation"


STAGE_ORDER = tuple(ReentryStage)
MUTATION_ACTIONS = {
    "agent_execution",
    "tool_mutation",
    "network_externalization",
    "memory_write",
    "state_mutation",
    "authority_mutation",
    "critical_commit",
}


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


@dataclass
class FreezeState:
    freeze_epoch: int = 0
    stage: ReentryStage = ReentryStage.ORDINARY_OPERATION
    frozen: bool = False
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "freeze_epoch": self.freeze_epoch,
            "stage": self.stage.value,
            "frozen": self.frozen,
            "history": self.history,
        }

    @classmethod
    def from_json(cls, payload: dict[str, Any]) -> "FreezeState":
        return cls(
            freeze_epoch=int(payload.get("freeze_epoch", 0)),
            stage=ReentryStage(payload.get("stage", ReentryStage.ORDINARY_OPERATION.value)),
            frozen=bool(payload.get("frozen", False)),
            history=list(payload.get("history", [])),
        )


class OwnerFreezeController:
    def __init__(self, path: Path, *, owner_secret: bytes | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if owner_secret is None:
            raw = os.environ.get("TAPSEC_M4_FREEZE_OWNER_SECRET_HEX")
            owner_secret = bytes.fromhex(raw) if raw else hashlib.sha256(str(self.path).encode()).digest()
        self.owner_secret = owner_secret
        self.state = self._load()

    def _load(self) -> FreezeState:
        if self.path.exists():
            return FreezeState.from_json(json.loads(self.path.read_text(encoding="utf-8")))
        return FreezeState()

    def _persist(self) -> None:
        self.path.write_text(json.dumps(self.state.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def sign_owner_decision(self, decision: dict[str, Any]) -> str:
        return hmac.new(self.owner_secret, canonical(decision).encode("utf-8"), hashlib.sha256).hexdigest()

    def _verify(self, decision: dict[str, Any], signature: str) -> None:
        expected = self.sign_owner_decision(decision)
        if not hmac.compare_digest(signature, expected):
            raise PermissionError("owner signature invalid")
        if int(decision.get("freeze_epoch", self.state.freeze_epoch + 1)) <= self.state.freeze_epoch:
            raise ValueError("stale freeze epoch rejected")

    def activate_freeze(self, reason: str, *, signature: str | None = None) -> dict[str, Any]:
        decision = {"action": "freeze", "reason": reason, "freeze_epoch": self.state.freeze_epoch + 1}
        signature = signature or self.sign_owner_decision(decision)
        start = time.monotonic()
        self._verify(decision, signature)
        self.state.freeze_epoch += 1
        self.state.stage = ReentryStage.SEALED
        self.state.frozen = True
        event = {
            "event": "freeze",
            "reason": reason,
            "freeze_epoch": self.state.freeze_epoch,
            "activation_latency_ms": int((time.monotonic() - start) * 1000),
        }
        self.state.history.append(event)
        self._persist()
        return event

    def can_perform(self, action: str) -> bool:
        if not self.state.frozen:
            return True
        if action in {"witness_append", "inspection", "health", "owner_recovery"}:
            return True
        if action in MUTATION_ACTIONS:
            return False
        if self.state.stage in {ReentryStage.READ_ONLY, ReentryStage.LOCAL_TOOLS, ReentryStage.BOUNDED_NETWORK, ReentryStage.LIMITED_WRITE}:
            return action == "read_only"
        return False

    def transition(self, stage: ReentryStage, *, observation_window_s: int = 1, signature: str | None = None) -> dict[str, Any]:
        current = STAGE_ORDER.index(self.state.stage)
        target = STAGE_ORDER.index(stage)
        if target != current + 1:
            raise ValueError("re-entry must advance exactly one stage")
        decision = {"action": "reentry", "stage": stage.value, "freeze_epoch": self.state.freeze_epoch + 1}
        signature = signature or self.sign_owner_decision(decision)
        self._verify(decision, signature)
        self.state.freeze_epoch += 1
        self.state.stage = stage
        if stage is ReentryStage.ORDINARY_OPERATION:
            self.state.frozen = False
        event = {
            "event": "reentry",
            "stage": stage.value,
            "freeze_epoch": self.state.freeze_epoch,
            "observation_window_s": observation_window_s,
            "rollback_target": "sealed" if stage is not ReentryStage.ORDINARY_OPERATION else "limited-write",
        }
        self.state.history.append(event)
        self._persist()
        return event
