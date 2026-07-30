from __future__ import annotations

from dataclasses import dataclass, field


class FaultInjectedCrash(RuntimeError):
    """Synthetic crash used only by owned-system conformance fixtures."""


@dataclass
class FailureInjector:
    """Deterministic named crash checkpoints for M1 fault-injection tests."""

    fail_at: set[str] = field(default_factory=set)
    repeat: bool = False
    hits: list[str] = field(default_factory=list)

    def hit(self, checkpoint: str) -> None:
        self.hits.append(checkpoint)
        if checkpoint not in self.fail_at:
            return
        if not self.repeat:
            self.fail_at.remove(checkpoint)
        raise FaultInjectedCrash(f"synthetic crash at checkpoint {checkpoint}")
