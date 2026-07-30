from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Callable

from .base import TrustedKernelComponent
from ..errors import InvariantViolation


class TrustedTimeInterface(TrustedKernelComponent):
    component_id = "TK-07"

    def __init__(self, monotonic_ns: Callable[[], int] = time.monotonic_ns, wall_clock: Callable[[], datetime] | None = None):
        self._monotonic_ns = monotonic_ns
        self._wall_clock = wall_clock or (lambda: datetime.now(timezone.utc))
        self._last_mono: int | None = None
        self._last_wall: datetime | None = None
        self.rollback_detected = False

    def sample(self) -> tuple[int, datetime]:
        mono = int(self._monotonic_ns())
        wall = self._wall_clock()
        if wall.tzinfo is None:
            wall = wall.replace(tzinfo=timezone.utc)
        if self._last_mono is not None and mono < self._last_mono:
            self.rollback_detected = True
            raise InvariantViolation("monotonic time rollback detected")
        if self._last_wall is not None and wall < self._last_wall:
            self.rollback_detected = True
            raise InvariantViolation("wall-clock rollback detected")
        self._last_mono, self._last_wall = mono, wall
        return mono, wall

    def health(self) -> dict[str, object]:
        return {"component": self.component_id, "status": "FAILED" if self.rollback_detected else "HEALTHY", "rollback_detected": self.rollback_detected}
