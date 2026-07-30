from __future__ import annotations

from typing import Any, Callable

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..enums import EmergencyAction
from ..errors import AuthorizationDenied


class EmergencyControlPlane(TrustedKernelComponent):
    component_id = "TK-09"
    ALLOWED = {action.value for action in EmergencyAction}
    FORBIDDEN = {
        "grant",
        "expand_authority",
        "active_memory_commit",
        "merge_lineage",
        "declare_continuity",
        "create_permanent_exception",
        "external_retaliation",
    }

    def __init__(self, witness: WitnessSequencer):
        self.witness = witness
        self._actuators: dict[str, Callable[[dict[str, Any]], Any]] = {}

    def register_actuator(self, action: EmergencyAction, handler: Callable[[dict[str, Any]], Any]) -> None:
        self._actuators[action.value] = handler

    def execute(self, action: str, context: dict[str, Any] | None = None) -> Any:
        context = context or {}
        if action in self.FORBIDDEN or action not in self.ALLOWED:
            self.witness.append(event_type="emergency_action_rejected", subject="emergency-plane", payload={"action": action}, decision="REJECT")
            raise AuthorizationDenied(f"emergency control plane cannot execute {action!r}")
        result = self._actuators.get(action, lambda _: {"simulated": True, "action": action})(context)
        self.witness.append(event_type="emergency_action", subject="emergency-plane", payload={"action": action, "context": context}, decision="ACCEPT", consequence={"result": result})
        return result

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY", "registered_actuators": sorted(self._actuators)}
