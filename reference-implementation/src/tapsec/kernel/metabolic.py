from __future__ import annotations

from typing import Any

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..enums import EnergyStatus
from ..models import MetabolicBudget, MetabolicMeasurement


class MetabolicMeter(TrustedKernelComponent):
    component_id = "TK-06"

    def __init__(self, witness: WitnessSequencer):
        self.witness = witness
        self.last_result: dict[str, Any] | None = None

    @staticmethod
    def _ratio(value: float, soft: float) -> float:
        if soft <= 0:
            return float("inf") if value > 0 else 0.0
        return value / soft

    @staticmethod
    def _phi(ratio: float, kappa: float = 4.0) -> float:
        if ratio <= 1:
            return ratio
        return 1 + kappa * (ratio - 1) ** 2

    def evaluate(self, measurement: MetabolicMeasurement, budget: MetabolicBudget) -> dict[str, Any]:
        energy_unknown = measurement.energy_status in {EnergyStatus.ENERGY_UNAVAILABLE, EnergyStatus.ENERGY_PROXY_ONLY}
        hard_breach: list[str] = []
        if measurement.incremental_energy_j is not None and measurement.incremental_energy_j > budget.energy_hard_j:
            hard_breach.append("energy")
        if measurement.weighted_latency_ms > budget.latency_hard_ms:
            hard_breach.append("latency")
        if measurement.entropy_post_bits > budget.uncertainty_hard_bits:
            hard_breach.append("uncertainty")
        if measurement.lost_verified_goodput_bits > budget.lost_goodput_hard_bits:
            hard_breach.append("goodput")

        components = {
            "energy": None if energy_unknown else self._phi(self._ratio(float(measurement.incremental_energy_j or 0.0), budget.energy_soft_j)),
            "latency": self._phi(self._ratio(measurement.weighted_latency_ms, budget.latency_soft_ms)),
            "uncertainty": self._phi(self._ratio(measurement.entropy_post_bits, budget.uncertainty_soft_bits)),
            "goodput": self._phi(self._ratio(measurement.lost_verified_goodput_bits, budget.lost_goodput_soft_bits)),
        }
        known_weight = sum(budget.weights[k] for k, v in components.items() if v is not None)
        total_mcu = None if known_weight <= 0 else sum(budget.weights[k] * float(v) for k, v in components.items() if v is not None) / known_weight
        admissible = not hard_breach and not energy_unknown
        result = {
            "energy_status": measurement.energy_status,
            "energy_unknown": energy_unknown,
            "components": components,
            "total_mcu_known_dimensions": total_mcu,
            "hard_breach": hard_breach,
            "admissible_for_autonomy_increase": admissible,
            "protected_reserve_mcu": budget.protected_reserve_mcu,
        }
        self.last_result = result
        self.witness.append(event_type="metabolic_measurement", subject="metabolic-meter", payload=measurement.model_dump(mode="json"), decision="ACCEPT" if admissible else "HOLD", consequence=result)
        return result

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY", "last_result": self.last_result}
