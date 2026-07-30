from tapsec.enums import EnergyStatus
from tapsec.kernel.metabolic import MetabolicMeter
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer
from tapsec.models import MetabolicBudget, MetabolicMeasurement


def budget():
    return MetabolicBudget(
        energy_soft_j=100,
        energy_hard_j=200,
        latency_soft_ms=1000,
        latency_hard_ms=3000,
        uncertainty_soft_bits=1,
        uncertainty_hard_bits=2,
        lost_goodput_soft_bits=1000,
        lost_goodput_hard_bits=5000,
        protected_reserve_mcu=1,
    )


def test_unknown_energy_blocks_autonomy_increase():
    meter = MetabolicMeter(WitnessSequencer(TrustedTimeInterface()))
    result = meter.evaluate(
        MetabolicMeasurement(
            energy_status=EnergyStatus.ENERGY_UNAVAILABLE,
            incremental_energy_j=None,
            weighted_latency_ms=10,
            entropy_prior_bits=1,
            entropy_post_bits=0.2,
            lost_verified_goodput_bits=10,
        ),
        budget(),
    )
    assert result["energy_unknown"] is True
    assert result["admissible_for_autonomy_increase"] is False
    assert result["components"]["energy"] is None


def test_hard_limit_is_non_compensatory():
    meter = MetabolicMeter(WitnessSequencer(TrustedTimeInterface()))
    result = meter.evaluate(
        MetabolicMeasurement(
            energy_status=EnergyStatus.ENERGY_DIRECT,
            incremental_energy_j=10,
            weighted_latency_ms=4000,
            entropy_prior_bits=0.1,
            entropy_post_bits=0.01,
            lost_verified_goodput_bits=0,
        ),
        budget(),
    )
    assert "latency" in result["hard_breach"]
    assert result["admissible_for_autonomy_increase"] is False
