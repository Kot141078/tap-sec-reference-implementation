from tapsec.kernel import (
    CapabilityBroker,
    ConstitutionStore,
    EmergencyControlPlane,
    MemoryAdmissionGate,
    MetabolicMeter,
    RecoveryController,
    ReviewReleaseAdmissionGate,
    TrustedTimeInterface,
    WitnessSequencer,
)


def test_all_nine_trusted_kernel_components_are_instantiable():
    time = TrustedTimeInterface()
    witness = WitnessSequencer(time)
    components = [
        ConstitutionStore({"zone0": {"runtime_mutable": False}}),
        CapabilityBroker(witness),
        MemoryAdmissionGate(witness),
        witness,
        RecoveryController(witness),
        MetabolicMeter(witness),
        time,
        ReviewReleaseAdmissionGate(witness),
        EmergencyControlPlane(witness),
    ]
    assert {component.component_id for component in components} == {f"TK-{i:02d}" for i in range(1, 10)}
    assert all(component.health()["status"] in {"HEALTHY", "FAILED"} for component in components)
