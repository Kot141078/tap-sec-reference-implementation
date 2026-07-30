from pathlib import Path


def text(name: str) -> str:
    return (Path(__file__).parents[1] / "deploy/systemd" / name).read_text()


def test_freeze_unit_is_live_af_unix_and_owner_pinned() -> None:
    unit = text("katy-freeze.service.template")
    for token in ("tapsec.m4.g10_service", "--owner-public-key", "RestrictAddressFamilies=AF_UNIX", "ProtectClock=yes", "NoNewPrivileges=yes"):
        assert token in unit


def test_adapter_and_memory_gate_are_narrow_services() -> None:
    adapter = text("katy-mutation-adapter.service.template")
    memory = text("katy-memory-gate.service.template")
    assert "IPAddressDeny=any" in adapter and "IPAddressAllow=localhost" in adapter
    assert "tapsec.m4.g11_memory_gate" in memory
    assert "RestrictAddressFamilies=AF_UNIX" in memory
    assert "--garage-uid 33010" in memory


def test_sysusers_separate_freeze_adapter_and_garage_identities() -> None:
    sysusers = text("katy-sysusers.conf.template")
    for token in ("katy-freeze 33008", "katy-runtime-adapter 33009", "katy-garage 33010", "katy-freeze-rpc", "katy-memory-gate-rpc"):
        assert token in sysusers
