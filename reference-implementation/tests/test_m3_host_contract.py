from pathlib import Path

import yaml

from tapsec.host.cluster import HostIsolatedServiceCluster
from tapsec.services.config import ClientPolicy, HostHardeningConfig


def test_m3_distinct_numeric_identities():
    identities = HostIsolatedServiceCluster.SERVICE_IDENTITIES
    assert set(identities) == {"anchor", "witness", "state", "authority", "memory"}
    assert len({item.uid for item in identities.values()}) == 5
    assert len({item.gid for item in identities.values()}) == 5


def test_m3_config_contract_has_peer_and_host_guards():
    assert {"allowed_uids", "allowed_gids"}.issubset(ClientPolicy.model_fields)
    assert {
        "expected_uid", "expected_gid", "require_peer_credentials",
        "require_no_new_privs", "require_seccomp", "rlimits",
    }.issubset(HostHardeningConfig.model_fields)


def test_m3_registry_claim_boundary(repo_root: Path):
    profile = yaml.safe_load((repo_root / "registry/m3_host_boundary_profile.yaml").read_text())
    claim = profile["claim_boundary"]
    assert claim["a3_independence"] is False
    assert claim["a4_independence"] is False
    assert claim["hostile_root_resistance"] is False
    assert claim["hardware_key_custody"] is False
    assert claim["production_ready"] is False
