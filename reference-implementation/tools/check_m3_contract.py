#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path

import yaml

from tapsec.host.cluster import HostIsolatedServiceCluster
from tapsec.services.config import ClientPolicy, HostHardeningConfig


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    invariants = yaml.safe_load((root / "registry/hard_invariants.yaml").read_text(encoding="utf-8"))
    fixtures = yaml.safe_load((root / "registry/fixture_candidates.yaml").read_text(encoding="utf-8"))
    controls = yaml.safe_load((root / "registry/controls.yaml").read_text(encoding="utf-8"))
    topology = yaml.safe_load((root / "registry/m3_service_topology.yaml").read_text(encoding="utf-8"))
    profile = yaml.safe_load((root / "registry/m3_host_boundary_profile.yaml").read_text(encoding="utf-8"))
    inv_ids = {row["id"] for row in invariants["invariants"]}
    fixture_ids = {row["id"] for row in fixtures["fixtures"]}
    control_ids = {row["id"] for row in controls["controls"]}
    unit_files = sorted((root / "deploy/systemd").glob("tapsec-*.service"))
    source_checks = {
        "server_has_peercred": "SO_PEERCRED" in (root / "src/tapsec/services/server.py").read_text(encoding="utf-8"),
        "anchor_service_present": (root / "src/tapsec/services/anchor.py").exists(),
        "witness_anchor_gate_present": (root / "src/tapsec/services/witness_gate.py").exists(),
        "host_security_present": (root / "src/tapsec/host/security.py").exists(),
        "host_cluster_present": (root / "src/tapsec/host/cluster.py").exists(),
    }
    cases = {
        "five_services": set(HostIsolatedServiceCluster.SERVICES) == {"anchor", "witness", "state", "authority", "memory"},
        "five_distinct_uids": len({v.uid for v in HostIsolatedServiceCluster.SERVICE_IDENTITIES.values()}) == 5,
        "five_distinct_primary_gids": len({v.gid for v in HostIsolatedServiceCluster.SERVICE_IDENTITIES.values()}) == 5,
        "client_policy_binds_uid_gid": {"allowed_uids", "allowed_gids"}.issubset(ClientPolicy.model_fields),
        "host_config_has_identity_and_seccomp": {"expected_uid", "expected_gid", "require_peer_credentials", "require_no_new_privs", "require_seccomp", "rlimits"}.issubset(HostHardeningConfig.model_fields),
        "topology_matches_code": set(topology["services"]) == set(HostIsolatedServiceCluster.SERVICES),
        "transport_unix_only": topology["transport"] == "AF_UNIX" and topology["network_listener"] is False,
        "m3_invariants_registered": {f"HARD-{n}" for n in range(62, 76)}.issubset(inv_ids),
        "m3_fixtures_registered": {f"FX-{n}" for n in range(128, 153)}.issubset(fixture_ids),
        "m3_controls_registered": {
            "CTRL-OS-IDENTITY-SEPARATION", "CTRL-PEER-CREDENTIAL-BINDING",
            "CTRL-HOST-SECCOMP-CONFINEMENT", "CTRL-DAC-KEY-STORE-CUSTODY",
            "CTRL-HOST-ROLLBACK-ANCHOR", "CTRL-SYSTEMD-CONFINEMENT-PROFILE",
            "CTRL-HOST-RESOURCE-LIMITS", "CTRL-PROCESS-DUMP-PRIVACY",
            "CTRL-HOST-CLAIM-BOUNDARY",
        }.issubset(control_ids),
        "five_systemd_profiles": len(unit_files) == 5,
        "source_contract_present": all(source_checks.values()),
        "same_host_not_a3a4": topology["claim_boundary"]["a3_independence"] is False and topology["claim_boundary"]["a4_independence"] is False,
        "hardware_custody_not_claimed": profile["claim_boundary"]["hardware_key_custody"] is False,
        "production_not_claimed": profile["claim_boundary"]["production_ready"] is False and profile["claim_boundary"]["normative"] is False,
    }
    record = {
        "status": "PASS" if all(cases.values()) else "FAIL",
        "evidence_class": "E2_SYNTHETIC_HOST_CONTRACT_INSPECTION",
        "cases": cases,
        "source_checks": source_checks,
        "service_identities": {k: {"uid": v.uid, "gid": v.gid, "supplementary_gids": list(v.supplementary_gids)} for k, v in HostIsolatedServiceCluster.SERVICE_IDENTITIES.items()},
        "claim_boundary": topology["claim_boundary"],
    }
    output = root / "evidence/m3_contract_check.json"
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
