#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path

import yaml

from tapsec.ipc.protocol import IPCRequest, IPCResponse, PROTOCOL_VERSION
from tapsec.services.config import ServiceConfig


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    invariants = yaml.safe_load((root / "registry/hard_invariants.yaml").read_text())
    fixtures = yaml.safe_load((root / "registry/fixture_candidates.yaml").read_text())
    controls = yaml.safe_load((root / "registry/controls.yaml").read_text())
    topology = yaml.safe_load((root / "registry/m2_service_topology.yaml").read_text())
    inv_ids = {row["id"] for row in invariants["invariants"]}
    fixture_ids = {row["id"] for row in fixtures["fixtures"]}
    control_ids = {row["id"] for row in controls["controls"]}
    cases = {
        "protocol_v2": PROTOCOL_VERSION == "tap-ipc-2",
        "request_has_asymmetric_signature": "signature" in IPCRequest.model_fields and "mac" not in IPCRequest.model_fields,
        "response_has_asymmetric_signature": "signature" in IPCResponse.model_fields and "mac" not in IPCResponse.model_fields,
        "service_config_has_response_private_key": "response_signing_key_path" in ServiceConfig.model_fields,
        "topology_has_four_services": set(topology["services"]) == {"witness", "state", "authority", "memory"},
        "transport_is_unix_only": topology["transport"] == "AF_UNIX" and topology["network_listener"] is False,
        "process_only_not_a3a4": topology["claim_boundary"]["a3_independence"] is False and topology["claim_boundary"]["a4_independence"] is False,
        "m2_invariants_registered": {f"HARD-{n}" for n in range(45, 62)}.issubset(inv_ids),
        "m2_fixtures_registered": {f"FX-{n}" for n in range(106, 128)}.issubset(fixture_ids),
        "m2_controls_registered": {
            "CTRL-MULTIPROCESS-BOUNDARY", "CTRL-AUTHENTICATED-IPC",
            "CTRL-SERVICE-RESPONSE-SIGNATURE", "CTRL-IPC-REPLAY-GUARD",
            "CTRL-EXTERNAL-WITNESS-RECEIPT", "CTRL-PERSISTENT-CSTATE",
            "CTRL-SERVICE-RECOVERY-HOLD", "CTRL-ROLE-BOUND-RPC",
            "CTRL-M2-KEY-CUSTODY",
        }.issubset(control_ids),
    }
    record = {
        "status": "PASS" if all(cases.values()) else "FAIL",
        "evidence_class": "E2_SYNTHETIC_CONTRACT_INSPECTION",
        "cases": cases,
        "claim_boundary": {
            "separate_processes": True,
            "separate_writable_databases": True,
            "separate_os_accounts": False,
            "hostile_kernel_resistance": False,
            "a3_a4_independence": False,
        },
    }
    out = root / "evidence/m2_contract_check.json"
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
