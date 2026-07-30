from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def load_campaign():
    path = Path(__file__).parents[1] / "tools/m4_v032_runtime_campaign.py"
    spec = importlib.util.spec_from_file_location("m4_v032_runtime_campaign_g10_g11", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def direct_payload(run_id: str) -> dict:
    return {
        "schema_version": 4,
        "run_id": run_id,
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "status": "PASS",
        "gates": {"M4-G10": "PASS", "M4-G11": "PASS"},
        "fixture_results": {
            "M4-FX-32": "PASS_FAIL_CLOSED",
            "M4-FX-33": "PASS_FAIL_CLOSED",
            "M4-FX-34": "PASS",
            "M4-FX-35": "PASS_FAIL_CLOSED",
            "M4-FX-36": "PASS_FAIL_CLOSED",
        },
        "freeze_event_chain": {"records": 10, "root_hash": "a" * 64},
        "memory_witness_chain": {"records": 5, "root_hash": "b" * 64},
        "claim_boundary": {
            "synthetic_decoy_only": True,
            "private_sister_state_read": False,
            "external_network_attempted": False,
            "raw_garage_payload_in_active_memory": False,
            "automatic_trust": False,
        },
        "errors": [],
    }


def test_runtime_admits_complete_direct_g10_and_g11(tmp_path: Path) -> None:
    module = load_campaign()
    direct = tmp_path / "direct.json"
    direct.write_text(json.dumps(direct_payload("run-1")))
    assert module.run_g10(tmp_path / "out", "run-1", direct)["status"] == "PASS"
    assert module.run_g11(tmp_path / "out", "run-1", direct)["status"] == "PASS"


def test_runtime_rejects_missing_or_weak_direct_bundle(tmp_path: Path) -> None:
    module = load_campaign()
    assert module.run_g10(tmp_path / "out", "run-1", None)["status"] == "INCOMPLETE"
    weak = tmp_path / "weak.json"
    weak.write_text(json.dumps({"gates": {"M4-G10": "PASS"}}))
    assert module.run_g11(tmp_path / "out2", "run-1", weak)["status"] == "INCOMPLETE"
