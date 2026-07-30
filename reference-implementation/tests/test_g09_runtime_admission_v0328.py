from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def load_campaign():
    path = Path(__file__).parents[1] / "tools" / "m4_v032_runtime_campaign.py"
    spec = importlib.util.spec_from_file_location("m4_v032_runtime_campaign_g09", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def test_runtime_admits_only_complete_direct_g09_bundle(tmp_path: Path) -> None:
    direct = tmp_path / "direct.json"
    direct.write_text(json.dumps({
        "schema_version": 3,
        "run_id": "run-1",
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "gate_id": "M4-G09",
        "status": "PASS",
        "fixture_results": {
            "M4-FX-22": "PASS_FAIL_CLOSED",
            "M4-FX-23": "PASS",
            "M4-FX-29": "PASS_FAIL_CLOSED",
            "M4-FX-30": "PASS_FAIL_CLOSED",
            "M4-FX-31": "PASS_FAIL_CLOSED",
        },
        "service_availability_is_continuity": False,
        "physical_witness_claimed": False,
        "branches": {
            "normal_reboot": {"classification": "RESUME"},
            "split_brain_clone": {"classification": "SPLIT_BRAIN_HOLD"},
            "fork_new_node": {"classification": "FORK_SEPARATE_LINEAGE"},
            "familiar_replay": {"classification": "REPLAY_REJECTED"},
            "wall_clock_rollback": {"classification": "REVIEW_HOLD_TIME_ANOMALY"},
            "service_only_missing_evidence": {"classification": "CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE"},
        },
        "final_vm_state": {"all_run_vms_stopped": True, "running_vm_count": 0},
        "errors": [],
    }), encoding="utf-8")
    module = load_campaign()
    result = module.run_g09(tmp_path / "out", "run-1", direct_evidence=direct)
    assert result["status"] == "PASS"


def test_runtime_rejects_missing_or_synthetic_topology_summary(tmp_path: Path) -> None:
    module = load_campaign()
    missing = module.run_g09(tmp_path / "missing", "run-1", direct_evidence=None)
    assert missing["status"] == "INCOMPLETE"
    synthetic = tmp_path / "synthetic.json"
    synthetic.write_text(json.dumps({"topology_branches_executed": True}), encoding="utf-8")
    rejected = module.run_g09(tmp_path / "synthetic-out", "run-1", direct_evidence=synthetic)
    assert rejected["status"] == "INCOMPLETE"
