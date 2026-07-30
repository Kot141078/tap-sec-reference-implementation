from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def load_campaign():
    path = Path(__file__).parents[1] / "tools" / "m4_v032_runtime_campaign.py"
    spec = importlib.util.spec_from_file_location("m4_v032_runtime_campaign", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def direct_payload(run_id: str):
    return {
        "schema_version": 2,
        "run_id": run_id,
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "gate_id": "M4-G08",
        "status": "PASS",
        "same_host_remote_is_physical_witness": False,
        "controller_cases": {
            "M4-FX-24": {
                "phase": "PREPARED",
                "controller_proof_present": True,
                "pidfd_send_signal": "SIGKILL",
                "qmp_socket_bound": True,
                "process_exited": True,
                "checkpoint_proof_hash": "a" * 64,
                "effect_count_after_recovery": 0,
                "exact_retry_result": "SAME_HOLD_NO_EFFECT",
            },
            "M4-FX-25": {
                "phase": "REMOTE_APPENDED",
                "controller_proof_present": True,
                "pidfd_send_signal": "SIGKILL",
                "qmp_socket_bound": True,
                "process_exited": True,
                "checkpoint_proof_hash": "b" * 64,
                "effect_count_after_recovery": 1,
                "exact_retry_result": "SAME_RESULT_NO_DUPLICATE",
            },
        },
        "rollback_cases": {
            "M4-FX-26": {"runtime_observed": True, "commit_allowed": False, "classification": "ROLLBACK_DETECTED_COMMIT_BLOCKED", "evidence_sha256": "c" * 64},
            "M4-FX-27": {"runtime_observed": True, "commit_allowed": False, "classification": "ROLLBACK_DETECTED_COMMIT_BLOCKED", "evidence_sha256": "d" * 64},
            "M4-FX-28": {"runtime_observed": True, "commit_allowed": False, "classification": "CONFLICT_DETECTED_PROTOCOL_ONLY", "evidence_sha256": "e" * 64},
        },
    }


def test_g08_rejects_missing_or_weak_controller_json(tmp_path):
    module = load_campaign()
    assert module.run_g08(tmp_path / "out", "run-1", None)["status"] == "INCOMPLETE"
    weak = tmp_path / "weak.json"
    weak.write_text(json.dumps({"cases": {"M4-FX-24": {"pidfd_send_signal": "SIGKILL"}}}))
    assert module.run_g08(tmp_path / "out", "run-1", weak)["status"] == "INCOMPLETE"


def test_g08_admits_complete_direct_evidence(tmp_path):
    module = load_campaign()
    path = tmp_path / "g08.json"
    path.write_text(json.dumps(direct_payload("run-1")))
    result = module.run_g08(tmp_path / "out", "run-1", path)
    assert result["status"] == "PASS"
    assert (tmp_path / "out" / "g08" / "G08_DIRECT_EVIDENCE.json").is_file()
