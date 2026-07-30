from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


def _load_runtime(repo_root: Path):
    path = repo_root / "tools" / "m4_v032_runtime_campaign.py"
    spec = importlib.util.spec_from_file_location("katy_m4_runtime_v0325", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_source_unit_tests_do_not_execute_setpriv_clear_groups(repo_root: Path):
    text = (repo_root / "tests/test_g03_runtime_harness_v0324.py").read_text(encoding="utf-8")
    assert "def _actor_command" not in text
    assert "subprocess.run(\n        _actor_command" not in text
    assert "_run_actor_batch_in_process" in text


def test_guest_identity_transition_preflight_accepts_exact_empty_groups(repo_root: Path, monkeypatch, tmp_path: Path):
    runtime = _load_runtime(repo_root)
    monkeypatch.setattr(runtime, "run_command", lambda *_a, **_k: {
        "timed_out": False,
        "returncode": 0,
        "stdout": json.dumps({"resuid": [35000, 35000, 35000], "resgid": [35000, 35000, 35000], "groups": [], "no_new_privs": 1}),
        "stderr": "",
        "stderr_tail": "",
        "stdout_sha256": "0" * 64,
        "duration_seconds": 0.01,
        "timeout_cleanup": None,
    })
    monkeypatch.setattr(runtime, "require_setpriv", lambda: "/usr/bin/setpriv")
    result = runtime.run_g03_identity_transition_preflight(
        tmp_path, {"service": "anchor", "uid": 35000, "gid": 35000}
    )
    assert result["status"] == "PASS"
    record = json.loads((tmp_path / "identity_transition_preflight.json").read_text(encoding="utf-8"))
    assert record["observed"]["groups"] == []


def test_guest_identity_transition_preflight_rejects_supplementary_groups(repo_root: Path, monkeypatch, tmp_path: Path):
    runtime = _load_runtime(repo_root)
    monkeypatch.setattr(runtime, "run_command", lambda *_a, **_k: {
        "timed_out": False,
        "returncode": 0,
        "stdout": json.dumps({"resuid": [35000, 35000, 35000], "resgid": [35000, 35000, 35000], "groups": [1000], "no_new_privs": 1}),
        "stderr": "",
        "stderr_tail": "",
        "stdout_sha256": "0" * 64,
        "duration_seconds": 0.01,
        "timeout_cleanup": None,
    })
    monkeypatch.setattr(runtime, "require_setpriv", lambda: "/usr/bin/setpriv")
    result = runtime.run_g03_identity_transition_preflight(
        tmp_path, {"service": "anchor", "uid": 35000, "gid": 35000}
    )
    assert result["status"] == "INCOMPLETE"
    assert result["reason"] == "G03_IDENTITY_TRANSITION_SUPPLEMENTARY_GROUPS_PRESENT"
