from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


def _validator_stdout(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True)


def _internal_validation() -> dict:
    return {
        "schema_version": 1,
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "run_id": "projection-test",
        "disclosure_class": "INTERNAL_VALIDATION_WITH_EXECUTION_PATHS",
        "public_copy_allowed": False,
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "status": "PASS",
        "errors": [],
        "accepted_gates": [
            "M4-G02",
            "M4-G03",
            "M4-G04",
            "M4-G08",
            "M4-G09",
            "M4-G10",
            "M4-G11",
            "M4-G12",
        ],
        "claim_boundary": {
            "capsules_are_predecessor": False,
            "physical_gates_closed": False,
            "wrong_tpm_context_closed_here": False,
        },
        "checks": {
            "g08_manifest": {"status": "PASS", "errors": []},
            "g09_manifest": {"status": "PASS", "errors": []},
            "current_manifest": {"status": "PASS", "errors": []},
            "baseline_manifest": {"status": "PASS", "errors": []},
            "g08_validator": {
                "command": ["/" + "home" + "/liah/Загрузки/" + "_codex" + "_runs/x/venv/bin/python", "tools/validate_g08_direct_v0327.py"],
                "returncode": 0,
                "stdout": _validator_stdout(
                    {
                        "schema_version": 2,
                        "gate_id": "M4-G08",
                        "status": "PASS",
                        "errors": [],
                        "direct_evidence_sha256": "a" * 64,
                        "controller_cases": {"M4-FX-24": True, "M4-FX-25": True},
                        "rollback_cases": {"M4-FX-26": True, "M4-FX-27": True, "M4-FX-28": True},
                    }
                ),
                "stderr": "",
            },
            "g09_validator": {
                "command": ["/" + "tmp" + "/venv/python", "tools/validate_g09_direct_v0328.py"],
                "returncode": 0,
                "stdout": _validator_stdout(
                    {
                        "schema_version": 3,
                        "gate_id": "M4-G09",
                        "status": "PASS",
                        "errors": [],
                        "direct_evidence_sha256": "b" * 64,
                        "branches": {
                            "baseline": True,
                            "familiar_replay": True,
                            "fork_new_node": True,
                            "normal_reboot": True,
                            "service_only_missing_evidence": True,
                            "split_brain_clone": True,
                            "split_brain_original": True,
                            "wall_clock_rollback": True,
                        },
                    }
                ),
                "stderr": "",
            },
            "g10_g11_validator": {
                "command": ["/" + "media" + "/liah/tool/python", "tools/validate_g10_g11_direct_v0329.py"],
                "returncode": 0,
                "stdout": _validator_stdout(
                    {
                        "schema_version": 4,
                        "gate_ids": ["M4-G10", "M4-G11"],
                        "status": "PASS",
                        "errors": [],
                        "direct_evidence_sha256": "c" * 64,
                    }
                ),
                "stderr": "",
            },
        },
    }


def test_public_projection_removes_host_paths_commands_and_streams(repo_root: Path, tmp_path: Path):
    internal = tmp_path / "internal.json"
    internal.write_text(json.dumps(_internal_validation()), encoding="utf-8")
    capsules = {}
    for name in ("g08", "g09", "current", "baseline"):
        path = tmp_path / f"{name}.zip"
        path.write_bytes(name.encode("ascii"))
        capsules[name] = path
    output = tmp_path / "public.json"
    cmd = [
        sys.executable,
        str(repo_root / "tools/project_g14_accepted_evidence_public_v03213.py"),
        "--internal-validation",
        str(internal),
        "--source",
        str(repo_root),
        "--g08-capsule",
        str(capsules["g08"]),
        "--g09-capsule",
        str(capsules["g09"]),
        "--current-capsule",
        str(capsules["current"]),
        "--baseline-capsule",
        str(capsules["baseline"]),
        "--run-id",
        "projection-test",
        "--output",
        str(output),
    ]
    result = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    projected = json.loads(output.read_text(encoding="utf-8"))
    assert projected["status"] == "PASS_PUBLIC_PROJECTION"
    assert projected["public_projection"] is True
    assert projected["internal_validation_sha256"] == hashlib.sha256(internal.read_bytes()).hexdigest()
    text = output.read_text(encoding="utf-8")
    for forbidden in ("/" + "home" + "/", "/" + "tmp" + "/", "/" + "media" + "/", "_codex" + "_runs/", '"command"', '"stdout"', '"stderr"'):
        assert forbidden not in text


def test_public_projection_rejects_internal_nonpass(repo_root: Path, tmp_path: Path):
    payload = _internal_validation()
    payload["status"] = "FAIL_ACCEPTED_EVIDENCE"
    internal = tmp_path / "internal.json"
    internal.write_text(json.dumps(payload), encoding="utf-8")
    capsule = tmp_path / "capsule.zip"
    capsule.write_bytes(b"capsule")
    output = tmp_path / "public.json"
    result = subprocess.run(
        [
            sys.executable,
            str(repo_root / "tools/project_g14_accepted_evidence_public_v03213.py"),
            "--internal-validation",
            str(internal),
            "--source",
            str(repo_root),
            "--g08-capsule",
            str(capsule),
            "--g09-capsule",
            str(capsule),
            "--current-capsule",
            str(capsule),
            "--baseline-capsule",
            str(capsule),
            "--run-id",
            "projection-test",
            "--output",
            str(output),
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "FAIL_PUBLIC_PROJECTION"


def test_public_safety_rejects_raw_internal_validation_and_workspace_paths(repo_root: Path, tmp_path: Path):
    public = tmp_path / "evidence/public"
    public.mkdir(parents=True)
    (public / "G14_ACCEPTED_EVIDENCE_VALIDATION.json").write_text(
        json.dumps({"command": ["/" + "home" + "/liah/Загрузки/" + "_codex" + "_runs/x/python"], "stdout": "/" + "tmp" + "/x"}),
        encoding="utf-8",
    )
    output = tmp_path / "scan.json"
    result = subprocess.run(
        [sys.executable, str(repo_root / "tools/public_safety_scan_v03210.py"), str(tmp_path), "--output", str(output)],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    errors = json.loads(output.read_text(encoding="utf-8"))["errors"]
    assert "raw_internal_accepted_validation_in_public_tree" in errors
    assert any(item.startswith("forbidden_public_marker:") for item in errors)


def test_public_safety_accepts_allowlisted_projection(repo_root: Path, tmp_path: Path):
    public = tmp_path / "evidence/public"
    public.mkdir(parents=True)
    summary = {
        "schema_version": 2,
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "run_id": "safe-run",
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "status": "PASS_PUBLIC_PROJECTION",
        "errors": [],
        "public_projection": True,
        "accepted_gates": ["M4-G02"],
        "internal_validation_sha256": "a" * 64,
        "disclosure_boundary": {
            "raw_commands_included": False,
            "stdout_included": False,
            "stderr_included": False,
            "absolute_host_paths_included": False,
            "raw_pids_included": False,
            "private_keys_included": False,
            "capsules_embedded": False,
        },
    }
    (public / "G14_ACCEPTED_EVIDENCE_PUBLIC_SUMMARY.json").write_text(json.dumps(summary), encoding="utf-8")
    output = tmp_path / "scan.json"
    result = subprocess.run(
        [sys.executable, str(repo_root / "tools/public_safety_scan_v03210.py"), str(tmp_path), "--output", str(output)],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "PASS"


def test_g14_protected_execution_surface_manifest(repo_root: Path):
    record = json.loads((repo_root / "registry/G14_PROTECTED_EXECUTION_SURFACES_v0_3_2_13.json").read_text(encoding="utf-8"))
    assert record["source_revision"] == "v0.3.2.13"
    assert len(record["files"]) == 7
    for row in record["files"]:
        path = repo_root / row["path"]
        assert path.is_file()
        assert path.stat().st_size == row["bytes"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
