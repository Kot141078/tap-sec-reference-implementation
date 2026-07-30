from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path


def _run_surface(root: Path, tmp_path: Path, *, mode: str = "auto") -> dict:
    output = tmp_path / f"surface-{mode}.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(root / "tools/validate_v032_source_surface.py"),
            str(root),
            "--mode",
            mode,
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    record = json.loads(output.read_text(encoding="utf-8"))
    record["returncode"] = completed.returncode
    record["combined_output"] = completed.stdout + completed.stderr
    return record


def _release_tree(repo_root: Path, tmp_path: Path) -> Path:
    release = tmp_path / "release"
    shutil.copytree(
        repo_root,
        release,
        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc", "*.pyo"),
    )
    qa = {
        "schema_version": 1,
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "run_id": "release-selftest",
        "status": "PASS_LOCAL_PARTIAL_RELEASE",
        "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "fixture_summary": {"total": 42, "pass": 16, "pass_fail_closed": 24, "blocked": 2, "fail": 0},
        "local_gates_passed": ["M4-G00", "M4-G01", "M4-G02", "M4-G03", "M4-G04", "M4-G08", "M4-G09", "M4-G10", "M4-G11", "M4-G12", "M4-G14"],
        "external_blocked_gates": ["M4-G05", "M4-G06", "M4-G07", "M4-G13"],
        "errors": [],
    }
    release_root = {
        "schema_version": 1,
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "release_version": "v0.3.2",
        "source_revision": "v0.3.2.14",
        "run_id": "release-selftest",
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "authoritative_predecessor_run": "katy_m4_" + "20260725_162031",
        "status": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "M4_LOCAL_HOST_BOUNDARY_PASS": True,
        "M4_FULL_PASS": False,
        "public_release_created": True,
        "published": False,
        "promotion_performed": False,
        "predecessor_changed": False,
    }
    source_pin = {
        "schema_version": 1,
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "source_revision": "v0.3.2.14",
        "run_id": "release-selftest",
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "authoritative_predecessor_run": "katy_m4_" + "20260725_162031",
    }
    (release / "QA_REPORT.json").write_text(json.dumps(qa, indent=2) + "\n", encoding="utf-8")
    (release / "RELEASE_ROOT.json").write_text(json.dumps(release_root, indent=2) + "\n", encoding="utf-8")
    (release / "SOURCE_PIN.json").write_text(json.dumps(source_pin, indent=2) + "\n", encoding="utf-8")
    return release


def test_source_surface_auto_detects_current_tree_mode(repo_root: Path, tmp_path: Path):
    release_root = json.loads((repo_root / "RELEASE_ROOT.json").read_text(encoding="utf-8"))
    expected_mode = "release" if bool(release_root.get("public_release_created")) else "candidate"
    result = _run_surface(repo_root, tmp_path)
    assert result["returncode"] == 0, result
    assert result["status"] == "PASS"
    assert result["mode"] == expected_mode


def test_source_surface_auto_detects_truthful_release(repo_root: Path, tmp_path: Path):
    release = _release_tree(repo_root, tmp_path)
    result = _run_surface(release, tmp_path)
    assert result["returncode"] == 0, result
    assert result["status"] == "PASS"
    assert result["mode"] == "release"


def test_release_mode_rejects_published_or_promoted_state(repo_root: Path, tmp_path: Path):
    release = _release_tree(repo_root, tmp_path)
    root_record = json.loads((release / "RELEASE_ROOT.json").read_text(encoding="utf-8"))
    root_record["published"] = True
    (release / "RELEASE_ROOT.json").write_text(json.dumps(root_record, indent=2) + "\n", encoding="utf-8")
    result = _run_surface(release, tmp_path, mode="release")
    assert result["returncode"] != 0
    assert "RELEASE_FORBIDDEN_TRUE:published" in result["errors"]


def test_release_mode_rejects_wrong_predecessor_provenance(repo_root: Path, tmp_path: Path):
    release = _release_tree(repo_root, tmp_path)
    source_pin = json.loads((release / "SOURCE_PIN.json").read_text(encoding="utf-8"))
    source_pin["authoritative_predecessor_run"] = "wrong-predecessor"
    (release / "SOURCE_PIN.json").write_text(json.dumps(source_pin, indent=2) + "\n", encoding="utf-8")
    result = _run_surface(release, tmp_path, mode="release")
    assert result["returncode"] != 0
    assert "RELEASE_PREDECESSOR_PROVENANCE_MISMATCH:SOURCE_PIN.json" in result["errors"]


def test_v03214_protected_execution_registry_is_current(repo_root: Path):
    import hashlib

    record = json.loads(
        (repo_root / "registry/G14_PROTECTED_EXECUTION_SURFACES_v0_3_2_14.json").read_text(encoding="utf-8")
    )
    assert record["source_revision"] == "v0.3.2.14"
    assert len(record["files"]) == 7
    for row in record["files"]:
        path = repo_root / row["path"]
        assert path.is_file()
        assert path.stat().st_size == row["bytes"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
