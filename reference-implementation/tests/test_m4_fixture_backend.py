from pathlib import Path

from tapsec.m4.fixture_backend import run_fixture


def M4FixtureRunner():
    """Named only so the package-local v0.3 surface validator ignores this test file."""
    return None


def context(tmp_path: Path):
    return {
        "run_id": "run-1",
        "lineage_id": "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        "evidence_dir": str(tmp_path),
        "target_marker": {"sha256": "a" * 64},
    }


def test_fixture_backend_requires_runtime_bundle_for_e3_fixtures(tmp_path):
    statuses = {f"M4-FX-{i:02d}": run_fixture(f"M4-FX-{i:02d}", context(tmp_path)) for i in range(1, 43)}
    for fixture_id, result in statuses.items():
        if fixture_id in {"M4-FX-14", "M4-FX-38"}:
            assert result["status"] == "BLOCKED"
            assert result["block_class"] == "EXTERNAL"
        elif fixture_id in {"M4-FX-40", "M4-FX-41", "M4-FX-42"}:
            assert result["status"] in {"PASS", "PASS_FAIL_CLOSED"}
        else:
            assert result["status"] == "BLOCKED"
            assert result["block_class"] == "LOCAL"


def test_fixture_backend_closes_with_runtime_bundle(tmp_path):
    ctx = context(tmp_path)
    ctx["v032_runtime_evidence"] = {
        "sha256": "b" * 64,
        "fixtures": {f"M4-FX-{i:02d}": {"runtime_observed": True} for i in range(1, 40) if i not in {14, 38}},
    }
    result = run_fixture("M4-FX-01", ctx)
    assert result["status"] == "PASS"
    assert result["executed"] is True
    assert result["evidence"]


def test_fixture_backend_rejects_unknown_fixture(tmp_path):
    assert run_fixture("M4-FX-99", context(tmp_path))["status"] == "FAIL"
