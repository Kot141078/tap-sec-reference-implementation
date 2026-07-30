import json
import subprocess
import sys
from pathlib import Path


def test_v03_required_source_surface(repo_root: Path):
    validator = repo_root / "tools/validate_v03_source_surface.py"
    result = subprocess.run([sys.executable, str(validator), str(repo_root)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_merge_requires_exact_fixture_coverage(repo_root: Path, tmp_path: Path):
    rows = []
    for index in range(1, 43):
        fixture_id = f"M4-FX-{index:02d}"
        status = "BLOCKED" if fixture_id in {"M4-FX-14", "M4-FX-38"} else "PASS"
        row = {"id": fixture_id, "status": status}
        if status == "BLOCKED":
            row["block_class"] = "EXTERNAL"
        rows.append(row)
    source = tmp_path / "batch.json"
    output = tmp_path / "merged.json"
    source.write_text(json.dumps({"fixtures": rows}), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(repo_root / "tools/merge_m4_fixture_results.py"), str(source), "--output", str(output), "--run-id", "run-1"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    merged = json.loads(output.read_text())
    assert merged["summary"]["total"] == 42
