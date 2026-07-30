from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_runner(repo_root: Path):
    path = repo_root / "tools/run_tlc.py"
    spec = importlib.util.spec_from_file_location("katy_m4_run_tlc", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_runner_targets_primary_m4_and_does_not_use_newer_dumptrace(repo_root: Path):
    text = (repo_root / "tools/run_tlc.py").read_text(encoding="utf-8")
    assert "M4_ExternalAnchoredCommit.tla" in text
    assert 'primary=True' in text
    # The v1.7.4 command construction must not contain the newer CLI token.
    assert '"-dumpTrace",' not in text
    assert "bee4a54f3ee3d4afc347c3240ec2d9e93b075104" in text
    assert "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88" in text


def test_intentional_terminal_states_are_explicit_without_globally_suppressing_deadlocks(repo_root: Path):
    m2 = (repo_root / "formal/M2_WitnessedCommit.tla").read_text(encoding="utf-8")
    assert "TerminalHold ==" in m2
    assert r'phase \in {"COMMITTED", "ABORTED"}' in m2
    assert r"\/ TerminalHold" in m2
    m3 = (repo_root / "formal/M3_HostAnchoredCommit.tla").read_text(encoding="utf-8")
    assert "TerminalHold ==" in m3
    assert r'phase \in {"HOLD", "DEGRADED", "COMMITTED"}' in m3
    assert r"\/ TerminalHold" in m3
    for name in ("M2_Safe.cfg", "M2_Unsafe.cfg", "M3_Safe.cfg", "M3_Unsafe.cfg"):
        text = (repo_root / "formal" / name).read_text(encoding="utf-8")
        assert "CHECK_DEADLOCK FALSE" not in text
    # The historical primary M4 model keeps its already-validated explicit config policy.
    for name in ("M4_Safe.cfg", "M4_Unsafe.cfg"):
        assert "CHECK_DEADLOCK FALSE" in (repo_root / "formal" / name).read_text(encoding="utf-8")


def test_fx13_active_derivative_has_valid_unchanged_layout(repo_root: Path):
    lines = (repo_root / "formal/FX13_FamiliarReplay.tla").read_text(encoding="utf-8").splitlines()
    in_block = False
    closings = 0
    for line in lines:
        if "/\\ UNCHANGED <<" in line:
            in_block = True
            continue
        if in_block and line.strip() == ">>":
            assert len(line) - len(line.lstrip(" ")) >= 8
            closings += 1
            in_block = False
    assert closings == 6
    assert not in_block


def test_classifier_rejects_option_error_as_counterexample(repo_root: Path):
    runner = _load_runner(repo_root)
    case = next(row for row in runner.MODEL_CASES if row.primary)
    result = {
        "returncode": 1,
        "stdout": "Error: unrecognized option: -dumpTrace",
        "stderr": "",
        "timed_out": False,
    }
    classified = runner.classify_unsafe(result, case)
    assert classified["pass"] is False
    assert classified["failure_class"] == "TLC_OPTION_INCOMPATIBLE"


def test_classifier_accepts_only_expected_invariant_and_action(repo_root: Path):
    runner = _load_runner(repo_root)
    case = next(row for row in runner.MODEL_CASES if row.primary)
    text = """Error: Invariant CommitRequiresValidLocalAndRequiredRemoteWitness is violated.\nState 1: <Initial predicate>\nState 2: <UnsafeCommitWithoutWitness line 1, col 1 to line 1, col 2 of module M4_ExternalAnchoredCommit>\n13 states generated, 13 distinct states found, 10 states left on queue.\nThe depth of the complete state graph search is 3.\n"""
    result = {"returncode": 12, "stdout": text, "stderr": "", "timed_out": False}
    classified = runner.classify_unsafe(result, case)
    assert classified["pass"] is True
    assert classified["violated_invariant"] == "CommitRequiresValidLocalAndRequiredRemoteWitness"
    assert "UnsafeCommitWithoutWitness" in classified["trace_actions"]


def test_safe_deadlock_is_typed_failure_not_invariant_counterexample(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {
        "returncode": 11,
        "stdout": "Error: Deadlock reached.\n15 states generated, 14 distinct states found, 7 states left on queue.",
        "stderr": "",
        "timed_out": False,
    }
    classified = runner.classify_safe(result)
    assert classified["pass"] is False
    assert classified["failure_class"] == "SAFE_DEADLOCK_CHECK_FAILURE"
