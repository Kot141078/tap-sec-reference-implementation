from __future__ import annotations

import importlib.util
import stat
import sys
from pathlib import Path


def _load_runner(repo_root: Path):
    path = repo_root / "tools/run_tlc.py"
    spec = importlib.util.spec_from_file_location("katy_m4_run_tlc_v0322", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _valid_help() -> str:
    return (
        "\x1b[1mNAME\x1b[0m\n"
        "TLC - provides model checking and simulation of TLA+ specifications - Version 2.19\n"
        "\x1b[1mSYNOPSIS\x1b[0m\n"
        "TLC [-h] [options] SPEC\n"
        "\x1b[1mOPTIONS\x1b[0m\n"
        "-h display help\n"
    )


def test_valid_tlc_help_returncode_one_is_accepted(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {"returncode": 1, "stdout": _valid_help(), "stderr": "", "timed_out": False}
    classified = runner.classify_tlc_help(result)
    assert classified["pass"] is True
    assert classified["nonzero_help_exit_accepted"] is True


def test_valid_tlc_help_returncode_zero_is_accepted(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {"returncode": 0, "stdout": _valid_help(), "stderr": "", "timed_out": False}
    classified = runner.classify_tlc_help(result)
    assert classified["pass"] is True
    assert classified["nonzero_help_exit_accepted"] is False


def test_help_rejects_class_loading_failure(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {
        "returncode": 1,
        "stdout": "",
        "stderr": "Error: Could not find or load main class tlc2.TLC\nClassNotFoundException",
        "timed_out": False,
    }
    classified = runner.classify_tlc_help(result)
    assert classified["pass"] is False
    assert classified["failure_class"] == "TLC_HELP_FATAL_RUNTIME_ERROR"


def test_help_rejects_missing_semantic_signature_even_with_zero(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {"returncode": 0, "stdout": "some unrelated output", "stderr": "", "timed_out": False}
    classified = runner.classify_tlc_help(result)
    assert classified["pass"] is False
    assert classified["failure_class"] == "TLC_HELP_SIGNATURE_MISSING"


def test_help_rejects_timeout(repo_root: Path):
    runner = _load_runner(repo_root)
    result = {"returncode": None, "stdout": "", "stderr": "", "timed_out": True}
    classified = runner.classify_tlc_help(result)
    assert classified["pass"] is False
    assert classified["failure_class"] == "TLC_HELP_TIMEOUT"


def test_resolve_java_preserves_exact_authorized_path(repo_root: Path, tmp_path: Path):
    runner = _load_runner(repo_root)
    java = tmp_path / "java-exact"
    java.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    java.chmod(java.stat().st_mode | stat.S_IXUSR)
    assert runner.resolve_java(str(java)) == java.resolve()


def test_runner_contract_uses_semantic_help_and_exact_java_argument(repo_root: Path):
    text = (repo_root / "tools/run_tlc.py").read_text(encoding="utf-8")
    assert 'parser.add_argument("--java", default="java")' in text
    assert "classify_tlc_help" in text
    assert 'for flag in ("-h", "-help")' in text
    assert 'help_result.get("returncode") != 0' not in text
    assert '[str(java), "-cp", str(jar), "tla2sany.SANY"' in text
    assert text.count('"-XX:+UseParallelGC"') == 2
    assert text.count('str(java),') >= 3
