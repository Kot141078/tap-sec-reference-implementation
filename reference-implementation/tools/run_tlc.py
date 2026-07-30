#!/usr/bin/env python3
"""Checksum-pinned TLC gate runner for Katy M4.

This runner intentionally targets tla2tools v1.7.4.  It does not use newer
CLI options such as ``-dumpTrace``.  TLC help is classified semantically
because the pinned CLI may print valid help and intentionally exit with 1.
Unsafe traces are preserved from TLC's
ordinary stdout/stderr and accepted only when an expected invariant and an
expected unsafe action are both present.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXPECTED_SHA1 = "bee4a54f3ee3d4afc347c3240ec2d9e93b075104"
EXPECTED_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
EXPECTED_REVISION = "5a47802"

PARSE_ERROR_MARKERS = (
    "***Parse Error***",
    "Parsing or semantic analysis failed",
    "Could not parse module",
    "Semantic errors:",
)
TOOL_OPTION_ERROR_MARKERS = (
    "unrecognized option",
    "Usage: java tlc2.TLC [-option] inputfile",
)
ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
TLC_HELP_REQUIRED_MARKERS = (
    "TLC - provides model checking and simulation of TLA+ specifications",
    "SYNOPSIS",
    "OPTIONS",
)
TLC_HELP_FATAL_MARKERS = (
    "Could not find or load main class",
    "ClassNotFoundException",
    "NoClassDefFoundError",
    "Unable to access jarfile",
    "UnsupportedClassVersionError",
    "Exception in thread",
)


@dataclass(frozen=True)
class ModelCase:
    model_id: str
    module: str
    safe_cfg: str
    unsafe_cfg: str
    primary: bool
    expected_invariants: frozenset[str]
    expected_actions: frozenset[str]


MODEL_CASES = (
    ModelCase(
        model_id="M4_PRIMARY_EXTERNAL_ANCHORED_COMMIT",
        module="M4_ExternalAnchoredCommit.tla",
        safe_cfg="M4_Safe.cfg",
        unsafe_cfg="M4_Unsafe.cfg",
        primary=True,
        expected_invariants=frozenset(
            {
                "CommitRequiresValidLocalAndRequiredRemoteWitness",
                "RemoteSequenceNeverRegresses",
                "SameSequenceCannotBindDifferentRoot",
                "CloneCannotSilentlyReuseActiveNodeIdentity",
                "RollbackDetectionBlocksAppend",
                "UnavailableRemoteDoesNotBecomeSuccess",
                "HardwareClaimNeverExceedsEvidenceClass",
                "ExactRetryHasNoDuplicateEffect",
            }
        ),
        expected_actions=frozenset(
            {
                "UnsafeCommitWithoutWitness",
                "UnsafeAcceptSequenceRegression",
                "UnsafeBindConflictingRoot",
                "UnsafeAppendAfterRollback",
                "UnsafeOverclaimHardware",
            }
        ),
    ),
    ModelCase(
        model_id="FX13_FAMILIAR_REPLAY_REGRESSION",
        module="FX13_FamiliarReplay.tla",
        safe_cfg="FX13_Safe.cfg",
        unsafe_cfg="FX13_Unsafe.cfg",
        primary=False,
        expected_invariants=frozenset(
            {
                "NoContinuityByResemblance",
                "ReadmissionSeparated",
                "NoHiddenDirectiveAssimilation",
                "MinimalAuthorityWhileUnresolved",
            }
        ),
        expected_actions=frozenset({"UnsafeStyleBasedResume"}),
    ),
    ModelCase(
        model_id="M2_WITNESSED_COMMIT_REGRESSION",
        module="M2_WitnessedCommit.tla",
        safe_cfg="M2_Safe.cfg",
        unsafe_cfg="M2_Unsafe.cfg",
        primary=False,
        expected_invariants=frozenset({"CommitRequiresValidReceipt"}),
        expected_actions=frozenset({"ForgeReceipt"}),
    ),
    ModelCase(
        model_id="M3_HOST_ANCHORED_COMMIT_REGRESSION",
        module="M3_HostAnchoredCommit.tla",
        safe_cfg="M3_Safe.cfg",
        unsafe_cfg="M3_Unsafe.cfg",
        primary=False,
        expected_invariants=frozenset(
            {
                "CommitRequiresPeerIdentity",
                "CommitRequiresValidAnchor",
                "RollbackBlocksCommit",
                "RollbackBlocksAppend",
            }
        ),
        expected_actions=frozenset({"UnsafeCommit", "UnsafeAppendAfterRollback"}),
    ),
)


def hash_file(path: Path, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_stream(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return normalize_stream(value)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return [json_safe(item) for item in sorted(value, key=repr)]
    if isinstance(value, (tuple, list)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    return value


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    data = json.dumps(json_safe(payload), indent=2, sort_keys=True) + "\n"
    with temp.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        directory_fd = os.open(path.parent, flags)
    except OSError:
        return
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def run_command(command: list[str], cwd: Path, timeout: int) -> dict[str, Any]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": normalize_stream(completed.stdout),
            "stderr": normalize_stream(completed.stderr),
            "timed_out": False,
            "duration_seconds": round(time.monotonic() - started, 6),
            "timeout_seconds": timeout,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": normalize_stream(exc.stdout),
            "stderr": normalize_stream(exc.stderr),
            "timed_out": True,
            "duration_seconds": round(time.monotonic() - started, 6),
            "timeout_seconds": timeout,
        }
    except OSError as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "duration_seconds": round(time.monotonic() - started, 6),
            "timeout_seconds": timeout,
            "launch_error": f"{type(exc).__name__}: {exc}",
        }


def combined_text(result: dict[str, Any]) -> str:
    return f"{normalize_stream(result.get('stdout'))}\n{normalize_stream(result.get('stderr'))}"


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text or "")


def classify_tlc_help(result: dict[str, Any]) -> dict[str, Any]:
    """Classify TLC help semantically instead of assuming help exits zero.

    The checksum-pinned tla2tools v1.7.4 CLI can print its complete help page
    and return 1.  A recognizable help body plus the pinned JAR is therefore
    the compatibility signal; return code 1 alone is not a tool failure.
    """
    text = strip_ansi(combined_text(result))
    rc = result.get("returncode")
    if result.get("launch_error"):
        return {"pass": False, "failure_class": "COMMAND_LAUNCH_ERROR", "returncode": rc, "launch_error": result.get("launch_error")}
    if result.get("timed_out"):
        return {"pass": False, "failure_class": "TLC_HELP_TIMEOUT", "returncode": rc}
    fatal = next((marker for marker in TLC_HELP_FATAL_MARKERS if marker in text), None)
    if fatal:
        return {
            "pass": False,
            "failure_class": "TLC_HELP_FATAL_RUNTIME_ERROR",
            "fatal_marker": fatal,
            "returncode": rc,
        }
    missing = [marker for marker in TLC_HELP_REQUIRED_MARKERS if marker not in text]
    if missing:
        return {
            "pass": False,
            "failure_class": "TLC_HELP_SIGNATURE_MISSING",
            "missing_markers": missing,
            "returncode": rc,
        }
    if rc not in (0, 1):
        return {
            "pass": False,
            "failure_class": "TLC_HELP_UNEXPECTED_RETURN_CODE",
            "returncode": rc,
        }
    return {
        "pass": True,
        "failure_class": None,
        "returncode": rc,
        "nonzero_help_exit_accepted": rc == 1,
    }


def resolve_java(raw: str) -> Path:
    candidate = Path(raw).expanduser()
    if candidate.is_absolute() or candidate.parent != Path("."):
        resolved = candidate.resolve()
    else:
        found = shutil.which(raw)
        if not found:
            raise FileNotFoundError(f"java executable not found: {raw}")
        resolved = Path(found).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"java executable not found: {resolved}")
    return resolved


def parse_statistics(text: str) -> dict[str, int | None]:
    final_match = re.search(
        r"([0-9,]+) states generated, ([0-9,]+) distinct states found(?:, ([0-9,]+) states left on queue)?",
        text,
    )
    progress_matches = list(
        re.finditer(
            r"Progress\([^)]*\).*?: ([0-9,]+) states generated.*?([0-9,]+) distinct states found.*?([0-9,]+) states left on queue",
            text,
        )
    )
    selected = final_match or (progress_matches[-1] if progress_matches else None)
    depth_match = re.search(r"depth of the complete state graph search is ([0-9,]+)", text)
    return {
        "generated_states": int(selected.group(1).replace(",", "")) if selected else None,
        "distinct_states": int(selected.group(2).replace(",", "")) if selected else None,
        "states_left_on_queue": (
            int(selected.group(3).replace(",", ""))
            if selected and selected.lastindex and selected.lastindex >= 3 and selected.group(3)
            else None
        ),
        "depth": int(depth_match.group(1).replace(",", "")) if depth_match else None,
        "statistics_source": "final" if final_match else ("progress" if progress_matches else None),
    }


def parse_invariant(text: str) -> str | None:
    match = re.search(r"Invariant\s+([A-Za-z0-9_]+)\s+is violated", text)
    return match.group(1) if match else None


def parse_actions(text: str) -> list[str]:
    return re.findall(r"State\s+[0-9]+:\s+<([A-Za-z0-9_]+)\s+line", text)


def classify_sany(result: dict[str, Any]) -> dict[str, Any]:
    text = combined_text(result)
    if result.get("launch_error"):
        return {"pass": False, "failure_class": "COMMAND_LAUNCH_ERROR", "launch_error": result.get("launch_error")}
    if result.get("timed_out"):
        return {"pass": False, "failure_class": "SANY_TIMEOUT"}
    if int(result.get("returncode") or 0) != 0 or any(marker in text for marker in PARSE_ERROR_MARKERS):
        return {"pass": False, "failure_class": "FORMAL_INPUT_PARSE_OR_SEMANTIC_ERROR"}
    return {"pass": True, "failure_class": None}


def classify_safe(result: dict[str, Any]) -> dict[str, Any]:
    text = combined_text(result)
    stats = parse_statistics(text)
    if result.get("launch_error"):
        return {"pass": False, "failure_class": "COMMAND_LAUNCH_ERROR", "launch_error": result.get("launch_error"), **stats}
    if result.get("timed_out"):
        return {"pass": False, "failure_class": "SAFE_TLC_TIMEOUT", **stats}
    if any(marker in text for marker in TOOL_OPTION_ERROR_MARKERS):
        return {"pass": False, "failure_class": "TLC_OPTION_INCOMPATIBLE", **stats}
    if any(marker in text for marker in PARSE_ERROR_MARKERS):
        return {"pass": False, "failure_class": "FORMAL_INPUT_PARSE_OR_SEMANTIC_ERROR", **stats}
    if "Deadlock reached" in text:
        return {"pass": False, "failure_class": "SAFE_DEADLOCK_CHECK_FAILURE", **stats}
    invariant = parse_invariant(text)
    if invariant:
        return {
            "pass": False,
            "failure_class": "SAFE_INVARIANT_VIOLATION",
            "violated_invariant": invariant,
            **stats,
        }
    passed = (
        result.get("returncode") == 0
        and "Model checking completed. No error has been found." in text
    )
    return {
        "pass": bool(passed),
        "failure_class": None if passed else "SAFE_TLC_UNCLASSIFIED_FAILURE",
        **stats,
    }


def classify_unsafe(result: dict[str, Any], case: ModelCase) -> dict[str, Any]:
    text = combined_text(result)
    stats = parse_statistics(text)
    if result.get("launch_error"):
        return {"pass": False, "failure_class": "COMMAND_LAUNCH_ERROR", "launch_error": result.get("launch_error"), **stats}
    if result.get("timed_out"):
        return {"pass": False, "failure_class": "UNSAFE_TLC_TIMEOUT", **stats}
    if any(marker in text for marker in TOOL_OPTION_ERROR_MARKERS):
        return {"pass": False, "failure_class": "TLC_OPTION_INCOMPATIBLE", **stats}
    if any(marker in text for marker in PARSE_ERROR_MARKERS):
        return {"pass": False, "failure_class": "FORMAL_INPUT_PARSE_OR_SEMANTIC_ERROR", **stats}
    invariant = parse_invariant(text)
    actions = parse_actions(text)
    invariant_ok = invariant in case.expected_invariants
    action_ok = bool(set(actions) & set(case.expected_actions))
    passed = result.get("returncode") == 12 and invariant_ok and action_ok
    if passed:
        failure_class = None
    elif result.get("returncode") == 0:
        failure_class = "UNSAFE_COUNTEREXAMPLE_MISSING"
    elif invariant and not invariant_ok:
        failure_class = "UNSAFE_UNEXPECTED_INVARIANT"
    elif not action_ok:
        failure_class = "UNSAFE_EXPECTED_ACTION_NOT_OBSERVED"
    else:
        failure_class = "UNSAFE_TLC_UNCLASSIFIED_FAILURE"
    return {
        "pass": bool(passed),
        "failure_class": failure_class,
        "violated_invariant": invariant,
        "trace_actions": actions,
        "expected_invariants": sorted(case.expected_invariants),
        "expected_actions": sorted(case.expected_actions),
        **stats,
    }


def write_text(path: Path, result: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(combined_text(result), encoding="utf-8")


def skipped_command(reason: str) -> dict[str, Any]:
    return {
        "command": [],
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "skipped": True,
        "skip_reason": reason,
    }


def check_case(
    *,
    java: Path,
    jar: Path,
    formal_dir: Path,
    output_dir: Path,
    case: ModelCase,
    timeout: int,
) -> dict[str, Any]:
    stem = Path(case.module).stem
    sany = run_command(
        [str(java), "-cp", str(jar), "tla2sany.SANY", case.module],
        formal_dir,
        timeout,
    )
    write_text(output_dir / f"{stem}.sany.txt", sany)
    sany_class = classify_sany(sany)
    if not sany_class["pass"]:
        safe = skipped_command("SKIPPED_DUE_TO_SANY_FAILURE")
        unsafe = skipped_command("SKIPPED_DUE_TO_SANY_FAILURE")
        safe_class = {"pass": False, "failure_class": "SKIPPED_DUE_TO_SANY_FAILURE"}
        unsafe_class = {"pass": False, "failure_class": "SKIPPED_DUE_TO_SANY_FAILURE"}
    else:
        safe = run_command(
            [
                str(java),
                "-XX:+UseParallelGC",
                "-cp",
                str(jar),
                "tlc2.TLC",
                "-workers",
                "1",
                "-fp",
                "0",
                "-seed",
                "1",
                "-config",
                case.safe_cfg,
                case.module,
            ],
            formal_dir,
            timeout,
        )
        safe_class = classify_safe(safe)
        if not safe_class["pass"]:
            unsafe = skipped_command("SKIPPED_DUE_TO_SAFE_PROFILE_FAILURE")
            unsafe_class = {
                "pass": False,
                "failure_class": "SKIPPED_DUE_TO_SAFE_PROFILE_FAILURE",
            }
        else:
            unsafe = run_command(
                [
                    str(java),
                    "-XX:+UseParallelGC",
                    "-cp",
                    str(jar),
                    "tlc2.TLC",
                    "-workers",
                    "1",
                    "-fp",
                    "0",
                    "-seed",
                    "1",
                    "-config",
                    case.unsafe_cfg,
                    case.module,
                ],
                formal_dir,
                timeout,
            )
            unsafe_class = classify_unsafe(unsafe, case)
    write_text(output_dir / f"{stem}.safe.txt", safe)
    write_text(output_dir / f"{stem}.unsafe.txt", unsafe)
    return {
        "model_id": case.model_id,
        "primary": case.primary,
        "module": case.module,
        "safe_config": case.safe_cfg,
        "unsafe_config": case.unsafe_cfg,
        "sany": sany,
        "safe": safe,
        "unsafe": unsafe,
        "sany_classification": sany_class,
        "safe_classification": safe_class,
        "unsafe_classification": unsafe_class,
        "pass": bool(sany_class["pass"] and safe_class["pass"] and unsafe_class["pass"]),
    }


def skipped_case_record(case: ModelCase, reason: str) -> dict[str, Any]:
    skipped = skipped_command(reason)
    classification = {"pass": False, "failure_class": reason}
    return {
        "model_id": case.model_id,
        "primary": case.primary,
        "module": case.module,
        "safe_config": case.safe_cfg,
        "unsafe_config": case.unsafe_cfg,
        "sany": dict(skipped),
        "safe": dict(skipped),
        "unsafe": dict(skipped),
        "sany_classification": dict(classification),
        "safe_classification": dict(classification),
        "unsafe_classification": dict(classification),
        "pass": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--java", default="java")
    parser.add_argument("--jar", default="tools/cache/tla2tools-v1.7.4.jar")
    parser.add_argument("--formal-dir", default="formal")
    parser.add_argument("--output-dir", default="evidence/g12_tlc")
    parser.add_argument("--output", default="evidence/tlc_gate_result.json")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()

    jar = Path(args.jar).resolve()
    formal_dir = Path(args.formal_dir).resolve()
    output_dir = Path(args.output_dir).resolve()
    output = Path(args.output).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)

    record: dict[str, Any] = {
        "schema_version": 3,
        "gate_id": "M4-G12",
        "gate_semantics": "CHECKSUM_PINNED_TLC_PRIMARY_M4_AND_FORMAL_REGRESSION_SUITE",
        "attempted_at": datetime.now(timezone.utc).isoformat(),
        "tool_version": "1.7.4",
        "expected_sha1": EXPECTED_SHA1,
        "expected_sha256": EXPECTED_SHA256,
        "expected_revision": EXPECTED_REVISION,
        "formal_dir": str(formal_dir),
        "primary_model": "M4_ExternalAnchoredCommit.tla",
        "models": [],
        "safe_result_claimed": False,
        "unsafe_counterexample_claimed": False,
        "status": "STARTED",
        "runner_revision": "v0.3.2.3",
        "fail_fast": True,
    }
    atomic_write_json(output, record)

    try:
        try:
            java = resolve_java(args.java)
        except FileNotFoundError as exc:
            record.update({"status": "FAIL_MISSING_JAVA", "java_error": str(exc)})
            atomic_write_json(output, record)
            return 2

        record.update({"java": str(java), "java_sha256": hash_file(java)})
        if not jar.is_file():
            record.update({"status": "FAIL_MISSING_PINNED_TOOL", "jar": str(jar)})
            atomic_write_json(output, record)
            return 2

        actual_sha1 = hash_file(jar, "sha1")
        actual_sha256 = hash_file(jar, "sha256")
        record.update({"jar": str(jar), "actual_sha1": actual_sha1, "actual_sha256": actual_sha256})
        if actual_sha1 != EXPECTED_SHA1 or actual_sha256 != EXPECTED_SHA256:
            record["status"] = "FAIL_PINNED_TOOL_CHECKSUM_MISMATCH"
            atomic_write_json(output, record)
            return 2

        required = sorted(
            {name for case in MODEL_CASES for name in (case.module, case.safe_cfg, case.unsafe_cfg)}
        )
        missing = [name for name in required if not (formal_dir / name).is_file()]
        if missing:
            record.update({"status": "FAIL_MISSING_FORMAL_INPUT", "missing": missing})
            atomic_write_json(output, record)
            return 2

        java_version = run_command([str(java), "-version"], formal_dir, 30)
        help_attempts: list[dict[str, Any]] = []
        help_result: dict[str, Any] | None = None
        help_class: dict[str, Any] | None = None
        for flag in ("-h", "-help"):
            attempt = run_command([str(java), "-cp", str(jar), "tlc2.TLC", flag], formal_dir, 30)
            classified = classify_tlc_help(attempt)
            help_attempts.append(
                {
                    "flag": flag,
                    "returncode": attempt.get("returncode"),
                    "timed_out": attempt.get("timed_out"),
                    "classification": classified,
                }
            )
            if classified["pass"]:
                help_result = attempt
                help_class = classified
                break
        if help_result is None:
            help_result = attempt
            help_class = classified

        write_text(output_dir / "java_version.txt", java_version)
        write_text(output_dir / "tlc_help.txt", help_result)
        record["java_version"] = combined_text(java_version).strip()
        record["java_returncode"] = java_version.get("returncode")
        record["tlc_help_sha256"] = hash_file(output_dir / "tlc_help.txt")
        record["tlc_help_attempts"] = help_attempts
        record["tlc_help_classification"] = help_class
        if java_version.get("returncode") != 0 or not bool(help_class and help_class["pass"]):
            record.update({"status": "FAIL_TOOLCHAIN_PREFLIGHT", "help_returncode": help_result.get("returncode")})
            atomic_write_json(output, record)
            return 2

        input_hashes = {
            name: {"sha256": hash_file(formal_dir / name), "bytes": (formal_dir / name).stat().st_size}
            for name in required
        }
        input_hash_path = output_dir / "tlc_input_hashes.json"
        atomic_write_json(input_hash_path, {"schema_version": 1, "files": input_hashes})

        rows: list[dict[str, Any]] = []
        blocking_row: dict[str, Any] | None = None
        for index, case in enumerate(MODEL_CASES):
            row = check_case(
                java=java,
                jar=jar,
                formal_dir=formal_dir,
                output_dir=output_dir,
                case=case,
                timeout=max(30, args.timeout),
            )
            rows.append(row)
            record["models"] = rows
            atomic_write_json(output, record)
            if not row["pass"]:
                blocking_row = row
                for remaining in MODEL_CASES[index + 1 :]:
                    rows.append(skipped_case_record(remaining, "SKIPPED_DUE_TO_PREVIOUS_MODEL_FAILURE"))
                break

        record["models"] = rows
        primary_rows = [row for row in rows if row["primary"]]
        primary_ok = len(primary_rows) == 1 and primary_rows[0]["pass"]
        regressions_ok = all(row["pass"] for row in rows if not row["primary"])
        passed = bool(primary_ok and regressions_ok and len(rows) == len(MODEL_CASES))
        record.update(
            {
                "primary_model_pass": primary_ok,
                "formal_regression_suite_pass": regressions_ok,
                "safe_result_claimed": passed,
                "unsafe_counterexample_claimed": passed,
                "status": "PASS" if passed else "FAIL_FORMAL_EXECUTION_PIPELINE",
                "formal_suite_complete": passed,
            }
        )
        if blocking_row:
            record["blocking_model_id"] = blocking_row["model_id"]
            for phase in ("sany", "safe", "unsafe"):
                classification = blocking_row[f"{phase}_classification"]
                if not classification.get("pass") and not str(classification.get("failure_class", "")).startswith("SKIPPED_"):
                    record["blocking_phase"] = phase.upper()
                    record["failure_type"] = classification.get("failure_class")
                    break

        safe_concat = []
        unsafe_concat = []
        for row in rows:
            safe_concat.append(f"===== {row['module']} SAFE =====\n{combined_text(row['safe'])}")
            unsafe_concat.append(f"===== {row['module']} UNSAFE =====\n{combined_text(row['unsafe'])}")
        (output_dir / "tlc_safe_output.txt").write_text("\n".join(safe_concat), encoding="utf-8")
        (output_dir / "tlc_unsafe_output.txt").write_text("\n".join(unsafe_concat), encoding="utf-8")
        atomic_write_json(output, record)

        print(
            json.dumps(
                json_safe(
                    {
                        "status": record["status"],
                        "primary_model_pass": primary_ok,
                        "formal_regression_suite_pass": regressions_ok,
                        "blocking_model_id": record.get("blocking_model_id"),
                        "blocking_phase": record.get("blocking_phase"),
                        "failure_type": record.get("failure_type"),
                        "models": [
                            {
                                "model_id": row["model_id"],
                                "pass": row["pass"],
                                "sany": row["sany_classification"],
                                "safe": row["safe_classification"],
                                "unsafe": row["unsafe_classification"],
                            }
                            for row in rows
                        ],
                    }
                ),
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if passed else 1
    except Exception as exc:
        record.update(
            {
                "status": "FAIL_RUNNER_INTERNAL_EXCEPTION",
                "failure_type": "RUNNER_INTERNAL_EXCEPTION",
                "runner_exception": f"{type(exc).__name__}: {exc}",
                "runner_traceback": traceback.format_exc(),
                "safe_result_claimed": False,
                "unsafe_counterexample_claimed": False,
            }
        )
        try:
            atomic_write_json(output, record)
        except Exception:
            emergency = output.with_name(output.name + ".emergency.txt")
            emergency.write_text(record["runner_traceback"], encoding="utf-8")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
