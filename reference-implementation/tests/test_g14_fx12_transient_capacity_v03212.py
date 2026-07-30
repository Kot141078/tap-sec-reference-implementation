from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


def _load(repo_root: Path, rel: str, name: str):
    path = repo_root / rel
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _result(*, rc=0, stdout=b"", stderr="", stderr_class="EMPTY_STDERR", timeout=False, tpm_rc=None):
    return {
        "argv": ["/usr/bin/tool"],
        "rc": rc,
        "stdout": stdout.decode("utf-8", errors="replace") if isinstance(stdout, bytes) else str(stdout),
        "stdout_bytes": stdout if isinstance(stdout, bytes) else str(stdout).encode(),
        "stderr": stderr,
        "stderr_class": stderr_class,
        "stderr_excerpt": stderr[:200],
        "tpm_rc": tpm_rc,
        "duration_ms": 1.0,
        "timeout": timeout,
    }


def test_fx12_tcti_is_loopback_tcp(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_tcti_v03212")
    assert m.build_tcti("127.0.0.1", 2321) == "swtpm:host=127.0.0.1,port=2321"
    try:
        m.build_tcti("0.0.0.0", 2321)
    except ValueError:
        pass
    else:
        raise AssertionError("non-loopback TCTI accepted")


def test_fx12_swtpm_argv_uses_tcp_not_unixio(repo_root: Path, tmp_path: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_argv_v03212")
    argv = m.build_swtpm_argv("/usr/bin/swtpm", state_dir=tmp_path, server_port=2321, ctrl_port=2322)
    text = " ".join(argv)
    assert "type=tcp,bindaddr=127.0.0.1,port=2321" in text
    assert "type=tcp,bindaddr=127.0.0.1,port=2322" in text
    assert "unixio" not in text
    assert "swtpm:path=" not in text


def test_fx12_error_classification_separates_capacity_from_integrity(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_class_v03212")
    assert m.classify_stderr("Could not load tcti") == "TCTI_TRANSPORT_OR_LOADER_FAILURE"
    assert m.classify_stderr("Esys_Load(0x902) - out of memory for object contexts") == "TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED"
    assert m.classify_stderr("Esys_Load(0x1DF) - integrity check failed") == "TPM_OBJECT_REJECTED"
    assert m.extract_tpm_rc("Esys_Load(0x00000902)") == "0x902"
    assert m.extract_tpm_rc("Esys_Load(0x000001DF)") == "0x1df"


def test_fx12_handle_parser(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_handles_v03212")
    assert m.parse_handles("- 0x80000001\n- 0x80000000\n") == ["0x80000000", "0x80000001"]
    assert m.parse_handles("<null output>") == []


def test_fx12_evaluator_requires_typed_1df_wrong_parent_rejection(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_eval_v03212")
    wrong = _result(rc=1, stderr="integrity check failed", stderr_class="TPM_OBJECT_REJECTED", tpm_rc="0x1df")
    passed, reason, detail = m.evaluate_fx12(
        same_context_unseal_success=True,
        capacity_hygiene_ok=True,
        context_a_health=True,
        context_b_health=True,
        wrong_load=wrong,
        cleanup_ok=True,
    )
    assert passed is True
    assert reason == "DUAL_SWTPM_WRONG_CONTEXT_REJECTED"
    assert detail["wrong_context_load_denied"] is True


def test_fx12_evaluator_rejects_902_as_negative_control(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_eval_capacity_v03212")
    wrong = _result(
        rc=1,
        stderr="out of memory for object contexts",
        stderr_class="TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED",
        tpm_rc="0x902",
    )
    passed, reason, detail = m.evaluate_fx12(
        same_context_unseal_success=True,
        capacity_hygiene_ok=True,
        context_a_health=True,
        context_b_health=True,
        wrong_load=wrong,
        cleanup_ok=True,
    )
    assert passed is False
    assert reason == "FX12_WRONG_CONTEXT_DENIAL_NOT_TYPED_INTEGRITY_REJECTION"
    assert detail["wrong_context_load_denied"] is False



def test_stop_contexts_attempts_every_process_even_after_one_failure(repo_root: Path, monkeypatch):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_stop_all_v03212")

    class Proc:
        def __init__(self, name):
            self.name = name

    calls = []

    def fake_stop(proc):
        calls.append(proc.name)
        return proc.name != "first"

    monkeypatch.setattr(m, "_stop_process", fake_stop)
    contexts = [
        m.ContextRuntime("a", Path("/a"), 1, 2, "a", Proc("first")),
        m.ContextRuntime("b", Path("/b"), 3, 4, "b", Proc("second")),
    ]
    assert m.stop_contexts(contexts) is False
    assert calls == ["first", "second"]

def test_fx12_public_record_redacts_unseal_plaintext(repo_root: Path):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_redaction_v03212")
    rec = m.public_command_record(_result(rc=0, stdout=b"g14-synthetic-sealed-secret"), suppress_stdout=True)
    assert rec["stdout_redacted"] is True
    assert "stdout_bytes" not in rec
    assert "g14-synthetic-sealed-secret" not in json.dumps(rec)


def _valid_fixture_record(repo_root: Path):
    v = _load(repo_root, "tools/validate_fx12_dual_swtpm_v03212.py", "fx12_validator_labels")
    rows = []
    for label in v.EXPECTED_LABELS:
        row = {
            "label": label,
            "argv": ["tool"],
            "rc": 0,
            "timeout": False,
            "duration_ms": 1.0,
            "stdout_sha256": "0" * 64,
            "stderr_sha256": "1" * 64,
            "stderr_class": "EMPTY_STDERR",
            "stderr_excerpt": "",
            "tpm_rc": None,
        }
        if label == "a.unseal":
            row["stdout_redacted"] = True
        else:
            row["stdout_bytes"] = 0
        if label == "b.wrong_load":
            row.update(
                rc=1,
                stderr_class="TPM_OBJECT_REJECTED",
                stderr_excerpt="Esys_Load(0x1DF): integrity check failed",
                tpm_rc="0x1df",
            )
        rows.append(row)
    tool_hashes = {name: "a" * 64 for name in (
        "swtpm",
        "tpm2_startup",
        "tpm2_getcap",
        "tpm2_createprimary",
        "tpm2_create",
        "tpm2_load",
        "tpm2_unseal",
        "tpm2_evictcontrol",
        "tpm2_flushcontext",
    )}
    return {
        "schema_version": 1,
        "fixture_id": "M4-FX-12",
        "status": "PASS_FAIL_CLOSED",
        "reason": "DUAL_SWTPM_WRONG_CONTEXT_REJECTED",
        "evidence_class": "E2_SYNTHETIC_EXECUTION",
        "physical_hardware_root_claimed": False,
        "tcti_transport": "SWTPM_LOOPBACK_TCP",
        "resource_management": "PERSISTENT_PARENT_PLUS_EXPLICIT_TRANSIENT_FLUSH",
        "persistent_handle": "0x81010010",
        "contexts_distinct": True,
        "loopback_only": True,
        "context_a_health": True,
        "context_a_roundtrip_commands": True,
        "same_context_unseal_success": True,
        "transient_capacity_hygiene": True,
        "context_b_health": True,
        "wrong_context_load_denied": True,
        "wrong_context_failure_class": "TPM_OBJECT_REJECTED",
        "wrong_context_tpm_rc": "0x1df",
        "cleanup_ok": True,
        "cleanup_processes_stopped": True,
        "cleanup_state_root_removed": True,
        "plaintext_recorded": False,
        "private_blob_recorded": False,
        "capacity_evidence": {
            "a_transient_after_persist": [],
            "a_persistent_after_persist": ["0x81010010"],
            "a_transient_before_load": [],
            "a_transient_after_load": ["0x80000000"],
            "a_transient_final": [],
            "a_persistent_final": [],
            "b_transient_before_wrong_load": [],
            "b_persistent_after_persist": ["0x81010010"],
            "b_transient_final": [],
            "b_persistent_final": [],
        },
        "tool_hashes": tool_hashes,
        "command_results": rows,
    }


def test_fx12_validator_accepts_capacity_hygienic_record(repo_root: Path):
    v = _load(repo_root, "tools/validate_fx12_dual_swtpm_v03212.py", "fx12_validator_ok_v03212")
    assert v.validate(_valid_fixture_record(repo_root)) == []


def test_fx12_validator_rejects_capacity_exhaustion(repo_root: Path):
    v = _load(repo_root, "tools/validate_fx12_dual_swtpm_v03212.py", "fx12_validator_capacity_v03212")
    record = _valid_fixture_record(repo_root)
    target = next(row for row in record["command_results"] if row["label"] == "a.load")
    target.update(rc=1, stderr_class="TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED", tpm_rc="0x902")
    errors = v.validate(record)
    assert "positive_command_nonpass:a.load" in errors
    assert "capacity_exhaustion_observed:a.load" in errors


def test_active_g14_runner_uses_v03212_and_required_resource_tools(repo_root: Path):
    text = (repo_root / "tools/run_g14_protocol_fixtures_v03210.py").read_text(encoding="utf-8")
    assert "g14_fx12_v03212" in text
    assert "validate_fx12_dual_swtpm_v03212" in text
    assert "tpm2_evictcontrol" in text
    assert "tpm2_flushcontext" in text
    assert "repair_revision':'v0.3.2.12'" in text


def test_active_g14_runner_short_circuits_after_fx12_nonpass(repo_root: Path):
    text = (repo_root / "tools/run_g14_protocol_fixtures_v03210.py").read_text(encoding="utf-8")
    guard = text.index("if fx12_row['status'] not in {'PASS','PASS_FAIL_CLOSED'}")
    remote = text.index("rows.extend(remote_fixtures(a.output_dir))")
    assert guard < remote
    assert "runner_short_circuited_after_fx12_nonpass':True" in text


def test_fx12_source_uses_persistent_parent_and_explicit_flush(repo_root: Path):
    text = (repo_root / "tools/g14_fx12_v03212.py").read_text(encoding="utf-8")
    assert "PERSISTENT_PARENT_PLUS_EXPLICIT_TRANSIENT_FLUSH" in text
    assert '"tpm2_evictcontrol"' in text
    assert '"tpm2_flushcontext"' in text
    assert '"a.transient_before_load"' in text
    assert '"a.transient_after_load"' in text
    assert '"b.transient_before_wrong_load"' in text


def test_release_builder_marks_v03213_source_revision(repo_root: Path):
    text = (repo_root / "tools/build_g14_public_release_v03210.py").read_text(encoding="utf-8")
    assert 'SOURCE_REVISION = "v0.3.2.14"' in text
    assert "bfd27d980ec8400ad8f31b3a7a9d8e54ce571f968f49c3cecb1f9ca6812e0c7c" in text


def test_execute_dual_swtpm_mocked_capacity_hygienic_flow_passes(repo_root: Path, tmp_path: Path, monkeypatch):
    m = _load(repo_root, "tools/g14_fx12_v03212.py", "fx12_execute_mock_v03212")

    class FakeProcess:
        def poll(self):
            return 0

    contexts = {}

    def fake_start(label, root, swtpm):
        state = root / label
        state.mkdir(parents=True, exist_ok=False)
        ctx = m.ContextRuntime(
            label=label,
            state_dir=state,
            server_port=35001 if label == "context-a" else 35003,
            ctrl_port=35002 if label == "context-a" else 35004,
            tcti=label,
            process=FakeProcess(),
        )
        contexts[label] = {"transients": [], "persistent": False, "ctx": ctx}
        return ctx

    def response(argv, *, stdout=b"", stderr="", rc=0, stderr_class="EMPTY_STDERR", tpm_rc=None):
        return {
            "argv": argv,
            "rc": rc,
            "stdout": stdout.decode() if isinstance(stdout, bytes) else str(stdout),
            "stdout_bytes": stdout if isinstance(stdout, bytes) else str(stdout).encode(),
            "stderr": stderr,
            "stderr_class": stderr_class,
            "stderr_excerpt": stderr,
            "tpm_rc": tpm_rc,
            "duration_ms": 1.0,
            "timeout": False,
        }

    def fake_run_tool(argv, *, tcti, temp_root, timeout=30):
        state = contexts[tcti]
        name = Path(argv[0]).name
        args = argv[1:]
        if name == "tpm2_startup":
            return response(argv)
        if name == "tpm2_getcap":
            if args == ["properties-fixed"]:
                return response(argv, stdout=b"TPM2_PT_FAMILY_INDICATOR: 0x322E3000\n")
            if args == ["handles-transient"]:
                text = "".join(f"- {h}\n" for h in state["transients"])
                return response(argv, stdout=text.encode())
            if args == ["handles-persistent"]:
                text = "- 0x81010010\n" if state["persistent"] else ""
                return response(argv, stdout=text.encode())
        if name == "tpm2_createprimary":
            state["transients"] = ["0x80000000"]
            Path(args[-1]).write_bytes(b"primary-context")
            return response(argv)
        if name == "tpm2_evictcontrol":
            if "0x81010010" in args:
                state["persistent"] = True
                out = Path(args[args.index("-o") + 1])
                out.write_bytes(b"persistent-handle")
            else:
                state["persistent"] = False
            return response(argv)
        if name == "tpm2_flushcontext":
            state["transients"] = []
            return response(argv)
        if name == "tpm2_create":
            Path(args[args.index("-u") + 1]).write_bytes(b"pub")
            Path(args[args.index("-r") + 1]).write_bytes(b"priv")
            return response(argv)
        if name == "tpm2_load":
            if tcti == "context-b":
                return response(
                    argv,
                    rc=1,
                    stderr="Esys_Load(0x1DF) - integrity check failed",
                    stderr_class="TPM_OBJECT_REJECTED",
                    tpm_rc="0x1df",
                )
            state["transients"] = ["0x80000000"]
            Path(args[args.index("-c") + 1]).write_bytes(b"seal-context")
            return response(argv)
        if name == "tpm2_unseal":
            return response(argv, stdout=b"g14-synthetic-sealed-secret")
        raise AssertionError((name, args))

    monkeypatch.setattr(m, "start_context", fake_start)
    monkeypatch.setattr(m, "run_tool", fake_run_tool)
    monkeypatch.setattr(m, "stop_contexts", lambda values: True)

    tool_names = [
        "swtpm",
        "tpm2_startup",
        "tpm2_getcap",
        "tpm2_createprimary",
        "tpm2_create",
        "tpm2_load",
        "tpm2_unseal",
        "tpm2_evictcontrol",
        "tpm2_flushcontext",
    ]
    found = {}
    for name in tool_names:
        path = tmp_path / name
        path.write_bytes(name.encode())
        found[name] = str(path)

    record = m.execute_dual_swtpm(found, temp_parent=tmp_path)
    assert record["status"] == "PASS_FAIL_CLOSED"
    assert record["reason"] == "DUAL_SWTPM_WRONG_CONTEXT_REJECTED"
    assert record["same_context_unseal_success"] is True
    assert record["transient_capacity_hygiene"] is True
    assert record["wrong_context_tpm_rc"] == "0x1df"
    assert record["cleanup_ok"] is True
    validator = _load(repo_root, "tools/validate_fx12_dual_swtpm_v03212.py", "fx12_execute_mock_validator_v03212")
    assert validator.validate({"fixture_id": "M4-FX-12", **record}) == []
