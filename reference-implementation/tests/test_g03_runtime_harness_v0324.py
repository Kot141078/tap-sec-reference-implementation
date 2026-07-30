from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import time
from pathlib import Path


def _load_runtime(repo_root: Path):
    path = repo_root / "tools" / "m4_v032_runtime_campaign.py"
    spec = importlib.util.spec_from_file_location("katy_m4_runtime_v0324", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _load_actor(repo_root: Path):
    path = repo_root / "tools" / "m4_g03_actor.py"
    spec = importlib.util.spec_from_file_location("katy_m4_g03_actor_v0325", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _run_actor_batch_in_process(actor, payload: dict, monkeypatch, capsys):
    # Source/unit preflight must not require CAP_SETGID on the Linux host.
    # The real setpriv --clear-groups transition is proved later inside Katy.
    monkeypatch.setattr(actor.os, "getgroups", lambda: [])
    monkeypatch.setattr(actor.sys, "stdin", io.StringIO(json.dumps(payload)))
    returncode = actor.batch()
    captured = capsys.readouterr()
    return returncode, captured.out, captured.err


def test_active_g03_harness_uses_setpriv_not_runuser(repo_root: Path):
    text = (repo_root / "tools/m4_v032_runtime_campaign.py").read_text(encoding="utf-8")
    assert "require_setpriv" in text
    assert "--clear-groups" in text
    assert "runuser" not in text
    assert (repo_root / "tools/m4_g03_actor.py").is_file()


def test_identity_command_is_numeric_and_no_new_privs(repo_root: Path, monkeypatch):
    runtime = _load_runtime(repo_root)
    monkeypatch.setattr(runtime, "require_setpriv", lambda: "/usr/bin/setpriv")
    command = runtime.identity_command(
        {"service": "memory", "user": "katy-v032-memory", "uid": 35004, "gid": 35004},
        ["/usr/bin/python3", "-V"],
    )
    assert command == [
        "/usr/bin/setpriv",
        "--reuid",
        "35004",
        "--regid",
        "35004",
        "--clear-groups",
        "--no-new-privs",
        "--reset-env",
        "--",
        "/usr/bin/python3",
        "-V",
    ]


def test_actor_plan_has_exact_36_operations_per_identity(repo_root: Path, tmp_path: Path):
    runtime = _load_runtime(repo_root)
    identities = [
        {"service": name, "user": f"katy-v032-{name}", "uid": 35000 + i, "gid": 35000 + i}
        for i, name in enumerate(runtime.SERVICES)
    ]
    sleepers = {row["service"]: 1000 + i for i, row in enumerate(identities)}
    sockets = {row["service"]: str(tmp_path / row["service"] / "peer.sock") for row in identities}
    service_root = tmp_path / "services"
    source_candidate = tmp_path / "source" / ".mutation"
    plan = runtime.build_g03_actor_plan(identities[0], identities, sleepers, sockets, service_root, source_candidate)
    assert len(plan) == 36
    assert len({row["id"] for row in plan}) == 36
    kinds = {kind: sum(row["kind"] == kind for row in plan) for kind in {row["kind"] for row in plan}}
    assert kinds == {
        "read_file": 7,
        "append_file": 7,
        "read_proc": 14,
        "peercred": 7,
        "create_file": 1,
    }


def test_actor_batch_output_never_contains_file_content(repo_root: Path, tmp_path: Path, monkeypatch, capsys):
    actor = _load_actor(repo_root)
    secret = "DO_NOT_EMIT_THIS_SYNTHETIC_SECRET"
    path = tmp_path / "private.key"
    path.write_text(secret, encoding="utf-8")
    payload = {
        "schema_version": 1,
        "expected_uid": os.getuid(),
        "expected_gid": os.getgid(),
        "operations": [{"id": "read", "kind": "read_file", "path": str(path)}],
    }
    returncode, stdout, stderr = _run_actor_batch_in_process(actor, payload, monkeypatch, capsys)
    assert returncode == 0, stderr
    assert secret not in stdout
    result = json.loads(stdout)
    assert result["status"] == "PASS"
    assert result["results"][0]["observed"] == "ALLOW"
    assert result["results"][0]["bytes_processed"] == 1
    assert "content" not in result["results"][0]


def test_unknown_actor_operation_is_fail_closed(repo_root: Path, monkeypatch, capsys):
    actor = _load_actor(repo_root)
    payload = {
        "schema_version": 1,
        "expected_uid": os.getuid(),
        "expected_gid": os.getgid(),
        "operations": [{"id": "bad", "kind": "unknown", "path": "/tmp/none"}],
    }
    returncode, stdout, _stderr = _run_actor_batch_in_process(actor, payload, monkeypatch, capsys)
    assert returncode == 0
    result = json.loads(stdout)
    row = result["results"][0]
    assert row["observed"] == "DENY"
    assert row["returncode"] != 0
    assert row["errno"] == "ValueError"


def test_bounded_command_kills_descendant_process_group(repo_root: Path):
    runtime = _load_runtime(repo_root)
    script = (
        "import subprocess,time,sys\n"
        "p=subprocess.Popen(['sleep','30'])\n"
        "print(p.pid, flush=True)\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    result = runtime.run_command([sys.executable, "-c", script], timeout=1)
    elapsed = time.monotonic() - started
    assert result["timed_out"] is True
    assert result["returncode"] == 124
    assert elapsed < 5
    child_pid = int(result["stdout"].strip().splitlines()[0])
    deadline = time.monotonic() + 2
    while Path(f"/proc/{child_pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not Path(f"/proc/{child_pid}").exists()
    json.dumps(result)


def test_guest_runtime_stops_after_g03_nonpass(repo_root: Path, monkeypatch, tmp_path: Path):
    runtime = _load_runtime(repo_root)
    calls: list[str] = []
    monkeypatch.setattr(runtime, "run_g12", lambda *a, **k: calls.append("g12") or {"gate_id": "M4-G12", "status": "PASS", "evidence": []})
    monkeypatch.setattr(runtime, "run_g03", lambda *a, **k: calls.append("g03") or {"gate_id": "M4-G03", "status": "INCOMPLETE", "reason": "TEST", "evidence": []})
    monkeypatch.setattr(runtime, "run_g04", lambda *a, **k: calls.append("g04") or {"gate_id": "M4-G04", "status": "PASS", "evidence": []})
    rc = runtime.guest_runtime(tmp_path, "run-test", tlc_result=tmp_path / "tlc.json")
    assert rc == 1
    assert calls == ["g12", "g03"]
    summary = json.loads((tmp_path / "runtime_campaign_summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "INCOMPLETE"
    assert summary["fail_fast"] is True


def test_progress_records_are_durable_jsonl(repo_root: Path, tmp_path: Path):
    runtime = _load_runtime(repo_root)
    path = tmp_path / "progress.jsonl"
    runtime.emit_g03_progress(path, phase="ACTOR_COMPLETE", completed_actors=1, rows=36, detail="anchor")
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert rows == [{
        "completed_actors": 1,
        "detail": "anchor",
        "epoch": rows[0]["epoch"],
        "phase": "ACTOR_COMPLETE",
        "rows": 36,
        "total_actors": 7,
    }]
