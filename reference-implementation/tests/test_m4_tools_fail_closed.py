import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace


def load_tool(repo_root: Path, name: str):
    path = repo_root / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"test_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_tpm_classifier_does_not_upgrade_device_presence(repo_root: Path):
    module = load_tool(repo_root, "probe_tpm")
    claim, verdict, reason = module.classify(
        "physical-host", True, "PHYSICAL_TPM", None
    )
    assert claim == "SOFTWARE_KEY"
    assert verdict == "BLOCKED"
    assert "WITHOUT_KEY_CUSTODY_EVIDENCE" in reason


def test_tpm_classifier_keeps_vtpm_emulated(repo_root: Path):
    module = load_tool(repo_root, "probe_tpm")
    claim, verdict, reason = module.classify(
        "katy-guest", True, "GUEST_VTPM", None
    )
    assert claim == "VTPM_EMULATED"
    assert verdict == "BLOCKED"
    assert reason == "BLOCKED_NO_PHYSICAL_HARDWARE_ROOT"


def test_destructive_gate_requires_exact_katy_scope_and_marker(repo_root: Path):
    module = load_tool(repo_root, "run_m4_fixtures")
    assert module.destructive_gate(
        allow_destructive=False, scope="katy-vm-controller", marker_ok=True
    )[0] is False
    assert module.destructive_gate(
        allow_destructive=True, scope="static", marker_ok=True
    )[0] is False
    assert module.destructive_gate(
        allow_destructive=True, scope="katy-vm-controller", marker_ok=False
    )[0] is False
    assert module.destructive_gate(
        allow_destructive=True, scope="katy-vm-controller", marker_ok=True
    )[0] is False
    assert module.destructive_gate(
        allow_destructive=True,
        scope="katy-vm-controller",
        marker_ok=True,
        marker={"topology": "QEMU_TCG"},
        controller_runtime_ok=True,
    ) == (True, None)


def test_target_marker_is_lineage_bound(repo_root: Path, tmp_path: Path):
    module = load_tool(repo_root, "run_m4_fixtures")
    marker = tmp_path / "marker.json"
    marker.write_text(
        json.dumps(
            {
                "lineage_id": module.LINEAGE_ID,
                "entity_name": "Katy",
                "destructive_test_subject": True,
                "topology": "KVM_LIBVIRT_GUEST",
                "node_id": "8f749b78-611b-49ba-902b-59f0f4e5ec04",
                "guest_disk_uuid": "3941d549-d6ce-48b6-afc6-22dd64f12df3",
            }
        )
    )
    assert module.validate_target_marker(marker)[0] is True
    payload = json.loads(marker.read_text())
    payload["lineage_id"] = "urn:uuid:00000000-0000-0000-0000-000000000000"
    marker.write_text(json.dumps(payload))
    assert module.validate_target_marker(marker)[0] is False


def test_qemu_controller_marker_binds_systemd_runtime_evidence(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "run_m4_fixtures")
    node_id = "8f749b78-611b-49ba-902b-59f0f4e5ec04"
    disk_id = "3941d549-d6ce-48b6-afc6-22dd64f12df3"
    runtime = tmp_path / "guest-runtime.json"
    runtime.write_text(
        json.dumps(
            {
                "lineage_id": module.LINEAGE_ID,
                "node_id": node_id,
                "guest_disk_uuid": disk_id,
                "topology": "QEMU_TCG",
                "pid1_comm": "systemd",
                "systemd_pid1": True,
                "virtualization": "qemu",
            }
        )
    )
    runtime_hash = hashlib.sha256(runtime.read_bytes()).hexdigest()
    marker = tmp_path / "marker.json"
    marker.write_text(
        json.dumps(
            {
                "lineage_id": module.LINEAGE_ID,
                "entity_name": "Katy",
                "destructive_test_subject": True,
                "topology": "QEMU_TCG",
                "node_id": node_id,
                "guest_disk_uuid": disk_id,
                "guest_runtime_evidence_sha256": runtime_hash,
            }
        )
    )
    marker_ok, marker_payload, _ = module.validate_target_marker(marker)
    assert marker_ok
    runtime_ok, _, reason = module.validate_controller_runtime_evidence(
        runtime, marker_payload
    )
    assert runtime_ok, reason
    runtime.write_text(runtime.read_text() + "\n")
    assert not module.validate_controller_runtime_evidence(
        runtime, marker_payload
    )[0]


def test_qemu_guest_scope_requires_matching_pid1_and_virtualization(
    repo_root: Path,
    monkeypatch,
):
    module = load_tool(repo_root, "run_m4_fixtures")
    marker = {"topology": "QEMU_TCG"}
    monkeypatch.setattr(module, "detect_pid1_comm", lambda: "systemd")
    monkeypatch.setattr(module, "detect_virtualization", lambda: "qemu")
    assert module.validate_execution_environment(
        scope="katy-guest",
        marker_ok=True,
        marker=marker,
        controller_runtime_ok=False,
    )[0]
    monkeypatch.setattr(module, "detect_virtualization", lambda: "kvm")
    assert not module.validate_execution_environment(
        scope="katy-guest",
        marker_ok=True,
        marker=marker,
        controller_runtime_ok=False,
    )[0]


def test_cgroup_probe_marker_requires_dedicated_vm_identity(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "probe_cgroups")
    marker = tmp_path / "marker.json"
    payload = {
        "lineage_id": module.LINEAGE_ID,
        "entity_name": "Katy",
        "destructive_test_subject": True,
        "topology": "QEMU_TCG",
        "node_id": "8f749b78-611b-49ba-902b-59f0f4e5ec04",
        "guest_disk_uuid": "3941d549-d6ce-48b6-afc6-22dd64f12df3",
    }
    marker.write_text(json.dumps(payload))
    assert module.load_marker(marker)[0] is True
    payload["topology"] = "SYSTEMD_NSPAWN_DISK_IMAGE"
    marker.write_text(json.dumps(payload))
    assert module.load_marker(marker)[0] is False
    payload["topology"] = "QEMU_TCG"
    del payload["guest_disk_uuid"]
    marker.write_text(json.dumps(payload))
    assert module.load_marker(marker)[0] is False


def test_default_fixture_runner_is_blocked_not_complete(
    repo_root: Path,
    tmp_path: Path,
):
    output = tmp_path / "m4_fixture_results.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(repo_root / "tools/run_m4_fixtures.py"),
            "--scope",
            "static",
            "--output",
            str(output),
            "--evidence-dir",
            str(tmp_path / "fixture-evidence"),
            "--run-id",
            "test-default-backend",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(repo_root / "src")},
    )
    assert completed.returncode == 3
    payload = json.loads(output.read_text())
    assert payload["status"] == "BLOCKED"
    assert payload["backend_available"] is False
    assert payload["summary"] == {
        "total": 42,
        "pass": 0,
        "pass_fail_closed": 0,
        "fail": 0,
        "blocked": 42,
        "skip_not_applicable": 0,
    }
    assert all(row["status"] == "BLOCKED" for row in payload["fixtures"])


def test_report_without_evidence_is_incomplete(repo_root: Path, tmp_path: Path):
    module = load_tool(repo_root, "build_m4_report")
    gates = module.load_registry(repo_root / "registry/m4_acceptance_gates.yaml")
    results = [module.evaluate_gate(gate, [tmp_path]) for gate in gates]
    assert all(row["verdict"] == "BLOCKED" for row, _ in results)
    assert all(incomplete for _, incomplete in results)
    fixtures = module.default_fixtures("missing")
    assert module.overall_verdict(
        [row for row, _ in results], fixtures, True
    ) == "INCOMPLETE"


def test_generic_status_pass_cannot_close_a_gate(repo_root: Path, tmp_path: Path):
    module = load_tool(repo_root, "build_m4_report")
    gate = module.load_registry(
        repo_root / "registry/m4_acceptance_gates.yaml"
    )[0]
    for name in gate["evidence"]:
        (tmp_path / name).write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "lineage_id": module.LINEAGE_ID,
                    "run_id": "run-1",
                }
            )
        )
    row, incomplete = module.evaluate_gate(
        gate,
        [tmp_path],
        expected_run_id="run-1",
    )
    assert row["verdict"] == "FAIL"
    assert incomplete
    assert "GATE_ID_OR_VERDICT_BINDING_MISSING" in row["reason"]


def test_gate_non_json_evidence_must_be_sha256_bound(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "build_m4_report")
    gate = module.load_registry(
        repo_root / "registry/m4_acceptance_gates.yaml"
    )[12]
    safe = tmp_path / "tlc_safe_output.txt"
    unsafe = tmp_path / "tlc_unsafe_output.txt"
    safe.write_text("safe")
    unsafe.write_text("unsafe counterexample")
    execution = {
        "lineage_id": module.LINEAGE_ID,
        "run_id": "run-1",
        "gate_id": "M4-G12",
        "gate_verdict": "PASS",
        "evidence": [
            {
                "path": safe.name,
                "sha256": hashlib.sha256(safe.read_bytes()).hexdigest(),
            },
            {
                "path": unsafe.name,
                "sha256": hashlib.sha256(unsafe.read_bytes()).hexdigest(),
            },
        ],
    }
    (tmp_path / "tlc_execution.json").write_text(json.dumps(execution))
    row, incomplete = module.evaluate_gate(
        gate,
        [tmp_path],
        expected_run_id="run-1",
    )
    assert row["verdict"] == "PASS"
    assert not incomplete


def test_duplicate_gate_evidence_is_failed_and_retained_for_audit(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "build_m4_report")
    gate = module.load_registry(
        repo_root / "registry/m4_acceptance_gates.yaml"
    )[0]
    for dirname in ("copy-a", "copy-b"):
        evidence_dir = tmp_path / dirname
        evidence_dir.mkdir()
        (evidence_dir / gate["evidence"][0]).write_text("{}")
    row, incomplete = module.evaluate_gate(
        gate,
        [tmp_path],
        expected_run_id="run-1",
    )
    assert row["verdict"] == "FAIL"
    assert incomplete
    assert len(row["evidence"]) == 2
    assert all(item["sha256"] for item in row["evidence"])


def test_g07_pass_requires_controlling_non_exportable_claim(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "build_m4_report")
    gate = module.load_registry(
        repo_root / "registry/m4_acceptance_gates.yaml"
    )[7]
    for name in gate["evidence"]:
        claim = "VTPM_EMULATED" if name == "tpm_probe.json" else None
        payload = {
            "lineage_id": module.LINEAGE_ID,
            "run_id": "run-1",
            "gate_id": "M4-G07",
            "gate_verdict": "PASS",
            "evidence": [],
        }
        if claim:
            payload["claim_class"] = claim
        (tmp_path / name).write_text(json.dumps(payload))
    row, incomplete = module.evaluate_gate(
        gate,
        [tmp_path],
        expected_run_id="run-1",
    )
    assert row["verdict"] == "FAIL"
    assert incomplete
    assert "G07_PASS_WITHOUT_NON_EXPORTABLE_SIGNING" in row["reason"]


def test_blocked_fixtures_exclude_full_pass(repo_root: Path):
    module = load_tool(repo_root, "build_m4_report")
    gates = [
        {"id": gate_id, "verdict": "PASS", "evidence": []}
        for gate_id in module.EXPECTED_GATE_IDS
    ]
    fixtures = module.default_fixtures("blocked")
    assert (
        module.overall_verdict(gates, fixtures, False)
        == "M4_PARTIAL_PASS_WITH_BLOCKED_GATES"
    )


def test_fixture_document_rejects_duplicate_ids_and_false_summary(
    repo_root: Path,
    tmp_path: Path,
):
    module = load_tool(repo_root, "build_m4_report")
    catalog = module.load_fixture_catalog(
        repo_root / "registry/m4_fixture_catalog.yaml"
    )
    rows = []
    for fixture_id in module.EXPECTED_FIXTURE_IDS:
        rows.append(
            {
                "id": fixture_id,
                "status": "BLOCKED",
                "destructive": bool(catalog[fixture_id]["destructive"]),
                "executed": False,
                "evidence_class": "E0_DECLARATION",
                "reason": "BACKEND_UNAVAILABLE",
                "evidence": [],
            }
        )
    rows[-1]["id"] = rows[-2]["id"]
    document = {
        "schema_version": 1,
        "lineage_id": module.LINEAGE_ID,
        "run_id": "run-1",
        "status": "PASS",
        "backend_available": False,
        "katy_guest_marker_verified": False,
        "fixtures": rows,
        "summary": {
            "total": 42,
            "pass": 42,
            "pass_fail_closed": 0,
            "fail": 0,
            "blocked": 0,
            "skip_not_applicable": 0,
        },
        "claim_boundary": {
            "blocked_is_pass": False,
            "backend_absence_is_pass": False,
            "destructive_host_execution_permitted": False,
        },
    }
    path = tmp_path / "m4_fixture_results.json"
    path.write_text(json.dumps(document))
    fixtures, _, errors = module.load_fixture_document(
        path,
        allowed_roots=[tmp_path],
        fixture_catalog=catalog,
        expected_run_id="run-1",
    )
    assert errors
    assert all(row["status"] == "BLOCKED" for row in fixtures)


def test_partial_report_is_blocked_phase_not_pass(repo_root: Path, tmp_path: Path):
    module = load_tool(repo_root, "run_m4")
    output = tmp_path / "report.json"
    output.write_text(
        json.dumps({"overall_verdict": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES"})
    )
    result = module.execute(
        "partial",
        [sys.executable, "-c", "raise SystemExit(3)"],
        output_path=output,
    )
    assert result["status"] == "BLOCKED"


def test_fixture_phase_does_not_mask_failure_when_other_rows_are_blocked(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
):
    module = load_tool(repo_root, "run_m4")
    captured = {}

    def fake_execute(*_args, **_kwargs):
        return {
            "name": "m4_fixtures",
            "command": [],
            "returncode": 1,
            "stdout": "",
            "stderr": "",
            "status": "FAIL",
            "reported_verdict": "FAIL",
        }

    def fake_write_phase(name, rows, evidence_dir):
        captured.update(name=name, rows=rows, evidence_dir=evidence_dir)
        return 1 if rows[0]["status"] == "FAIL" else 3

    monkeypatch.setattr(module, "execute", fake_execute)
    monkeypatch.setattr(module, "write_phase", fake_write_phase)
    args = SimpleNamespace(
        fixture_scope="static",
        fixture_backend="test.backend",
        run_id="run-1",
        allow_destructive=False,
        katy_target_marker=None,
        guest_runtime_evidence=None,
        capabilities=None,
    )
    assert module.run_fixtures(args, tmp_path) == 1
    assert captured["rows"][0]["status"] == "FAIL"


def test_missing_tlc_binary_is_blocked_not_pass(
    repo_root: Path, tmp_path: Path
):
    module = load_tool(repo_root, "run_m4")
    missing = tmp_path / "missing-tla2tools.jar"
    assert module.run_tlc_gate(missing, tmp_path) == 0
    payload = json.loads((tmp_path / "tlc_execution.json").read_text())
    assert payload["gate_verdict"] == "BLOCKED"
    assert payload["actual_tlc"] is False


def test_tlc_gate_rejects_unrelated_unsafe_counterexample(
    repo_root: Path, tmp_path: Path, monkeypatch
):
    module = load_tool(repo_root, "run_m4")
    jar = tmp_path / "tla2tools.jar"
    jar.write_bytes(b"checksum is mocked in this unit test")

    def fake_hash_file(path, algorithm):
        if algorithm == "sha1":
            return module.EXPECTED_TLA2TOOLS_SHA1
        return "0" * 64

    def fake_run(command, **kwargs):
        if "tla2sany.SANY" in command:
            return SimpleNamespace(returncode=0, stdout="SANY OK", stderr="")
        if "M4_Safe.cfg" in command:
            return SimpleNamespace(
                returncode=0,
                stdout="Model checking completed. No error has been found.",
                stderr="",
            )
        return SimpleNamespace(
            returncode=12,
            stdout=(
                "Error: Invariant "
                "HardwareClaimNeverExceedsEvidenceClass is violated.\n"
                "State 2: <UnsafeOverclaimHardware>\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(module, "hash_file", fake_hash_file)
    monkeypatch.setattr(module.shutil, "which", lambda _: "/usr/bin/java")
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    assert module.run_tlc_gate(jar, tmp_path, "run-1") == 1
    payload = json.loads((tmp_path / "tlc_execution.json").read_text())
    assert payload["gate_verdict"] == "FAIL"
    assert (
        payload["unsafe"]["expected_invariant"]
        == "CommitRequiresValidLocalAndRequiredRemoteWitness"
    )
    assert payload["unsafe"]["expected_counterexample_observed"] is False
