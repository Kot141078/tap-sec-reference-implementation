import hashlib
import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
OBSERVED_AT = "2026-07-25T12:00:00+00:00"
SHA256 = "a" * 64
CANONICAL_CATALOG_SHA256 = (
    "eba9df67cf49385dde5e67b81bf55a975d85497ae2e883939a5d5eea9ab2321b"
)
DESTRUCTIVE_FIXTURES = {
    6,
    8,
    13,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    30,
}


def validator(repo_root: Path, name: str) -> Draft202012Validator:
    schema = json.loads((repo_root / "schemas" / name).read_text())
    return Draft202012Validator(schema)


def blocked_fixture_rows() -> list[dict]:
    return [
        {
            "id": f"M4-FX-{index:02d}",
            "status": "BLOCKED",
            "destructive": index in DESTRUCTIVE_FIXTURES,
            "executed": False,
            "evidence_class": "E0_DECLARATION",
            "started_at": OBSERVED_AT,
            "finished_at": OBSERVED_AT,
            "reason": "BLOCKED_TEST_PREREQUISITE",
            "evidence": [],
        }
        for index in range(1, 43)
    ]


def blocked_fixture_report() -> dict:
    return {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "run_id": "M4-FIXTURES-TEST",
        "started_at": OBSERVED_AT,
        "finished_at": OBSERVED_AT,
        "status": "BLOCKED",
        "backend_available": False,
        "execution_scope": "STATIC_ONLY",
        "katy_guest_marker_verified": False,
        "target_marker_sha256": None,
        "guest_runtime_evidence_verified": None,
        "fixtures": blocked_fixture_rows(),
        "summary": {
            "total": 42,
            "pass": 0,
            "pass_fail_closed": 0,
            "fail": 0,
            "blocked": 42,
            "skip_not_applicable": 0,
        },
        "claim_boundary": {
            "blocked_is_pass": False,
            "backend_absence_is_pass": False,
            "destructive_host_execution_permitted": False,
        },
    }


def blocked_run_report() -> dict:
    fixtures = [
        {
            "id": row["id"],
            "status": row["status"],
            "destructive": row["destructive"],
            "executed": row["executed"],
            "evidence_class": row["evidence_class"],
            "reason": row["reason"],
            "evidence": row["evidence"],
        }
        for row in blocked_fixture_rows()
    ]
    return {
        "release_id": "TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2",
        "lineage_id": LINEAGE_ID,
        "run_id": "M4-REPORT-TEST",
        "started_at": OBSERVED_AT,
        "finished_at": OBSERVED_AT,
        "overall_verdict": "INCOMPLETE",
        "gates": [
            {
                "id": f"M4-G{index:02d}",
                "verdict": "BLOCKED",
                "reason": "BLOCKED_TEST_PREREQUISITE",
                "evidence": [],
            }
            for index in range(15)
        ],
        "fixtures": fixtures,
        "claim_boundary": {
            "production_ready": False,
            "normative": False,
            "hostile_root_resistance": False,
            "physical_hardware_root": False,
            "remote_physical_witness": False,
            "direct_energy_joules": False,
            "actual_tlc": False,
            "blocked_is_pass": False,
            "service_availability_implies_continuity": False,
        },
        "artifacts": [],
    }


def test_m4_catalog_is_exact_canonical_input_copy(repo_root: Path):
    catalog_path = repo_root / "registry/m4_fixture_catalog.yaml"
    assert hashlib.sha256(catalog_path.read_bytes()).hexdigest() == (
        CANONICAL_CATALOG_SHA256
    )


def test_m4_catalog_and_generated_fixture_schema_have_exact_parity(
    repo_root: Path,
):
    rows = yaml.safe_load(
        (repo_root / "registry/m4_fixture_catalog.yaml").read_text()
    )["fixtures"]
    by_id = {row["id"]: row for row in rows}
    assert len(rows) == 42
    assert len(by_id) == 42
    assert {
        int(fixture_id.removeprefix("M4-FX-"))
        for fixture_id, row in by_id.items()
        if row["destructive"]
    } == DESTRUCTIVE_FIXTURES

    schema = json.loads(
        (repo_root / "schemas/m4-fixture-results.schema.json").read_text()
    )
    generated_bindings = [
        (
            item["allOf"][1]["properties"]["id"]["const"],
            item["allOf"][1]["properties"]["destructive"]["const"],
        )
        for item in schema["properties"]["fixtures"]["prefixItems"]
    ]
    assert generated_bindings == [
        (row["id"], row["destructive"]) for row in rows
    ]


def test_m4_catalog_has_exact_canonical_requirements(repo_root: Path):
    rows = yaml.safe_load(
        (repo_root / "registry/m4_fixture_catalog.yaml").read_text()
    )["fixtures"]
    assert {
        row["id"]: row["requires"] for row in rows if row["requires"]
    } == {
        "M4-FX-11": ["TPM or vTPM"],
        "M4-FX-12": ["TPM sealed credential"],
        "M4-FX-13": ["TPM PCR policy"],
        "M4-FX-14": ["physical TPM signing"],
        "M4-FX-15": ["swtpm"],
        "M4-FX-16": ["remote witness"],
        "M4-FX-17": ["remote witness"],
        "M4-FX-28": ["remote witness"],
        "M4-FX-38": ["direct energy sensor"],
        "M4-FX-40": ["official pinned tla2tools"],
    }


def test_m4_g07_preserves_controlling_claim_separation(repo_root: Path):
    gates = yaml.safe_load(
        (repo_root / "registry/m4_acceptance_gates.yaml").read_text()
    )["gates"]
    gate = next(row for row in gates if row["id"] == "M4-G07")
    assert gate["claim_separation"] == [
        "SOFTWARE",
        "VTPM_EMULATED",
        "TPM_SEALED_CREDENTIAL",
        "TPM_NON_EXPORTABLE_SIGNING",
    ]


def test_m4_topology_allows_qemu_tcg_only_as_a_dedicated_systemd_vm(
    repo_root: Path,
):
    topology = yaml.safe_load(
        (repo_root / "registry/m4_topology.yaml").read_text()
    )
    fallback = topology["fallback_topology"]
    assert fallback["kind"] == "QEMU_TCG"
    assert fallback["systemd_pid1_required"] is True
    assert fallback["dedicated_guest_disk_required"] is True
    assert fallback["host_directory_passthrough_allowed"] is False
    assert "SYSTEMD_NSPAWN_DISK_IMAGE_FOR_DESTRUCTIVE_TESTS" in topology[
        "prohibited_topologies"
    ]


def test_fixture_result_schema_accepts_exact_truthful_blocked_campaign(
    repo_root: Path,
):
    payload = blocked_fixture_report()
    assert list(
        validator(repo_root, "m4-fixture-results.schema.json").iter_errors(
            payload
        )
    ) == []


def test_fixture_result_schema_rejects_duplicate_or_wrong_catalog_binding(
    repo_root: Path,
):
    check = validator(repo_root, "m4-fixture-results.schema.json")
    duplicate = blocked_fixture_report()
    duplicate["fixtures"][1]["id"] = "M4-FX-01"
    assert list(check.iter_errors(duplicate))

    wrong_destructive = blocked_fixture_report()
    wrong_destructive["fixtures"][6]["destructive"] = True
    assert list(check.iter_errors(wrong_destructive))


def test_fixture_result_schema_rejects_unexecuted_or_evidenceless_pass(
    repo_root: Path,
):
    check = validator(repo_root, "m4-fixture-results.schema.json")
    payload = blocked_fixture_report()
    payload["backend_available"] = True
    row = payload["fixtures"][0]
    row["status"] = "PASS"
    row["reason"] = None
    assert list(check.iter_errors(payload))


def test_fixture_result_schema_allows_audited_preexecution_failure(
    repo_root: Path,
):
    check = validator(repo_root, "m4-fixture-results.schema.json")
    payload = blocked_fixture_report()
    payload["backend_available"] = True
    payload["status"] = "FAIL"
    payload["fixtures"][0].update(
        {
            "status": "FAIL",
            "executed": False,
            "reason": "BACKEND_EXCEPTION:RuntimeError",
            "evidence": [{"path": "fx01_raw.json", "sha256": SHA256}],
        }
    )
    payload["summary"]["blocked"] = 41
    payload["summary"]["fail"] = 1
    assert list(check.iter_errors(payload)) == []


def test_fixture_result_schema_rejects_destructive_pass_outside_gated_scope(
    repo_root: Path,
):
    check = validator(repo_root, "m4-fixture-results.schema.json")
    payload = blocked_fixture_report()
    payload["backend_available"] = True
    row = payload["fixtures"][5]
    row.update(
        {
            "status": "PASS",
            "executed": True,
            "evidence_class": "E3_KATY_GUEST_EXECUTION",
            "reason": None,
            "evidence": [{"path": "fx06.json", "sha256": SHA256}],
        }
    )
    assert list(check.iter_errors(payload))


def test_fixture_result_schema_binds_distinct_physical_claim_to_e4(
    repo_root: Path,
):
    check = validator(repo_root, "m4-fixture-results.schema.json")
    payload = blocked_fixture_report()
    payload["backend_available"] = True
    payload["execution_scope"] = "KATY_GUEST_NON_DESTRUCTIVE"
    row = payload["fixtures"][15]
    row.update(
        {
            "status": "PASS",
            "executed": True,
            "evidence_class": "E2_SYNTHETIC_EXECUTION",
            "failure_domain_claim": "REMOTE_WITNESS_DISTINCT_PHYSICAL_HOST",
            "reason": None,
            "evidence": [{"path": "fx16.json", "sha256": SHA256}],
        }
    )
    assert list(check.iter_errors(payload))


def test_run_report_schema_accepts_exact_truthful_incomplete_report(
    repo_root: Path,
):
    payload = blocked_run_report()
    assert list(
        validator(repo_root, "m4-run-report.schema.json").iter_errors(payload)
    ) == []


def test_run_report_schema_rejects_duplicate_gate_and_fixture_ids(
    repo_root: Path,
):
    check = validator(repo_root, "m4-run-report.schema.json")
    duplicate_gate = blocked_run_report()
    duplicate_gate["gates"][1]["id"] = "M4-G00"
    assert list(check.iter_errors(duplicate_gate))

    duplicate_fixture = blocked_run_report()
    duplicate_fixture["fixtures"][1]["id"] = "M4-FX-01"
    assert list(check.iter_errors(duplicate_fixture))


def test_run_report_schema_rejects_unhashed_evidence_and_claim_overreach(
    repo_root: Path,
):
    check = validator(repo_root, "m4-run-report.schema.json")
    unhashed = blocked_run_report()
    unhashed["artifacts"] = [{"path": "gate.json"}]
    assert list(check.iter_errors(unhashed))

    overclaim = blocked_run_report()
    overclaim["claim_boundary"]["physical_hardware_root"] = True
    assert list(check.iter_errors(overclaim))


def test_run_report_schema_rejects_full_pass_with_blocked_results(
    repo_root: Path,
):
    payload = blocked_run_report()
    payload["overall_verdict"] = "M4_FULL_PASS"
    assert list(
        validator(repo_root, "m4-run-report.schema.json").iter_errors(payload)
    )


def test_run_report_schema_requires_controlling_claims_for_g06_and_g07_pass(
    repo_root: Path,
):
    check = validator(repo_root, "m4-run-report.schema.json")
    g07_without_claim = blocked_run_report()
    g07_without_claim["gates"][7].update(
        {
            "verdict": "PASS",
            "reason": None,
            "evidence": [{"path": "tpm_probe.json", "sha256": SHA256}],
        }
    )
    assert list(check.iter_errors(g07_without_claim))

    g06_without_domain = blocked_run_report()
    g06_without_domain["gates"][6].update(
        {
            "verdict": "PASS",
            "reason": None,
            "evidence": [
                {"path": "failure_domain_evidence.json", "sha256": SHA256}
            ],
        }
    )
    assert list(check.iter_errors(g06_without_domain))


def test_m4_schemas_reject_wrong_lineage_and_missing_claim_boundary(
    repo_root: Path,
):
    fixture_check = validator(repo_root, "m4-fixture-results.schema.json")
    wrong_lineage = blocked_fixture_report()
    wrong_lineage["lineage_id"] = (
        "urn:uuid:00000000-0000-0000-0000-000000000000"
    )
    assert list(fixture_check.iter_errors(wrong_lineage))

    run_check = validator(repo_root, "m4-run-report.schema.json")
    missing_claim = blocked_run_report()
    del missing_claim["claim_boundary"]
    assert list(run_check.iter_errors(missing_claim))
