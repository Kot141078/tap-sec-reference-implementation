import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"


def test_m4_schemas_are_draft_2020_12(repo_root: Path):
    names = {
        "node-attestation.schema.json",
        "hardware-key-state.schema.json",
        "remote-append-request.schema.json",
        "remote-append-receipt.schema.json",
        "remote-witness-config.schema.json",
        "m4-fixture-results.schema.json",
        "m4-run-report.schema.json",
    }
    for name in names:
        schema = json.loads((repo_root / "schemas" / name).read_text())
        Draft202012Validator.check_schema(schema)


def test_hardware_schema_rejects_vtpm_as_non_exportable_physical_signing(
    repo_root: Path,
):
    schema = json.loads(
        (repo_root / "schemas/hardware-key-state.schema.json").read_text()
    )
    instance = {
        "schema_version": 1,
        "lineage_id": LINEAGE_ID,
        "probe_scope": "KATY_GUEST",
        "claim_class": "TPM_NON_EXPORTABLE_SIGNING",
        "verdict": "PASS",
        "device_origin": "GUEST_VTPM",
        "private_material_exported": False,
        "object_name": "name",
        "public_area_hash": "a" * 64,
        "object_attributes": [
            "fixedTPM",
            "fixedParent",
            "sensitiveDataOrigin",
            "sign",
        ],
        "sign_verify_demonstrated": True,
        "export_attempt_result": "DENIED",
        "observed_at": "2026-07-25T12:00:00+00:00",
        "evidence": [],
    }
    errors = list(Draft202012Validator(schema).iter_errors(instance))
    assert errors


def test_m4_fixture_and_gate_registries_are_complete(repo_root: Path):
    fixtures = yaml.safe_load(
        (repo_root / "registry/m4_fixture_catalog.yaml").read_text()
    )["fixtures"]
    gates = yaml.safe_load(
        (repo_root / "registry/m4_acceptance_gates.yaml").read_text()
    )["gates"]
    assert [row["id"] for row in fixtures] == [
        f"M4-FX-{index:02d}" for index in range(1, 43)
    ]
    assert [row["id"] for row in gates] == [
        f"M4-G{index:02d}" for index in range(15)
    ]


def test_systemd_templates_use_named_accounts_and_fixed_sysusers(repo_root: Path):
    service = (repo_root / "deploy/systemd/katy-tapsec@.service.template").read_text()
    keyd = (repo_root / "deploy/systemd/katy-keyd.service.template").read_text()
    sysusers = (repo_root / "deploy/systemd/katy-sysusers.conf.template").read_text()
    assert "User=katy-%i" in service
    assert "Group=katy-%i" in service
    assert "PrivateDevices=yes" in service
    assert "RestrictAddressFamilies=AF_UNIX" in service
    assert "ProtectSystem=strict" in service
    assert "User=katy-keyd" in keyd
    assert "DevicePolicy=closed" in keyd
    for offset, name in enumerate(
        ("anchor", "witness", "state", "authority", "memory", "keyd", "supervisor"),
        start=33001,
    ):
        assert f"u katy-{name} {offset} " in sysusers


def test_remote_witness_is_separate_and_pinned(repo_root: Path):
    unit = (
        repo_root
        / "deploy/remote-witness/katy-remote-witness.service.template"
    ).read_text()
    config = json.loads(
        (repo_root / "deploy/remote-witness/server.json.template").read_text()
    )
    assert "User=katy-remote-witness" in unit
    assert "IPAddressDeny=any" in unit
    assert config["lineage_id"] == LINEAGE_ID
    assert config["hash_only_payload"] is True
    assert config["verify_full_chain_on_startup"] is True
    assert len(config["tls"]["allowed_client_certificate_sha256"]) == 1


def test_m4_formal_model_and_configs_cover_required_invariants(repo_root: Path):
    model = (repo_root / "formal/M4_ExternalAnchoredCommit.tla").read_text()
    safe = (repo_root / "formal/M4_Safe.cfg").read_text()
    unsafe = (repo_root / "formal/M4_Unsafe.cfg").read_text()
    invariants = {
        "CommitRequiresValidLocalAndRequiredRemoteWitness",
        "RemoteSequenceNeverRegresses",
        "SameSequenceCannotBindDifferentRoot",
        "CloneCannotSilentlyReuseActiveNodeIdentity",
        "RollbackDetectionBlocksAppend",
        "UnavailableRemoteDoesNotBecomeSuccess",
        "HardwareClaimNeverExceedsEvidenceClass",
    }
    for invariant in invariants:
        assert f"{invariant} ==" in model
        assert f"INVARIANT {invariant}" in safe
        assert f"INVARIANT {invariant}" in unsafe
    assert "UnsafeMode = FALSE" in safe
    assert "UnsafeMode = TRUE" in unsafe
    assert "MaxSequence == 2" in model
    assert unsafe.index(
        "INVARIANT CommitRequiresValidLocalAndRequiredRemoteWitness"
    ) < unsafe.index("INVARIANT HardwareClaimNeverExceedsEvidenceClass")

    targeted_unsafe = model.split("UnsafeCommitWithoutWitness ==", 1)[1].split(
        "UnsafeAcceptSequenceRegression ==", 1
    )[0]
    assert "\n    /\\ committed\n" not in targeted_unsafe
    competing_actions = (
        "UnsafeAcceptSequenceRegression",
        "UnsafeBindConflictingRoot",
        "UnsafeAppendAfterRollback",
        "UnsafeOverclaimHardware",
    )
    for index, action in enumerate(competing_actions):
        following = (
            competing_actions[index + 1]
            if index + 1 < len(competing_actions)
            else "Next"
        )
        block = model.split(f"{action} ==", 1)[1].split(f"{following} ==", 1)[0]
        assert "\n    /\\ committed\n" in block
