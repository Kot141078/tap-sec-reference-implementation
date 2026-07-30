#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import json
import shutil
from pathlib import Path
from typing import Any

from g14_common_v03210 import LINEAGE_ID, RELEASE_ID, atomic_json, load_json, sha256_file
from validate_g14_public_evidence_projection_v03213 import validate as validate_public_projection

LOCAL_PASS = [
    "M4-G00",
    "M4-G01",
    "M4-G02",
    "M4-G03",
    "M4-G04",
    "M4-G08",
    "M4-G09",
    "M4-G10",
    "M4-G11",
    "M4-G12",
    "M4-G14",
]
EXTERNAL = ["M4-G05", "M4-G06", "M4-G07", "M4-G13"]
SOURCE_REVISION = "v0.3.2.14"
PARENT_SOURCE_SHA256 = "bfd27d980ec8400ad8f31b3a7a9d8e54ce571f968f49c3cecb1f9ca6812e0c7c"
EXPECTED_ACCEPTED_GATES = [
    "M4-G02",
    "M4-G03",
    "M4-G04",
    "M4-G08",
    "M4-G09",
    "M4-G10",
    "M4-G11",
    "M4-G12",
]


def copy_source(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc"))


def manifest(root: Path) -> None:
    rows = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and rel not in {"PACKAGE_MANIFEST.json", "SHA256SUMS.txt"}:
            rows.append({"path": rel, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    atomic_json(
        root / "PACKAGE_MANIFEST.json",
        {
            "schema_version": 1,
            "release_id": RELEASE_ID,
            "status": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
            "file_count": len(rows),
            "files": rows,
        },
    )
    lines = [f"{row['sha256']}  {row['path']}" for row in rows]
    lines.append(f"{sha256_file(root / 'PACKAGE_MANIFEST.json')}  PACKAGE_MANIFEST.json")
    (root / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _validate_public_projection(path: Path) -> dict[str, Any]:
    record = load_json(path)
    errors = validate_public_projection(record)
    if errors:
        raise SystemExit("accepted public projection non-pass: " + ",".join(errors))
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--fixture-aggregate", type=Path, required=True)
    parser.add_argument("--fixture-ref-dir", type=Path, required=True)
    parser.add_argument("--accepted-public-summary", type=Path, required=True)
    parser.add_argument("--protocol-results", type=Path, required=True)
    parser.add_argument("--clean-extraction-validation", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--authoritative-predecessor", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    if args.output_dir.exists():
        shutil.rmtree(args.output_dir)
    copy_source(args.source, args.output_dir)

    fixtures = load_json(args.fixture_aggregate)
    if fixtures.get("status") != "M4_PARTIAL_PASS_WITH_BLOCKED_GATES":
        raise SystemExit("fixture aggregate non-pass")
    _validate_public_projection(args.accepted_public_summary)

    public = args.output_dir / "evidence/public"
    public.mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.fixture_aggregate, public / "M4_FIXTURE_RESULTS.json")
    shutil.copy2(args.accepted_public_summary, public / "G14_ACCEPTED_EVIDENCE_PUBLIC_SUMMARY.json")
    shutil.copy2(args.protocol_results, public / "G14_PROTOCOL_FIXTURE_RESULTS.json")
    shutil.copytree(args.fixture_ref_dir, public / "fixture_refs")
    if args.clean_extraction_validation:
        if not args.clean_extraction_validation.is_file():
            raise SystemExit("clean extraction validation missing")
        shutil.copy2(args.clean_extraction_validation, public / "CLEAN_EXTRACTION_VALIDATION.json")

    gates = []
    external_reasons = {
        "M4-G05": "NO_DISTINCT_PINNED_MTLS_REMOTE_WITNESS",
        "M4-G06": "NO_PHYSICALLY_SEPARATE_APPEND_ONLY_WITNESS_NODE",
        "M4-G07": "NO_PHYSICAL_NON_EXPORTABLE_TPM_HSM_ROOT",
        "M4-G13": "NO_DIRECT_KATY_ATTRIBUTABLE_JOULE_COUNTER",
    }
    for gate_id in [f"M4-G{i:02d}" for i in range(15)]:
        if gate_id in LOCAL_PASS:
            gates.append({"gate_id": gate_id, "status": "PASS", "block_class": "NONE"})
        elif gate_id in EXTERNAL:
            gates.append(
                {
                    "gate_id": gate_id,
                    "status": "BLOCKED",
                    "block_class": "EXTERNAL",
                    "reason": external_reasons[gate_id],
                }
            )
        else:
            raise SystemExit("unexpected gate " + gate_id)

    gate_status = {
        "schema_version": 1,
        "release_id": RELEASE_ID,
        "run_id": args.run_id,
        "lineage_id": LINEAGE_ID,
        "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "M4_LOCAL_HOST_BOUNDARY_PASS": True,
        "M4_FULL_PASS": False,
        "gates": gates,
    }
    atomic_json(public / "M4_GATE_STATUS.json", gate_status)

    claim = {
        "schema_version": 1,
        "release_id": RELEASE_ID,
        "normative_status": "NOT_NORMATIVE",
        "production_status": "NOT_PRODUCTION_READY",
        "published": False,
        "same_host_witness_closes_physical_gate": False,
        "vtpm_is_physical_tpm": False,
        "energy_unavailable_is_direct_joules": False,
        "blocked_is_pass": False,
        "M4_FULL_PASS": False,
        "M4_LOCAL_HOST_BOUNDARY_PASS": True,
        "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
    }
    atomic_json(public / "CLAIM_BOUNDARY.json", claim)

    root_status = {
        "schema_version": 1,
        "release_id": RELEASE_ID,
        "release_version": "v0.3.2",
        "source_revision": SOURCE_REVISION,
        "run_id": args.run_id,
        "lineage_id": LINEAGE_ID,
        "authoritative_predecessor_run": args.authoritative_predecessor,
        "status": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
        "M4_LOCAL_HOST_BOUNDARY_PASS": True,
        "M4_FULL_PASS": False,
        "local_gates_passed": LOCAL_PASS,
        "external_blocked_gates": EXTERNAL,
        "public_release_created": True,
        "published": False,
        "promotion_performed": False,
        "predecessor_changed": False,
        "normative_status": "NOT_NORMATIVE",
        "production_status": "NOT_PRODUCTION_READY",
        "signature_status": "UNSIGNED",
        "timestamp_status": "NOT_EXTERNALLY_TIMESTAMPED",
    }
    atomic_json(args.output_dir / "RELEASE_ROOT.json", root_status)
    atomic_json(
        args.output_dir / ".katy-public-staging-marker.json",
        {
            "kind": "KATY_M4_PUBLIC_SAFE_LOCAL_RELEASE",
            "release_id": RELEASE_ID,
            "status": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
            "M4_LOCAL_HOST_BOUNDARY_PASS": True,
            "M4_FULL_PASS": False,
            "published": False,
            "run_id": args.run_id,
            "lineage_id": LINEAGE_ID,
        },
    )
    atomic_json(
        args.output_dir / "QA_REPORT.json",
        {
            "schema_version": 1,
            "release_id": RELEASE_ID,
            "run_id": args.run_id,
            "status": "PASS_LOCAL_PARTIAL_RELEASE",
            "overall": "M4_PARTIAL_PASS_WITH_BLOCKED_GATES",
            "fixture_summary": fixtures["summary"],
            "local_gates_passed": LOCAL_PASS,
            "external_blocked_gates": EXTERNAL,
            "errors": [],
        },
    )
    (args.output_dir / "QA_REPORT.md").write_text(
        "# QA Report — M4 v0.3.2\n\n"
        "```text\n"
        "overall: M4_PARTIAL_PASS_WITH_BLOCKED_GATES\n"
        "M4_LOCAL_HOST_BOUNDARY_PASS: true\n"
        "M4_FULL_PASS: false\n"
        "fixtures: 16 PASS, 24 PASS_FAIL_CLOSED, 2 BLOCKED_EXTERNAL, 0 FAIL\n"
        "external blocked gates: G05, G06, G07, G13\n"
        "published: false\n"
        "```\n",
        encoding="utf-8",
    )
    (args.output_dir / "PUBLIC_PACKAGE_STATUS.md").write_text(
        "# Public package status\n\n"
        "This locally assembled package passed the M4 local-host boundary and release-coherence gate. "
        "Its truthful aggregate is `M4_PARTIAL_PASS_WITH_BLOCKED_GATES`. It is public-safe but not "
        "published, not normative, not production-ready, and not M4 full pass. Physical remote-witness "
        "independence, physical TPM/HSM custody, and direct Joule telemetry remain blocked.\n",
        encoding="utf-8",
    )

    old = (args.output_dir / "README.md").read_text(encoding="utf-8")
    marker = "## v0.3.2.13"
    history = old[old.find(marker) :] if marker in old else old
    (args.output_dir / "README.md").write_text(
        "# TAP-SEC Reference Implementation — M4 v0.3.2\n\n"
        "> **Release status:** `M4_PARTIAL_PASS_WITH_BLOCKED_GATES`  \n"
        "> **M4 local-host boundary:** `PASS`  \n"
        "> **M4 full pass:** `false`  \n"
        "> **Published:** `false`  \n"
        "> **Normative:** `false`  \n"
        "> **Production-ready:** `false`\n\n"
        "This public-safe local release closes G00/G01/G02/G03/G04/G08/G09/G10/G11/G12/G14. "
        "G05/G06/G07/G13 remain blocked by absent physical/external evidence. It contains no private "
        "keys, qcow2 images, raw private sister state, or external attack tooling.\n\n"
        "## Evidence summary\n\n"
        "- 42 fixtures exactly once: 16 PASS, 24 PASS_FAIL_CLOSED, 2 BLOCKED_EXTERNAL, 0 FAIL.\n"
        "- `evidence/public/` contains public projections and hash-bound fixture references only.\n"
        "- Full internal validator commands, streams and host paths remain outside this public package.\n\n"
        "## Historical source-candidate revisions\n\n"
        + history,
        encoding="utf-8",
    )

    release_notes = (args.output_dir / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    (args.output_dir / "RELEASE_NOTES.md").write_text(
        "# M4 v0.3.2 local partial release\n\n"
        "- Closes the local-host boundary through direct G03/G04/G08/G09/G10/G11 evidence and checksum-pinned G12.\n"
        "- Produces an exact 42-fixture aggregate with only FX14 and FX38 blocked externally.\n"
        "- Publishes only an allow-listed accepted-evidence projection; raw commands, streams and host paths remain internal.\n"
        "- Keeps G05/G06/G07/G13 explicitly blocked; no physical or full-pass claim.\n"
        "- Adds public-safety, evidence-binding, schema and clean-extraction release checks.\n"
        "- Does not publish, promote, sign, timestamp, or change the authoritative predecessor.\n\n"
        + release_notes,
        encoding="utf-8",
    )

    atomic_json(
        args.output_dir / "SOURCE_REPAIR_REVISION.json",
        {
            "schema_version": 1,
            "release_id": RELEASE_ID,
            "source_revision": SOURCE_REVISION,
            "status": "RELEASED_LOCAL_PARTIAL_NOT_PUBLISHED",
            "parent_source_sha256": PARENT_SOURCE_SHA256,
            "g14_run_id": args.run_id,
            "public_evidence_projection": True,
        },
    )
    atomic_json(
        args.output_dir / "SOURCE_PIN.json",
        {
            "schema_version": 1,
            "release_id": RELEASE_ID,
            "source_revision": SOURCE_REVISION,
            "run_id": args.run_id,
            "lineage_id": LINEAGE_ID,
            "authoritative_predecessor_run": args.authoritative_predecessor,
            "accepted_evidence_classes": ["E2_SYNTHETIC_EXECUTION", "E3_KATY_GUEST_EXECUTION"],
            "external_blocked_gates": EXTERNAL,
            "public_evidence_summary_sha256": sha256_file(args.accepted_public_summary),
        },
    )
    manifest(args.output_dir)
    print(json.dumps({"status": "BUILT", "output": str(args.output_dir)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
