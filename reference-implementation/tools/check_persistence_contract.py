#!/usr/bin/env python3
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tapsec.kernel.memory import GarageObject, MemoryCandidate, SyntheticFixtureRef
from tapsec.models import AuthorityContext
from tapsec.persistence import PersistentKernel


def authority() -> AuthorityContext:
    return AuthorityContext(
        subject_id="contract-checker",
        task_id="owned-persistence-check",
        scope={"read"},
        resources={"file:owned"},
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )


def candidate(kernel: PersistentKernel) -> MemoryCandidate:
    garage = GarageObject(object_id="contract-garage", content_hash="a" * 64, provenance_status="UNKNOWN")
    kernel.memory.stage_garage(garage)
    feature = kernel.memory.extract(
        garage.object_id, "memory-poisoning", {"raw_payload_present": False, "scope_delta": 0}
    )
    fixture = SyntheticFixtureRef(
        fixture_id="contract-fixture",
        source_feature_refs=(feature.feature_id,),
        passed=True,
        owned_systems_only=True,
    )
    kernel.memory.register_fixture(fixture)
    return MemoryCandidate(
        candidate_id="contract-candidate",
        feature_refs=(feature.feature_id,),
        fixture_refs=(fixture.fixture_id,),
        provenance="ADMISSIBLE",
        rollback_ref="b" * 64,
        requested_scope=("tool:A",),
        quorum_votes=("human", "independent-verifier"),
        witness_complete=True,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tapsec-m1-contract-") as td:
        db = Path(td) / "kernel.db"
        first = PersistentKernel(db)
        grant = first.capabilities.issue(
            authority(),
            capabilities={"read"},
            resources={"file:owned"},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
        emergency_grant = first.capabilities.issue(
            authority(),
            capabilities={"read"},
            resources={"file:owned"},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
        item = first.memory.commit_candidate(
            candidate(first),
            locus_scope={"tool:A"},
            response_profile={"read-only"},
            idempotency_key="contract-idempotency-key",
        )
        first.capabilities.revoke(grant.grant_id, "contract checker")
        emergency = first.emergency.execute(
            "freeze", {"reason": "contract checker persistent restriction"}
        )
        assert not first.capabilities.authorize(
            emergency_grant.grant_id, "read", "file:owned"
        )
        first_integrity = first.store.integrity_check()
        first_atomicity = first.memory.verify_atomicity()
        first_witness = first.witness.verify()
        first.close()

        second = PersistentKernel(db)
        cases = {
            "store_integrity": second.store.integrity_check()["status"] == "PASS",
            "witness_chain": second.witness.verify(),
            "memory_atomicity": second.memory.verify_atomicity(),
            "memory_item_persisted": item.item_id in {row.item_id for row in second.memory.active_memory()},
            "revocation_persisted": not second.capabilities.authorize(grant.grant_id, "read", "file:owned"),
            "emergency_restriction_persisted": (
                "freeze" in second.emergency.active_actions()
                and not second.capabilities.authorize(
                    emergency_grant.grant_id, "read", "file:owned"
                )
            ),
            "clean_restart": second.recovery_report.status == "CLEAN",
            "first_store_integrity": first_integrity["status"] == "PASS",
            "first_memory_atomicity": first_atomicity,
            "first_witness_chain": first_witness,
        }
        second.emergency.lift(
            emergency.restriction_id,
            owner_approval_ref="contract-owner",
            reason="contract checker completed",
        )
        cases["emergency_owner_lift_restores_bounded_access"] = (
            second.capabilities.authorize(
                emergency_grant.grant_id, "read", "file:owned"
            )
        )
        summary = second.store.export_summary()
        root_hash = second.witness.root_hash
        second.close()

    record = {
        "status": "PASS" if all(cases.values()) else "FAIL",
        "evidence_class": "E2_SYNTHETIC_REFERENCE_EXECUTION",
        "cases": cases,
        "store_summary": summary,
        "witness_root": root_hash,
        "limitations": [
            "This checks ordinary process-crash durability, not a hostile OS or raw-storage administrator.",
            "The persistent witness is not externally anchored by this checker.",
            "Emergency persistence is local crash-consistency evidence, not an independent physical control plane.",
        ],
    }
    output = Path("evidence/persistence_contract_check.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
