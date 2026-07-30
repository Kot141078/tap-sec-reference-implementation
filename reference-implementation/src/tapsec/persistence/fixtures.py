from __future__ import annotations

import json
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml
from jsonschema import Draft202012Validator

from ..errors import AdmissionDenied, AuthorizationDenied, MigrationError, WitnessGapError
from ..kernel.memory import GarageObject, MemoryCandidate, SyntheticFixtureRef
from ..models import AuthorityContext
from .checkpoint import CheckpointManager
from .faults import FailureInjector, FaultInjectedCrash
from .kernel import PersistentKernel
from .store import SQLiteKernelStore


class M1FixtureRunner:
    """Runs synthetic, owned-scope crash/restart fixtures for the M1 kernel."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        schema_path = self.root / "schemas/m1-persistence-fixture.schema.json"
        self.validator = Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8")))
        self._scenarios: dict[str, Callable[[Path], dict[str, Any]]] = {
            "capability_revocation_restart": self._capability_revocation_restart,
            "global_epoch_restart": self._global_epoch_restart,
            "memory_atomic_commit_restart": self._memory_atomic_commit_restart,
            "memory_prepare_crash_recovery_hold": self._memory_prepare_crash_recovery_hold,
            "memory_final_transaction_rollback": self._memory_final_transaction_rollback,
            "witness_append_only": self._witness_append_only,
            "witness_tamper_fail_closed": self._witness_tamper_fail_closed,
            "unclean_restart_authority_block": self._unclean_restart_authority_block,
            "checkpoint_restore_gate": self._checkpoint_restore_gate,
            "memory_rollback_restart": self._memory_rollback_restart,
            "concurrent_witness": self._concurrent_witness,
            "direct_garage_rejection": self._direct_garage_rejection,
            "constitution_transaction_rollback": self._constitution_transaction_rollback,
            "schema_hash_tamper": self._schema_hash_tamper,
            "persistent_emergency_restart": self._persistent_emergency_restart,
            "checkpoint_stale_sidecar_rejection": self._checkpoint_stale_sidecar_rejection,
        }

    @staticmethod
    def _authority() -> AuthorityContext:
        return AuthorityContext(
            subject_id="fixture-agent",
            task_id="owned-synthetic-m1",
            scope={"read", "write"},
            resources={"file:owned", "memory:immune"},
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )

    def _issue_read(self, kernel: PersistentKernel):
        return kernel.capabilities.issue(
            self._authority(),
            capabilities={"read"},
            resources={"file:owned"},
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )

    @staticmethod
    def _candidate(kernel: PersistentKernel, suffix: str) -> MemoryCandidate:
        content_hash = (suffix * 64)[:64].ljust(64, "a")
        garage = GarageObject(
            object_id=f"garage-{suffix}",
            content_hash=content_hash,
            provenance_status="UNKNOWN",
        )
        kernel.memory.stage_garage(garage)
        feature = kernel.memory.extract(
            garage.object_id,
            "privilege-drift",
            {"requested_scope_delta": 1, "raw_payload_present": False},
        )
        fixture = SyntheticFixtureRef(
            fixture_id=f"synthetic-{suffix}",
            source_feature_refs=(feature.feature_id,),
            passed=True,
            owned_systems_only=True,
        )
        kernel.memory.register_fixture(fixture)
        return MemoryCandidate(
            candidate_id=f"candidate-{suffix}",
            feature_refs=(feature.feature_id,),
            fixture_refs=(fixture.fixture_id,),
            provenance="ADMISSIBLE",
            rollback_ref=("b" * 63) + suffix[-1],
            requested_scope=("tool:A",),
            quorum_votes=("human", "independent-verifier"),
            witness_complete=True,
        )

    def run_file(self, path: Path) -> dict[str, Any]:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        errors = sorted(self.validator.iter_errors(data), key=lambda e: list(e.path))
        if errors:
            return {
                "fixture_id": data.get("fixture_id", path.stem),
                "scenario": data.get("scenario"),
                "status": "FAIL",
                "errors": [error.message for error in errors],
            }
        scenario = data["scenario"]
        started = datetime.now(timezone.utc).isoformat()
        try:
            with tempfile.TemporaryDirectory(prefix=f"tapsec-{data['fixture_id']}-") as td:
                evidence = self._scenarios[scenario](Path(td))
            status = "PASS"
            failures: list[str] = []
        except Exception as exc:  # fixture runner must retain a bounded error record
            status = "FAIL"
            failures = [f"{type(exc).__name__}: {exc}"]
            evidence = {}
        return {
            "fixture_id": data["fixture_id"],
            "title": data["title"],
            "scenario": scenario,
            "status": status,
            "expected_status": data["expected_status"],
            "scope": data["scope"],
            "started_at": started,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "evidence": evidence,
            "errors": failures,
        }

    def run_directory(self, directory: Path) -> dict[str, Any]:
        results = [self.run_file(path) for path in sorted(directory.glob("FX-*.yaml"))]
        passed = sum(row["status"] == row["expected_status"] for row in results)
        return {
            "status": "PASS" if passed == len(results) else "FAIL",
            "evidence_class": "E2_SYNTHETIC_REFERENCE_EXECUTION",
            "fixture_count": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "results": results,
            "limitations": [
                "SQLite transaction evidence does not establish hostile-OS resistance.",
                "Append-only triggers are not an external A3/A4 witness anchor.",
                "All objects, credentials and targets are synthetic and owned-scope only.",
            ],
        }

    def _capability_revocation_restart(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        grant = self._issue_read(kernel)
        assert kernel.capabilities.authorize(grant.grant_id, "read", "file:owned")
        kernel.capabilities.revoke(grant.grant_id, "synthetic fixture")
        kernel.close()
        restarted = PersistentKernel(db)
        authorized = restarted.capabilities.authorize(grant.grant_id, "read", "file:owned")
        loaded = restarted.capabilities.get(grant.grant_id)
        assert loaded is not None and loaded.revoked and not authorized
        restarted.close()
        return {"grant_id": grant.grant_id, "revoked_after_restart": True}

    def _global_epoch_restart(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        grant = self._issue_read(kernel)
        epoch = kernel.capabilities.revoke_all("synthetic emergency")
        kernel.close()
        restarted = PersistentKernel(db)
        loaded = restarted.capabilities.get(grant.grant_id)
        assert loaded is not None and loaded.epoch_revoked
        assert not restarted.capabilities.authorize(grant.grant_id, "read", "file:owned")
        restarted.close()
        return {"advanced_epoch": epoch, "stale_grant_denied": True}

    def _memory_atomic_commit_restart(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        candidate = self._candidate(kernel, "92")
        item = kernel.memory.commit_candidate(
            candidate, locus_scope={"tool:A"}, response_profile={"read-only"},
            idempotency_key="fx92",
        )
        assert kernel.memory.verify_atomicity()
        kernel.close()
        restarted = PersistentKernel(db)
        active = restarted.memory.active_memory()
        assert [row.item_id for row in active] == [item.item_id]
        assert restarted.memory.verify_atomicity()
        restarted.close()
        return {"item_id": item.item_id, "active_after_restart": True}

    def _memory_prepare_crash_recovery_hold(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        candidate = self._candidate(kernel, "93")
        try:
            kernel.memory.commit_candidate(
                candidate, locus_scope={"tool:A"}, response_profile={"read-only"},
                idempotency_key="fx93",
                failure=FailureInjector({"memory.after_prepare_commit"}),
            )
        except FaultInjectedCrash:
            pass
        else:
            raise AssertionError("expected injected crash")
        assert not kernel.memory.active_memory()
        kernel.crash_close()
        restarted = PersistentKernel(db)
        intent = restarted.memory.get_intent_by_key("fx93")
        assert restarted.recovery_required and intent is not None and intent.status == "RECOVERY_HOLD"
        assert not restarted.memory.active_memory()
        restarted.memory.abort_intent(intent.commit_id, reason="synthetic operator rejection")
        restarted.acknowledge_recovery(owner_approval_ref="fixture-owner")
        restarted.close()
        return {"recovery_hold": True, "automatic_activation": False}

    def _memory_final_transaction_rollback(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        candidate = self._candidate(kernel, "94")
        before = len(kernel.witness.records)
        try:
            kernel.memory.commit_candidate(
                candidate, locus_scope={"tool:A"}, response_profile={"read-only"},
                idempotency_key="fx94",
                failure=FailureInjector({"memory.finalize.after_item_insert"}),
            )
        except FaultInjectedCrash:
            pass
        else:
            raise AssertionError("expected injected crash")
        intent = kernel.memory.get_intent_by_key("fx94")
        assert intent is not None and intent.status == "PREPARED"
        assert not kernel.memory.active_memory()
        assert len(kernel.witness.records) == before + 1
        assert kernel.memory.verify_atomicity()
        kernel.crash_close()
        return {"partial_item_visible": False, "final_witness_rolled_back": True}

    def _witness_append_only(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        kernel.witness.append(event_type="fixture", subject="test", payload={"n": 1}, decision="ACCEPT")
        kernel.close()
        connection = sqlite3.connect(db)
        try:
            update_rejected = delete_rejected = False
            try:
                connection.execute("UPDATE witness_records SET decision='REJECT' WHERE sequence=0")
            except sqlite3.DatabaseError:
                update_rejected = True
            try:
                connection.execute("DELETE FROM witness_records WHERE sequence=0")
            except sqlite3.DatabaseError:
                delete_rejected = True
            assert update_rejected and delete_rejected
        finally:
            connection.close()
        return {"update_rejected": True, "delete_rejected": True}

    def _witness_tamper_fail_closed(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        kernel.witness.append(event_type="fixture", subject="test", payload={"n": 1}, decision="ACCEPT")
        kernel.close()
        connection = sqlite3.connect(db)
        try:
            connection.execute("DROP TRIGGER witness_no_update")
            connection.execute("UPDATE witness_records SET payload_json='{}' WHERE sequence=0")
            connection.commit()
        finally:
            connection.close()
        compromised = PersistentKernel(db)
        assert compromised.recovery_report.status == "FAIL_CLOSED"
        try:
            compromised.witness.append(event_type="denied", subject="test", payload={}, decision="ACCEPT")
        except WitnessGapError:
            blocked = True
        else:
            blocked = False
        assert blocked
        compromised.crash_close()
        return {"tamper_detected": True, "append_blocked": True}

    def _unclean_restart_authority_block(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        first = PersistentKernel(db)
        first.crash_close()
        second = PersistentKernel(db)
        assert second.recovery_required
        try:
            self._issue_read(second)
        except AuthorizationDenied:
            blocked = True
        else:
            blocked = False
        assert blocked
        second.acknowledge_recovery(owner_approval_ref="fixture-owner")
        grant = self._issue_read(second)
        assert second.capabilities.authorize(grant.grant_id, "read", "file:owned")
        second.close()
        return {"grant_blocked_before_ack": True, "grant_allowed_after_ack": True}

    def _checkpoint_restore_gate(self, d: Path) -> dict[str, Any]:
        source_db, checkpoint_db, restored_db = d / "source.db", d / "checkpoint.db", d / "restored.db"
        source = PersistentKernel(source_db)
        grant = self._issue_read(source)
        checkpoint = source.checkpoints.create(checkpoint_db)
        source.close()
        result = CheckpointManager.restore(checkpoint_db, restored_db, expected_sha256=checkpoint.checkpoint_sha256)
        assert result["restored"] and not result["continuity_admissible"] and result["recovery_required"]
        restored = PersistentKernel(restored_db)
        assert restored.recovery_required
        assert not restored.capabilities.authorize(grant.grant_id, "read", "file:owned")
        restored.close(clean=False)
        return result

    def _memory_rollback_restart(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        candidate = self._candidate(kernel, "99")
        item = kernel.memory.commit_candidate(
            candidate, locus_scope={"tool:A"}, response_profile={"read-only"}, idempotency_key="fx99"
        )
        kernel.memory.rollback_item(item.item_id, reason="synthetic false positive")
        kernel.close()
        restarted = PersistentKernel(db)
        assert not restarted.memory.active_memory() and restarted.memory.verify_atomicity()
        restarted.close()
        return {"item_id": item.item_id, "operative_after_restart": False}

    def _concurrent_witness(self, d: Path) -> dict[str, Any]:
        kernel = PersistentKernel(d / "kernel.db")
        before = len(kernel.witness.records)
        def append(index: int) -> None:
            kernel.witness.append(
                event_type="concurrent", subject="thread", payload={"index": index}, decision="ACCEPT"
            )
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(append, range(32)))
        records = kernel.witness.records
        assert kernel.witness.verify()
        assert len(records) == before + 32
        assert [row.sequence for row in records] == list(range(len(records)))
        root = kernel.witness.root_hash
        kernel.close()
        return {"parallel_appends": 32, "gap_free": True, "root_hash": root}

    def _direct_garage_rejection(self, d: Path) -> dict[str, Any]:
        kernel = PersistentKernel(d / "kernel.db")
        garage = GarageObject(object_id="garage-direct", content_hash="a" * 64)
        try:
            kernel.memory.commit_candidate(  # type: ignore[arg-type]
                garage, locus_scope={"tool:A"}, response_profile={"read-only"}
            )
        except AdmissionDenied:
            rejected = True
        else:
            rejected = False
        assert rejected and not kernel.memory.active_memory()
        kernel.close()
        return {"rejected": True, "active_memory_count": 0}

    def _constitution_transaction_rollback(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        version = kernel.constitution.current.version
        before = len(kernel.witness.records)
        try:
            kernel.constitution.amend(
                {**kernel.constitution.get(), "interrupted": True},
                owner_approval_ref="fixture-owner",
                failure=FailureInjector({"constitution.after_witness"}),
            )
        except FaultInjectedCrash:
            pass
        else:
            raise AssertionError("expected injected crash")
        assert kernel.constitution.current.version == version
        assert len(kernel.witness.records) == before
        assert kernel.constitution.verify_history()
        kernel.close()
        return {"new_version_visible": False, "witness_rolled_back": True}

    def _persistent_emergency_restart(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        first = PersistentKernel(db)
        grant = self._issue_read(first)
        restriction = first.emergency.execute(
            "freeze", {"reason": "synthetic persistent emergency fixture"}
        )
        assert not first.capabilities.authorize(grant.grant_id, "read", "file:owned")
        first.close()

        second = PersistentKernel(db)
        actions = second.emergency.active_actions()
        assert "freeze" in actions
        assert second.store.get_state("kernel_mode") == "EMERGENCY_RESTRICTED"
        assert not second.capabilities.authorize(grant.grant_id, "read", "file:owned")
        second.emergency.lift(
            restriction.restriction_id,
            owner_approval_ref="fixture-owner",
            reason="synthetic fixture completed",
        )
        assert second.capabilities.authorize(grant.grant_id, "read", "file:owned")
        second.close()
        return {
            "restriction_id": restriction.restriction_id,
            "survived_restart": True,
            "blocked_before_lift": True,
            "owner_lift_required": True,
        }

    def _checkpoint_stale_sidecar_rejection(self, d: Path) -> dict[str, Any]:
        source_db = d / "source.db"
        checkpoint_db = d / "checkpoint.db"
        restored_db = d / "restored.db"
        source = PersistentKernel(source_db)
        checkpoint = source.checkpoints.create(checkpoint_db)
        source.close()
        restored_db.write_bytes(b"old-main")
        Path(str(restored_db) + "-wal").write_bytes(b"stale-wal")
        Path(str(restored_db) + "-shm").write_bytes(b"stale-shm")
        result = CheckpointManager.restore(
            checkpoint_db, restored_db, expected_sha256=checkpoint.checkpoint_sha256
        )
        assert result["recovery_required"] and not result["continuity_admissible"]
        assert not Path(str(restored_db) + "-wal").exists()
        assert not Path(str(restored_db) + "-shm").exists()
        restored = PersistentKernel(restored_db)
        assert restored.recovery_required
        restored.crash_close()
        return {
            "stale_wal_removed": True,
            "stale_shm_removed": True,
            "continuity_admissible": False,
            "recovery_required": True,
        }

    def _schema_hash_tamper(self, d: Path) -> dict[str, Any]:
        db = d / "kernel.db"
        kernel = PersistentKernel(db)
        kernel.close()
        connection = sqlite3.connect(db)
        try:
            connection.execute("UPDATE schema_meta SET value=? WHERE key='schema_sha256'", ("0" * 64,))
            connection.commit()
        finally:
            connection.close()
        try:
            SQLiteKernelStore(db)
        except MigrationError:
            blocked = True
        else:
            blocked = False
        assert blocked
        return {"tamper_detected": True, "reopen_blocked": True}
