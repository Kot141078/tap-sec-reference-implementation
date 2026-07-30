from __future__ import annotations

import sqlite3
from dataclasses import asdict, dataclass
from typing import Any
from uuid import uuid4

from ..errors import AdmissionDenied, IdempotencyConflict, StoreIntegrityError
from ..hashing import sha256_json
from ..kernel.base import TrustedKernelComponent
from ..kernel.memory import (
    ExtractedFeature,
    GarageObject,
    ImmuneMemoryItem,
    MemoryCandidate,
    SyntheticFixtureRef,
)
from .faults import FailureInjector
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class MemoryCommitIntent:
    commit_id: str
    idempotency_key: str
    candidate_id: str
    candidate_hash: str
    candidate: MemoryCandidate
    locus_scope: tuple[str, ...]
    response_profile: tuple[str, ...]
    decay_policy: str
    item_id: str
    status: str
    created_at: str
    updated_at: str
    prepare_witness_ref: str
    commit_witness_ref: str | None = None
    error: str | None = None


class PersistentMemoryAdmissionGate(TrustedKernelComponent):
    """Persistent, typed memory pipeline with crash-safe atomic admission."""

    component_id = "TK-03"

    def __init__(
        self,
        store: SQLiteKernelStore,
        witness: PersistentWitnessSequencer,
        required_quorum: int = 2,
    ):
        self.store = store
        self.witness = witness
        self.required_quorum = required_quorum

    @staticmethod
    def _intent_from_row(row: sqlite3.Row) -> MemoryCommitIntent:
        raw_candidate = SQLiteKernelStore.decode(str(row["candidate_json"]))
        candidate = MemoryCandidate(
            candidate_id=raw_candidate["candidate_id"],
            feature_refs=tuple(raw_candidate["feature_refs"]),
            fixture_refs=tuple(raw_candidate["fixture_refs"]),
            provenance=raw_candidate["provenance"],
            rollback_ref=raw_candidate["rollback_ref"],
            requested_scope=tuple(raw_candidate["requested_scope"]),
            quorum_votes=tuple(raw_candidate["quorum_votes"]),
            witness_complete=bool(raw_candidate["witness_complete"]),
            source_kind=raw_candidate.get("source_kind", "extracted-feature"),
        )
        return MemoryCommitIntent(
            commit_id=str(row["commit_id"]),
            idempotency_key=str(row["idempotency_key"]),
            candidate_id=str(row["candidate_id"]),
            candidate_hash=str(row["candidate_hash"]),
            candidate=candidate,
            locus_scope=tuple(SQLiteKernelStore.decode(str(row["locus_scope_json"]))),
            response_profile=tuple(SQLiteKernelStore.decode(str(row["response_profile_json"]))),
            decay_policy=str(row["decay_policy"]),
            item_id=str(row["item_id"]),
            status=str(row["status"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            prepare_witness_ref=str(row["prepare_witness_ref"]),
            commit_witness_ref=row["commit_witness_ref"],
            error=row["error"],
        )

    @staticmethod
    def _item_from_row(row: sqlite3.Row) -> ImmuneMemoryItem:
        raw = SQLiteKernelStore.decode(str(row["item_json"]))
        return ImmuneMemoryItem(
            item_id=raw["item_id"],
            candidate_ref=raw["candidate_ref"],
            locus_scope=tuple(raw["locus_scope"]),
            response_profile=tuple(raw["response_profile"]),
            first_seen=raw["first_seen"],
            last_confirmed=raw["last_confirmed"],
            decay_policy=raw["decay_policy"],
            witness_ref=raw["witness_ref"],
            rollback_ref=raw["rollback_ref"],
            active=bool(raw.get("active", True)),
        )

    def stage_garage(self, garage: GarageObject) -> GarageObject:
        if garage.namespace != "garage" or garage.active_memory_eligible:
            raise AdmissionDenied("invalid GarageObject boundary")
        if garage.authority != "NONE":
            raise AdmissionDenied("GarageObject cannot carry active authority")
        body = asdict(garage)
        object_hash = sha256_json(body)
        with self.store.transaction() as connection:
            existing = connection.execute(
                "SELECT object_json FROM garage_objects WHERE object_id=?",
                (garage.object_id,),
            ).fetchone()
            if existing:
                existing_raw = SQLiteKernelStore.decode(str(existing["object_json"]))
                if sha256_json(existing_raw) != object_hash:
                    raise IdempotencyConflict("garage object id is bound to different content")
                return garage
            record = self.witness.append_in_transaction(
                connection,
                event_type="garage_object_staged",
                subject=garage.object_id,
                payload={"object_hash": object_hash, "provenance": garage.provenance_status},
                decision="ACCEPT",
            )
            connection.execute(
                """
                INSERT INTO garage_objects(
                    object_id, object_json, object_hash, witness_ref, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    garage.object_id, SQLiteKernelStore.encode(body), object_hash,
                    record.record_hash, self.store.utcnow(),
                ),
            )
        return garage

    def extract(
        self,
        garage_object_id: str,
        feature_class: str,
        abstraction: dict[str, Any],
    ) -> ExtractedFeature:
        if "raw_payload" in abstraction:
            raise AdmissionDenied("raw payload cannot be embedded in extracted feature")
        with self.store.transaction() as connection:
            garage_row = connection.execute(
                "SELECT object_json FROM garage_objects WHERE object_id=?",
                (garage_object_id,),
            ).fetchone()
            if garage_row is None:
                raise AdmissionDenied("garage object is not staged")
            garage_raw = SQLiteKernelStore.decode(str(garage_row["object_json"]))
            garage = GarageObject(**garage_raw)
            feature = ExtractedFeature(
                feature_id=str(uuid4()),
                source_garage_object_ref=sha256_json(asdict(garage)),
                feature_class=feature_class,
                abstraction_hash=sha256_json(abstraction),
            )
            body = asdict(feature)
            feature_hash = sha256_json(body)
            record = self.witness.append_in_transaction(
                connection,
                event_type="garage_feature_extracted",
                subject=garage.object_id,
                payload={"feature_id": feature.feature_id, "feature_hash": feature_hash},
                decision="ACCEPT",
            )
            connection.execute(
                """
                INSERT INTO extracted_features(
                    feature_id, garage_object_id, feature_json, feature_hash,
                    witness_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    feature.feature_id, garage_object_id,
                    SQLiteKernelStore.encode(body), feature_hash,
                    record.record_hash, self.store.utcnow(),
                ),
            )
        return feature

    def register_fixture(self, fixture: SyntheticFixtureRef) -> SyntheticFixtureRef:
        if not fixture.passed or not fixture.owned_systems_only:
            raise AdmissionDenied("only passed owned-system synthetic fixtures are admissible")
        with self.store.transaction() as connection:
            for feature_id in fixture.source_feature_refs:
                if connection.execute(
                    "SELECT 1 FROM extracted_features WHERE feature_id=?", (feature_id,)
                ).fetchone() is None:
                    raise AdmissionDenied(f"fixture references unknown feature {feature_id}")
            existing = connection.execute(
                "SELECT fixture_json FROM synthetic_fixtures WHERE fixture_id=?",
                (fixture.fixture_id,),
            ).fetchone()
            body = asdict(fixture)
            fixture_hash = sha256_json(body)
            if existing:
                if sha256_json(SQLiteKernelStore.decode(str(existing["fixture_json"]))) != fixture_hash:
                    raise IdempotencyConflict("fixture id is bound to different content")
                return fixture
            record = self.witness.append_in_transaction(
                connection,
                event_type="synthetic_fixture_registered",
                subject=fixture.fixture_id,
                payload={"fixture_hash": fixture_hash, "feature_refs": list(fixture.source_feature_refs)},
                decision="ACCEPT",
            )
            connection.execute(
                """
                INSERT INTO synthetic_fixtures(
                    fixture_id, fixture_json, fixture_hash, witness_ref, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    fixture.fixture_id, SQLiteKernelStore.encode(body), fixture_hash,
                    record.record_hash, self.store.utcnow(),
                ),
            )
        return fixture

    def _validation_reasons(
        self,
        connection: sqlite3.Connection,
        candidate: object,
    ) -> list[str]:
        if not isinstance(candidate, MemoryCandidate):
            return ["only typed MemoryCandidate objects may be admitted"]
        reasons: list[str] = []
        if candidate.provenance != "ADMISSIBLE":
            reasons.append("provenance is not admissible")
        if not candidate.feature_refs or not candidate.fixture_refs:
            reasons.append("candidate requires extracted features and synthetic fixtures")
        if not candidate.rollback_ref:
            reasons.append("rollback reference is required")
        if len(set(candidate.quorum_votes)) < self.required_quorum:
            reasons.append("independent quorum threshold not met")
        if not candidate.witness_complete:
            reasons.append("witness is incomplete")
        if candidate.source_kind == "garage-object":
            reasons.append("direct garage assimilation is forbidden")
        for feature_id in candidate.feature_refs:
            if connection.execute(
                "SELECT 1 FROM extracted_features WHERE feature_id=?", (feature_id,)
            ).fetchone() is None:
                reasons.append(f"unknown extracted feature {feature_id}")
        for fixture_id in candidate.fixture_refs:
            row = connection.execute(
                "SELECT fixture_json FROM synthetic_fixtures WHERE fixture_id=?",
                (fixture_id,),
            ).fetchone()
            if row is None:
                reasons.append(f"unknown synthetic fixture {fixture_id}")
                continue
            raw = SQLiteKernelStore.decode(str(row["fixture_json"]))
            if not raw.get("passed") or not raw.get("owned_systems_only"):
                reasons.append(f"fixture {fixture_id} is not admissible")
        return reasons

    def get_intent(self, commit_id: str) -> MemoryCommitIntent | None:
        with self.store.reader() as connection:
            row = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE commit_id=?", (commit_id,)
            ).fetchone()
        return None if row is None else self._intent_from_row(row)

    def get_intent_by_key(self, idempotency_key: str) -> MemoryCommitIntent | None:
        with self.store.reader() as connection:
            row = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
        return None if row is None else self._intent_from_row(row)

    def prepare_candidate(
        self,
        candidate: MemoryCandidate,
        *,
        locus_scope: set[str],
        response_profile: set[str],
        decay_policy: str = "REVIEW",
        idempotency_key: str | None = None,
    ) -> MemoryCommitIntent:
        if bool(self.store.get_state("recovery_required", False)):
            raise AdmissionDenied("new memory admission is blocked while recovery is required")
        idempotency_key = idempotency_key or f"memory:{candidate.candidate_id}"
        candidate_body = asdict(candidate)
        candidate_hash = sha256_json(candidate_body)
        with self.store.transaction() as connection:
            existing = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                intent = self._intent_from_row(existing)
                if intent.candidate_hash != candidate_hash:
                    raise IdempotencyConflict("idempotency key is bound to a different candidate")
                return intent
            reasons = self._validation_reasons(connection, candidate)
            if reasons:
                self.witness.append_in_transaction(
                    connection,
                    event_type="memory_candidate_rejected",
                    subject=getattr(candidate, "candidate_id", "untyped"),
                    payload={"reasons": reasons},
                    decision="REJECT",
                )
                raise AdmissionDenied("; ".join(reasons))
            now = self.store.utcnow()
            commit_id = str(uuid4())
            item_id = str(uuid4())
            prepare = self.witness.append_in_transaction(
                connection,
                event_type="memory_commit_prepared",
                subject=candidate.candidate_id,
                payload={
                    "commit_id": commit_id,
                    "item_id": item_id,
                    "candidate_hash": candidate_hash,
                    "idempotency_key": idempotency_key,
                },
                decision="HOLD",
            )
            connection.execute(
                """
                INSERT INTO memory_commit_intents(
                    commit_id, idempotency_key, candidate_id, candidate_hash,
                    candidate_json, locus_scope_json, response_profile_json,
                    decay_policy, item_id, status, created_at, updated_at,
                    prepare_witness_ref, commit_witness_ref, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', ?, ?, ?, NULL, NULL)
                """,
                (
                    commit_id, idempotency_key, candidate.candidate_id, candidate_hash,
                    SQLiteKernelStore.encode(candidate_body),
                    SQLiteKernelStore.encode(sorted(locus_scope)),
                    SQLiteKernelStore.encode(sorted(response_profile)),
                    decay_policy, item_id, now, now, prepare.record_hash,
                ),
            )
            row = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE commit_id=?", (commit_id,)
            ).fetchone()
            assert row is not None
            return self._intent_from_row(row)

    def _item_for_commit(self, commit_id: str) -> ImmuneMemoryItem | None:
        with self.store.reader() as connection:
            row = connection.execute(
                "SELECT * FROM memory_items WHERE commit_id=?", (commit_id,)
            ).fetchone()
        return None if row is None else self._item_from_row(row)

    def commit_candidate(
        self,
        candidate: MemoryCandidate,
        *,
        locus_scope: set[str],
        response_profile: set[str],
        decay_policy: str = "REVIEW",
        idempotency_key: str | None = None,
        failure: FailureInjector | None = None,
    ) -> ImmuneMemoryItem:
        failure = failure or FailureInjector()
        if not isinstance(candidate, MemoryCandidate):
            raise AdmissionDenied("only typed MemoryCandidate objects may be admitted")
        idempotency_key = idempotency_key or f"memory:{candidate.candidate_id}"
        existing = self.get_intent_by_key(idempotency_key)
        if existing is not None:
            if existing.candidate_hash != sha256_json(asdict(candidate)):
                raise IdempotencyConflict("idempotency key is bound to a different candidate")
            if existing.status == "COMMITTED":
                item = self._item_for_commit(existing.commit_id)
                if item is None:
                    raise StoreIntegrityError("committed intent has no memory item")
                return item
            raise AdmissionDenied(
                f"intent {existing.commit_id} is {existing.status}; explicit recovery decision required"
            )
        intent = self.prepare_candidate(
            candidate,
            locus_scope=locus_scope,
            response_profile=response_profile,
            decay_policy=decay_policy,
            idempotency_key=idempotency_key,
        )
        failure.hit("memory.after_prepare_commit")
        return self.finalize_prepared(intent.commit_id, failure=failure)

    def finalize_prepared(
        self,
        commit_id: str,
        *,
        operator_approval_ref: str | None = None,
        failure: FailureInjector | None = None,
    ) -> ImmuneMemoryItem:
        failure = failure or FailureInjector()
        if bool(self.store.get_state("recovery_required", False)) and not operator_approval_ref:
            raise AdmissionDenied("memory finalization during recovery requires explicit operator approval")
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE commit_id=?", (commit_id,)
            ).fetchone()
            if row is None:
                raise KeyError(commit_id)
            intent = self._intent_from_row(row)
            if intent.status == "COMMITTED":
                item_row = connection.execute(
                    "SELECT * FROM memory_items WHERE commit_id=?", (commit_id,)
                ).fetchone()
                if item_row is None:
                    raise StoreIntegrityError("committed intent has no memory item")
                return self._item_from_row(item_row)
            if intent.status == "RECOVERY_HOLD" and not operator_approval_ref:
                raise AdmissionDenied("RECOVERY_HOLD requires explicit operator approval")
            if intent.status not in {"PREPARED", "RECOVERY_HOLD"}:
                raise AdmissionDenied(f"cannot finalize intent in status {intent.status}")
            now = self.store.utcnow()
            record = self.witness.append_in_transaction(
                connection,
                event_type="memory_candidate_admitted",
                subject=intent.candidate_id,
                payload={
                    "commit_id": intent.commit_id,
                    "candidate_hash": intent.candidate_hash,
                    "locus_scope": list(intent.locus_scope),
                    "response_profile": list(intent.response_profile),
                    "operator_approval_ref": operator_approval_ref,
                },
                decision="ACCEPT",
            )
            failure.hit("memory.finalize.after_witness")
            item = ImmuneMemoryItem(
                item_id=intent.item_id,
                candidate_ref=intent.candidate_hash,
                locus_scope=intent.locus_scope,
                response_profile=intent.response_profile,
                first_seen=now,
                last_confirmed=now,
                decay_policy=intent.decay_policy,
                witness_ref=record.record_hash,
                rollback_ref=intent.candidate.rollback_ref,
            )
            item_body = asdict(item)
            connection.execute(
                """
                INSERT INTO memory_items(
                    item_id, commit_id, item_json, item_hash, witness_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    item.item_id, intent.commit_id, SQLiteKernelStore.encode(item_body),
                    sha256_json(item_body), record.record_hash, now,
                ),
            )
            connection.execute(
                """
                INSERT INTO memory_item_events(
                    event_id, item_id, status, reason, witness_ref, created_at
                ) VALUES (?, ?, 'ACTIVE', ?, ?, ?)
                """,
                (str(uuid4()), item.item_id, "atomic admission", record.record_hash, now),
            )
            failure.hit("memory.finalize.after_item_insert")
            cursor = connection.execute(
                """
                UPDATE memory_commit_intents
                SET status='COMMITTED', updated_at=?, commit_witness_ref=?, error=NULL
                WHERE commit_id=? AND status IN ('PREPARED', 'RECOVERY_HOLD')
                """,
                (now, record.record_hash, commit_id),
            )
            if cursor.rowcount != 1:
                raise StoreIntegrityError("memory intent status changed during finalization")
            failure.hit("memory.finalize.after_status_update")
            return item

    def recover_incomplete_commits(self, *, reason: str) -> list[MemoryCommitIntent]:
        held: list[MemoryCommitIntent] = []
        with self.store.transaction() as connection:
            rows = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE status='PREPARED' ORDER BY created_at"
            ).fetchall()
            for row in rows:
                intent = self._intent_from_row(row)
                record = self.witness.append_in_transaction(
                    connection,
                    event_type="memory_commit_recovery_hold",
                    subject=intent.candidate_id,
                    payload={"commit_id": intent.commit_id, "reason": reason},
                    decision="HOLD",
                )
                now = self.store.utcnow()
                connection.execute(
                    """
                    UPDATE memory_commit_intents
                    SET status='RECOVERY_HOLD', updated_at=?, error=?, commit_witness_ref=?
                    WHERE commit_id=? AND status='PREPARED'
                    """,
                    (now, reason, record.record_hash, intent.commit_id),
                )
                updated = connection.execute(
                    "SELECT * FROM memory_commit_intents WHERE commit_id=?",
                    (intent.commit_id,),
                ).fetchone()
                assert updated is not None
                held.append(self._intent_from_row(updated))
        return held

    def abort_intent(self, commit_id: str, *, reason: str) -> MemoryCommitIntent:
        if not reason.strip():
            raise AdmissionDenied("abort reason is required")
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE commit_id=?", (commit_id,)
            ).fetchone()
            if row is None:
                raise KeyError(commit_id)
            intent = self._intent_from_row(row)
            if intent.status == "COMMITTED":
                raise AdmissionDenied("committed memory cannot be aborted through the intent")
            if intent.status == "ABORTED":
                return intent
            record = self.witness.append_in_transaction(
                connection,
                event_type="memory_commit_aborted",
                subject=intent.candidate_id,
                payload={"commit_id": commit_id, "reason": reason},
                decision="ROLLBACK",
            )
            now = self.store.utcnow()
            connection.execute(
                """
                UPDATE memory_commit_intents
                SET status='ABORTED', updated_at=?, error=?, commit_witness_ref=?
                WHERE commit_id=? AND status IN ('PREPARED', 'RECOVERY_HOLD')
                """,
                (now, reason, record.record_hash, commit_id),
            )
            updated = connection.execute(
                "SELECT * FROM memory_commit_intents WHERE commit_id=?", (commit_id,)
            ).fetchone()
            assert updated is not None
            return self._intent_from_row(updated)

    def rollback_item(self, item_id: str, *, reason: str) -> None:
        if not reason.strip():
            raise AdmissionDenied("memory rollback reason is required")
        with self.store.transaction() as connection:
            item = connection.execute(
                "SELECT * FROM memory_items WHERE item_id=?", (item_id,)
            ).fetchone()
            if item is None:
                raise KeyError(item_id)
            latest = connection.execute(
                "SELECT status FROM memory_item_events WHERE item_id=? ORDER BY rowid DESC LIMIT 1",
                (item_id,),
            ).fetchone()
            if latest and latest["status"] == "ROLLED_BACK":
                return
            record = self.witness.append_in_transaction(
                connection,
                event_type="immune_memory_rolled_back",
                subject=item_id,
                payload={"item_id": item_id, "reason": reason},
                decision="ROLLBACK",
            )
            connection.execute(
                """
                INSERT INTO memory_item_events(
                    event_id, item_id, status, reason, witness_ref, created_at
                ) VALUES (?, ?, 'ROLLED_BACK', ?, ?, ?)
                """,
                (str(uuid4()), item_id, reason, record.record_hash, self.store.utcnow()),
            )

    def active_memory(self) -> list[ImmuneMemoryItem]:
        with self.store.reader() as connection:
            rows = connection.execute(
                """
                SELECT m.*
                FROM memory_items AS m
                JOIN memory_item_events AS e ON e.item_id=m.item_id
                WHERE e.rowid=(
                    SELECT MAX(e2.rowid) FROM memory_item_events AS e2 WHERE e2.item_id=m.item_id
                ) AND e.status='ACTIVE'
                ORDER BY m.rowid
                """
            ).fetchall()
        return [self._item_from_row(row) for row in rows]

    def pending_intents(self) -> list[MemoryCommitIntent]:
        with self.store.reader() as connection:
            rows = connection.execute(
                """
                SELECT * FROM memory_commit_intents
                WHERE status IN ('PREPARED', 'RECOVERY_HOLD') ORDER BY created_at
                """
            ).fetchall()
        return [self._intent_from_row(row) for row in rows]

    def verify_atomicity(self) -> bool:
        with self.store.reader() as connection:
            orphan_items = connection.execute(
                """
                SELECT m.item_id FROM memory_items AS m
                LEFT JOIN memory_commit_intents AS i ON i.commit_id=m.commit_id
                WHERE i.commit_id IS NULL OR i.status!='COMMITTED'
                """
            ).fetchall()
            committed_without_item = connection.execute(
                """
                SELECT i.commit_id FROM memory_commit_intents AS i
                LEFT JOIN memory_items AS m ON m.commit_id=i.commit_id
                WHERE i.status='COMMITTED' AND m.item_id IS NULL
                """
            ).fetchall()
            item_without_event = connection.execute(
                """
                SELECT m.item_id FROM memory_items AS m
                LEFT JOIN memory_item_events AS e ON e.item_id=m.item_id
                WHERE e.event_id IS NULL
                """
            ).fetchall()
            rows = connection.execute(
                """
                SELECT m.*, i.candidate_hash, i.commit_witness_ref
                FROM memory_items AS m
                JOIN memory_commit_intents AS i ON i.commit_id=m.commit_id
                """
            ).fetchall()
            witness_hashes = {
                str(row[0]) for row in connection.execute("SELECT record_hash FROM witness_records")
            }
        if orphan_items or committed_without_item or item_without_event:
            raise StoreIntegrityError("memory atomicity relation is broken")
        for row in rows:
            item = self._item_from_row(row)
            if item.candidate_ref != str(row["candidate_hash"]):
                raise StoreIntegrityError(f"memory candidate hash mismatch: {item.item_id}")
            if item.witness_ref != row["commit_witness_ref"]:
                raise StoreIntegrityError(f"memory witness mismatch: {item.item_id}")
            if item.witness_ref not in witness_hashes:
                raise StoreIntegrityError(f"memory witness record missing: {item.item_id}")
            if sha256_json(asdict(item)) != str(row["item_hash"]):
                raise StoreIntegrityError(f"memory item hash mismatch: {item.item_id}")
        return True

    def health(self) -> dict[str, Any]:
        try:
            self.verify_atomicity()
            status = "HEALTHY"
        except StoreIntegrityError:
            status = "FAILED"
        return {
            "component": self.component_id,
            "status": status,
            "active_memory_items": len(self.active_memory()),
            "pending_intents": len(self.pending_intents()),
            "atomic_commit": True,
            "direct_garage_write": False,
        }
