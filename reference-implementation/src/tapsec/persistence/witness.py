from __future__ import annotations

import sqlite3
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any
from uuid import uuid4

from ..errors import InvariantViolation, WitnessGapError
from ..hashing import sha256_json
from ..kernel.base import TrustedKernelComponent
from ..kernel.time import TrustedTimeInterface
from .faults import FailureInjector
from .store import SQLiteKernelStore


@dataclass(frozen=True)
class PersistentWitnessRecord:
    event_id: str
    sequence: int
    session_id: str
    event_type: str
    subject: str
    monotonic_ns: int
    wall_clock: str
    prior_witness_hash: str | None
    payload: dict[str, Any]
    payload_hash: str
    decision: str
    consequence: dict[str, Any]
    artifact_hashes: tuple[str, ...]
    record_hash: str


class PersistentWitnessSequencer(TrustedKernelComponent):
    """Append-only, hash-chained witness inside the shared transaction domain."""

    component_id = "TK-04"

    def __init__(
        self,
        store: SQLiteKernelStore,
        trusted_time: TrustedTimeInterface,
        session_id: str,
    ):
        self.store = store
        self.time = trusted_time
        self.session_id = session_id
        self._thread_lock = threading.RLock()
        self._append_blocked = False

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> PersistentWitnessRecord:
        return PersistentWitnessRecord(
            event_id=str(row["event_id"]),
            sequence=int(row["sequence"]),
            session_id=str(row["session_id"]),
            event_type=str(row["event_type"]),
            subject=str(row["subject"]),
            monotonic_ns=int(row["monotonic_ns"]),
            wall_clock=str(row["wall_clock"]),
            prior_witness_hash=row["prior_witness_hash"],
            payload=SQLiteKernelStore.decode(str(row["payload_json"])),
            payload_hash=str(row["payload_hash"]),
            decision=str(row["decision"]),
            consequence=SQLiteKernelStore.decode(str(row["consequence_json"])),
            artifact_hashes=tuple(SQLiteKernelStore.decode(str(row["artifact_hashes_json"]))),
            record_hash=str(row["record_hash"]),
        )

    @property
    def root_hash(self) -> str | None:
        return self.store.last_witness_root()

    @property
    def records(self) -> tuple[PersistentWitnessRecord, ...]:
        with self.store.reader() as connection:
            rows = connection.execute(
                "SELECT * FROM witness_records ORDER BY sequence"
            ).fetchall()
        return tuple(self._row_to_record(row) for row in rows)

    def append(
        self,
        *,
        event_type: str,
        subject: str,
        payload: dict[str, Any],
        decision: str,
        consequence: dict[str, Any] | None = None,
        artifact_hashes: list[str] | None = None,
        failure: FailureInjector | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> PersistentWitnessRecord:
        if connection is not None:
            return self.append_in_transaction(
                connection,
                event_type=event_type,
                subject=subject,
                payload=payload,
                decision=decision,
                consequence=consequence,
                artifact_hashes=artifact_hashes,
                failure=failure,
            )
        with self._thread_lock, self.store.transaction() as conn:
            return self.append_in_transaction(
                conn,
                event_type=event_type,
                subject=subject,
                payload=payload,
                decision=decision,
                consequence=consequence,
                artifact_hashes=artifact_hashes,
                failure=failure,
            )

    def append_in_transaction(
        self,
        connection: sqlite3.Connection,
        *,
        event_type: str,
        subject: str,
        payload: dict[str, Any],
        decision: str,
        consequence: dict[str, Any] | None = None,
        artifact_hashes: list[str] | None = None,
        failure: FailureInjector | None = None,
    ) -> PersistentWitnessRecord:
        failure = failure or FailureInjector()
        if self._append_blocked:
            raise WitnessGapError("witness append is blocked after chain verification failure")
        last = connection.execute(
            "SELECT * FROM witness_records ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence = int(last["sequence"]) + 1 if last else 0
        prior_hash = str(last["record_hash"]) if last else None
        monotonic_ns, wall_clock = self.time.sample()
        if last is not None:
            last_wall = datetime.fromisoformat(str(last["wall_clock"]))
            if wall_clock < last_wall:
                raise InvariantViolation("persistent witness wall-clock regression detected")
        body: dict[str, Any] = {
            "event_id": str(uuid4()),
            "sequence": sequence,
            "session_id": self.session_id,
            "event_type": event_type,
            "subject": subject,
            "monotonic_ns": monotonic_ns,
            "wall_clock": wall_clock.isoformat(),
            "prior_witness_hash": prior_hash,
            "payload": payload,
            "payload_hash": sha256_json(payload),
            "decision": decision,
            "consequence": consequence or {},
            "artifact_hashes": tuple(artifact_hashes or []),
        }
        record = PersistentWitnessRecord(**body, record_hash=sha256_json(body))
        failure.hit("witness.before_insert")
        connection.execute(
            """
            INSERT INTO witness_records(
                sequence, event_id, session_id, event_type, subject,
                monotonic_ns, wall_clock, prior_witness_hash, payload_json,
                payload_hash, decision, consequence_json,
                artifact_hashes_json, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.sequence,
                record.event_id,
                record.session_id,
                record.event_type,
                record.subject,
                record.monotonic_ns,
                record.wall_clock,
                record.prior_witness_hash,
                SQLiteKernelStore.encode(record.payload),
                record.payload_hash,
                record.decision,
                SQLiteKernelStore.encode(record.consequence),
                SQLiteKernelStore.encode(list(record.artifact_hashes)),
                record.record_hash,
            ),
        )
        failure.hit("witness.after_insert")
        return record

    def verify(self) -> bool:
        previous: str | None = None
        try:
            with self.store.reader() as connection:
                rows = connection.execute(
                    "SELECT * FROM witness_records ORDER BY sequence"
                ).fetchall()
            for expected_sequence, row in enumerate(rows):
                record = self._row_to_record(row)
                if record.sequence != expected_sequence:
                    raise WitnessGapError(
                        f"witness gap or reorder at expected sequence {expected_sequence}"
                    )
                if record.prior_witness_hash != previous:
                    raise WitnessGapError(
                        f"witness predecessor mismatch at sequence {expected_sequence}"
                    )
                if sha256_json(record.payload) != record.payload_hash:
                    raise WitnessGapError(
                        f"witness payload hash mismatch at sequence {expected_sequence}"
                    )
                body = asdict(record)
                record_hash = body.pop("record_hash")
                if sha256_json(body) != record_hash:
                    raise WitnessGapError(
                        f"witness record hash mismatch at sequence {expected_sequence}"
                    )
                previous = record_hash
        except WitnessGapError:
            self._append_blocked = True
            raise
        self._append_blocked = False
        return True

    def export(self) -> list[dict[str, Any]]:
        return [asdict(record) for record in self.records]

    def health(self) -> dict[str, Any]:
        try:
            self.verify()
            status = "HEALTHY"
        except WitnessGapError:
            status = "FAILED"
        return {
            "component": self.component_id,
            "status": status,
            "records": len(self.records),
            "root_hash": self.root_hash,
            "append_only_enforced_by_triggers": True,
            "external_immutability_claim": False,
        }
