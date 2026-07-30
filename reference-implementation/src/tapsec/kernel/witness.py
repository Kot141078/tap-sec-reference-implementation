from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
from uuid import uuid4

from .base import TrustedKernelComponent
from .time import TrustedTimeInterface
from ..errors import WitnessGapError
from ..hashing import sha256_json


@dataclass(frozen=True)
class WitnessRecord:
    event_id: str
    sequence: int
    event_type: str
    subject: str
    monotonic_ns: int
    wall_clock: str
    prior_witness_hash: str | None
    payload_hash: str
    decision: str
    consequence: dict[str, Any]
    artifact_hashes: tuple[str, ...]
    record_hash: str


class WitnessSequencer(TrustedKernelComponent):
    component_id = "TK-04"

    def __init__(self, trusted_time: TrustedTimeInterface):
        self.time = trusted_time
        self._records: list[WitnessRecord] = []

    @property
    def records(self) -> tuple[WitnessRecord, ...]:
        return tuple(self._records)

    @property
    def root_hash(self) -> str | None:
        return self._records[-1].record_hash if self._records else None

    def append(self, *, event_type: str, subject: str, payload: dict[str, Any], decision: str, consequence: dict[str, Any] | None = None, artifact_hashes: list[str] | None = None) -> WitnessRecord:
        mono, wall = self.time.sample()
        body = {
            "event_id": str(uuid4()),
            "sequence": len(self._records),
            "event_type": event_type,
            "subject": subject,
            "monotonic_ns": mono,
            "wall_clock": wall.isoformat(),
            "prior_witness_hash": self.root_hash,
            "payload_hash": sha256_json(payload),
            "decision": decision,
            "consequence": consequence or {},
            "artifact_hashes": tuple(artifact_hashes or []),
        }
        record = WitnessRecord(**body, record_hash=sha256_json(body))
        self._records.append(record)
        return record

    def verify(self) -> bool:
        previous = None
        for expected_sequence, record in enumerate(self._records):
            body = asdict(record)
            record_hash = body.pop("record_hash")
            if record.sequence != expected_sequence or record.prior_witness_hash != previous:
                raise WitnessGapError(f"witness gap or reorder at sequence {expected_sequence}")
            if sha256_json(body) != record_hash:
                raise WitnessGapError(f"witness record hash mismatch at sequence {expected_sequence}")
            previous = record_hash
        return True

    def export(self) -> list[dict[str, Any]]:
        return [asdict(record) for record in self._records]

    def health(self) -> dict[str, Any]:
        try:
            valid = self.verify()
        except WitnessGapError:
            valid = False
        return {"component": self.component_id, "status": "HEALTHY" if valid else "FAILED", "records": len(self._records), "root_hash": self.root_hash}
