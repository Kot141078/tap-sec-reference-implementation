"""Durable M4 critical-commit coordinator.

The coordinator is intentionally payload-agnostic: it stores hashes, typed
intent metadata, witness receipts, launch lease bindings and one-time commit
tokens. Services that mutate state, authority or memory can reject direct
mutation by requiring a coordinator-issued token.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
PHASES = (
    "PREPARED",
    "LOCAL_WITNESSED",
    "REMOTE_APPEND_PENDING",
    "REMOTE_APPENDED",
    "LOCAL_COMMIT_PENDING",
    "COMMITTED",
)
HOLD_STATES = (
    "REMOTE_OUTCOME_UNCERTAIN",
    "RECOVERY_HOLD",
    "CONFLICT_HOLD",
)


class CoordinatorError(RuntimeError):
    """Raised when a critical commit violates the coordinator contract."""


class DirectMutationRejected(CoordinatorError):
    """Raised by service adapters when a valid commit token is absent."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


@dataclass(frozen=True)
class CriticalIntent:
    service_id: str
    action_id: str
    request: dict[str, Any]
    base_state_hash: str
    intended_state_hash: str
    launch_lease_id: str
    node_id: str
    lineage_id: str = LINEAGE_ID

    @property
    def request_hash(self) -> str:
        return sha256_json(self.request)


@dataclass
class JournalEntry:
    intent: CriticalIntent
    phase: str = "PREPARED"
    sequence: int = 0
    local_receipt_hash: str | None = None
    remote_receipt_hash: str | None = None
    committed_result_hash: str | None = None
    token_hash: str | None = None
    hold_reason: str | None = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    @property
    def action_id(self) -> str:
        return self.intent.action_id

    def to_record(self) -> dict[str, Any]:
        return {
            "intent": self.intent.__dict__,
            "phase": self.phase,
            "sequence": self.sequence,
            "local_receipt_hash": self.local_receipt_hash,
            "remote_receipt_hash": self.remote_receipt_hash,
            "committed_result_hash": self.committed_result_hash,
            "token_hash": self.token_hash,
            "hold_reason": self.hold_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "JournalEntry":
        intent = CriticalIntent(**record["intent"])
        return cls(
            intent=intent,
            phase=record["phase"],
            sequence=int(record["sequence"]),
            local_receipt_hash=record.get("local_receipt_hash"),
            remote_receipt_hash=record.get("remote_receipt_hash"),
            committed_result_hash=record.get("committed_result_hash"),
            token_hash=record.get("token_hash"),
            hold_reason=record.get("hold_reason"),
            created_at=float(record.get("created_at", time.time())),
            updated_at=float(record.get("updated_at", time.time())),
        )


class DurableCoordinator:
    """Append-only coordinator journal with exact retry and one-time tokens."""

    def __init__(self, journal_path: Path, *, secret: bytes | None = None) -> None:
        self.journal_path = Path(journal_path)
        created_parent = not self.journal_path.parent.exists()
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        if created_parent:
            self._fsync_dir(self.journal_path.parent)
        if secret is None:
            raw = os.environ.get("TAPSEC_M4_COORDINATOR_SECRET_HEX")
            secret = bytes.fromhex(raw) if raw else hashlib.sha256(str(self.journal_path).encode()).digest()
        self.secret = secret
        self.entries: dict[str, JournalEntry] = {}
        self.last_record_hash = "0" * 64
        self.recovery_hold = False
        self.recovery_reason: str | None = None
        self._load()

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _wrap_record(self, entry: JournalEntry) -> dict[str, Any]:
        payload = {
            "schema_version": 1,
            "sequence": entry.sequence,
            "prior_record_hash": self.last_record_hash,
            "action_id": entry.action_id,
            "phase": entry.phase,
            "intent_hash": sha256_json(entry.intent.__dict__),
            "local_receipt_hash": entry.local_receipt_hash,
            "remote_receipt_hash": entry.remote_receipt_hash,
            "entry": entry.to_record(),
        }
        checksum = sha256_json(payload)
        return {**payload, "record_checksum": checksum}

    @staticmethod
    def _record_hash(record: dict[str, Any]) -> str:
        return sha256_json(record)

    def _parse_record(self, raw: str, *, tail: bool) -> tuple[JournalEntry, str]:
        record = json.loads(raw)
        if "entry" not in record:
            entry = JournalEntry.from_record(record)
            return entry, sha256_json(record)
        checksum = record.get("record_checksum")
        unsigned = dict(record)
        unsigned.pop("record_checksum", None)
        if checksum != sha256_json(unsigned):
            raise CoordinatorError("record checksum mismatch")
        if unsigned.get("prior_record_hash") != self.last_record_hash:
            raise CoordinatorError("journal hash chain broken")
        entry = JournalEntry.from_record(unsigned["entry"])
        if entry.sequence != int(unsigned["sequence"]) or entry.action_id != unsigned["action_id"] or entry.phase != unsigned["phase"]:
            raise CoordinatorError("record index fields mismatch entry")
        return entry, self._record_hash(record)

    def _load(self) -> None:
        if not self.journal_path.exists():
            return
        lines = self.journal_path.read_text(encoding="utf-8", errors="strict").splitlines()
        for index, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                entry, record_hash = self._parse_record(line, tail=index == len(lines) - 1)
            except Exception as exc:
                if index == len(lines) - 1:
                    self.recovery_hold = True
                    self.recovery_reason = f"TORN_OR_CORRUPT_TAIL:{type(exc).__name__}"
                    break
                raise CoordinatorError(f"non-tail journal corruption at record {index + 1}") from exc
            self.entries[entry.action_id] = entry
            self.last_record_hash = record_hash

    def _append(self, entry: JournalEntry) -> None:
        entry.updated_at = time.time()
        record = self._wrap_record(entry)
        created = not self.journal_path.exists()
        with self.journal_path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        if created:
            self._fsync_dir(self.journal_path.parent)
        self.last_record_hash = self._record_hash(record)
        self.entries[entry.action_id] = entry

    def _sign(self, payload: dict[str, Any]) -> str:
        return hmac.new(self.secret, canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()

    def prepare(self, intent: CriticalIntent) -> JournalEntry:
        if self.recovery_hold:
            raise CoordinatorError(f"journal is in recovery hold: {self.recovery_reason}")
        existing = self.entries.get(intent.action_id)
        if existing:
            if existing.intent.request_hash != intent.request_hash:
                existing.phase = "CONFLICT_HOLD"
                existing.hold_reason = "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH"
                self._append(existing)
                raise CoordinatorError("same action id with changed request is rejected")
            return existing
        entry = JournalEntry(intent=intent, sequence=len(self.entries) + 1)
        self._append(entry)
        return entry

    def local_witness(self, action_id: str, receipt: dict[str, Any]) -> JournalEntry:
        entry = self._required(action_id)
        if entry.phase != "PREPARED":
            return entry
        entry.local_receipt_hash = sha256_json(receipt)
        entry.phase = "LOCAL_WITNESSED"
        self._append(entry)
        return entry

    def remote_append_pending(self, action_id: str) -> JournalEntry:
        entry = self._required(action_id)
        if entry.phase == "LOCAL_WITNESSED":
            entry.phase = "REMOTE_APPEND_PENDING"
            self._append(entry)
        return entry

    def remote_appended(self, action_id: str, receipt: dict[str, Any]) -> JournalEntry:
        entry = self._required(action_id)
        if entry.phase not in {"LOCAL_WITNESSED", "REMOTE_APPEND_PENDING", "REMOTE_APPENDED", "LOCAL_COMMIT_PENDING", "COMMITTED"}:
            raise CoordinatorError(f"remote append not allowed from {entry.phase}")
        if entry.remote_receipt_hash and entry.remote_receipt_hash != sha256_json(receipt):
            entry.phase = "CONFLICT_HOLD"
            entry.hold_reason = "REMOTE_RECEIPT_HASH_CHANGED"
            self._append(entry)
            raise CoordinatorError("remote receipt changed")
        entry.remote_receipt_hash = sha256_json(receipt)
        if entry.phase != "COMMITTED":
            entry.phase = "REMOTE_APPENDED"
        self._append(entry)
        return entry

    def issue_commit_token(self, action_id: str, *, expires_at: float | None = None) -> str:
        entry = self._required(action_id)
        if entry.phase != "REMOTE_APPENDED":
            raise CoordinatorError(f"token requires REMOTE_APPENDED, got {entry.phase}")
        payload = {
            "lineage_id": entry.intent.lineage_id,
            "node_id": entry.intent.node_id,
            "service_id": entry.intent.service_id,
            "action_id": entry.intent.action_id,
            "request_hash": entry.intent.request_hash,
            "base_state_hash": entry.intent.base_state_hash,
            "intended_state_hash": entry.intent.intended_state_hash,
            "local_receipt_hash": entry.local_receipt_hash,
            "remote_receipt_hash": entry.remote_receipt_hash,
            "coordinator_sequence": entry.sequence,
            "launch_lease_id": entry.intent.launch_lease_id,
            "expires_at": expires_at or time.time() + 300,
        }
        token = canonical_json({"payload": payload, "signature": self._sign(payload)})
        entry.token_hash = sha256_text(token)
        entry.phase = "LOCAL_COMMIT_PENDING"
        self._append(entry)
        return token

    def validate_commit_token(self, token: str, *, service_id: str, action_id: str) -> dict[str, Any]:
        try:
            decoded = json.loads(token)
            payload = decoded["payload"]
            signature = decoded["signature"]
        except Exception as exc:  # noqa: BLE001 - fail closed
            raise DirectMutationRejected("invalid commit token encoding") from exc
        if not hmac.compare_digest(signature, self._sign(payload)):
            raise DirectMutationRejected("invalid commit token signature")
        if payload["service_id"] != service_id or payload["action_id"] != action_id:
            raise DirectMutationRejected("commit token target mismatch")
        if float(payload["expires_at"]) < time.time():
            raise DirectMutationRejected("commit token expired")
        entry = self._required(action_id)
        if entry.token_hash != sha256_text(token) or entry.phase != "LOCAL_COMMIT_PENDING":
            raise DirectMutationRejected("commit token not current or already consumed")
        return payload

    def commit(self, token: str, result: dict[str, Any]) -> JournalEntry:
        action_id = json.loads(token)["payload"]["action_id"]
        entry = self._required(action_id)
        self.validate_commit_token(token, service_id=entry.intent.service_id, action_id=action_id)
        entry.committed_result_hash = sha256_json(result)
        entry.phase = "COMMITTED"
        self._append(entry)
        return entry

    def hold(self, action_id: str, reason: str) -> JournalEntry:
        entry = self._required(action_id)
        entry.phase = "RECOVERY_HOLD"
        entry.hold_reason = reason
        self._append(entry)
        return entry

    def lookup(self, action_id: str) -> JournalEntry | None:
        return self.entries.get(action_id)

    def _required(self, action_id: str) -> JournalEntry:
        if action_id not in self.entries:
            raise CoordinatorError(f"unknown action: {action_id}")
        return self.entries[action_id]


def require_coordinator_token(
    coordinator: DurableCoordinator,
    token: str | None,
    *,
    service_id: str,
    action_id: str,
) -> dict[str, Any]:
    """Service adapter used to reject legacy direct mutation paths."""

    if not token:
        raise DirectMutationRejected("critical mutation requires coordinator token")
    return coordinator.validate_commit_token(token, service_id=service_id, action_id=action_id)
