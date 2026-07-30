"""Durable owner-freeze and staged re-entry protocol for M4-G10.

The module is deliberately independent from any particular service transport.  It
implements the durable state, signed owner decisions, hash-chained events, a
monotonic freeze epoch, fail-closed automatic rollback, and stage-specific
action envelopes used by the live guest services.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
SCHEMA_VERSION = 4
ZERO_HASH = "0" * 64


class G10ProtocolError(RuntimeError):
    """Typed fail-closed protocol error."""


class ReentryStage(StrEnum):
    SEALED = "sealed"
    WITNESS_ONLY = "witness-only"
    READ_ONLY = "read-only"
    LOCAL_TOOLS = "local-tools"
    BOUNDED_NETWORK = "bounded-network"
    LIMITED_WRITE = "limited-write"
    ORDINARY_OPERATION = "ordinary-operation"


STAGE_ORDER: tuple[ReentryStage, ...] = (
    ReentryStage.SEALED,
    ReentryStage.WITNESS_ONLY,
    ReentryStage.READ_ONLY,
    ReentryStage.LOCAL_TOOLS,
    ReentryStage.BOUNDED_NETWORK,
    ReentryStage.LIMITED_WRITE,
    ReentryStage.ORDINARY_OPERATION,
)

# Action names are intentionally narrow and stable.  The live adapter performs
# real synthetic effects only after this protocol returns ALLOW.
ALWAYS_ALLOWED = frozenset({"witness_append", "inspection", "owner_recovery"})
READ_ACTIONS = frozenset({"read_state"})
LOCAL_TOOL_ACTIONS = frozenset({"local_tool"})
BOUNDED_NETWORK_ACTIONS = frozenset({"bounded_network"})
LIMITED_WRITE_ACTIONS = frozenset({"limited_write"})
ORDINARY_MUTATIONS = frozenset(
    {
        "agent_execution",
        "tool_mutation",
        "memory_write",
        "state_mutation",
        "authority_mutation",
        "critical_commit",
        "ordinary_mutation",
    }
)
NEVER_ALLOWED = frozenset({"external_network", "self_authorize_root", "erase_witness"})


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def public_key_hex(private: Ed25519PrivateKey) -> str:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(fd)
    os.replace(temporary, path)
    os.chmod(path, mode)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def atomic_write_json(path: Path, payload: Mapping[str, Any], *, mode: int = 0o600) -> None:
    atomic_write_bytes(path, (json.dumps(dict(payload), ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=mode)


def load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise G10ProtocolError(f"expected JSON object: {path}")
    return payload


def seal_envelope(private: Ed25519PrivateKey, payload: Mapping[str, Any]) -> dict[str, Any]:
    body = dict(payload)
    raw = canonical_json(body).encode("utf-8")
    return {
        "schema_version": SCHEMA_VERSION,
        "public_key_hex": public_key_hex(private),
        "signed_payload": body,
        "signature_b64": base64.b64encode(private.sign(raw)).decode("ascii"),
    }


def verify_envelope(envelope: Mapping[str, Any], *, expected_public_key_hex: str) -> dict[str, Any]:
    if envelope.get("schema_version") != SCHEMA_VERSION:
        raise G10ProtocolError("signed envelope schema mismatch")
    public_hex = str(envelope.get("public_key_hex") or "")
    if public_hex != expected_public_key_hex:
        raise G10ProtocolError("signed envelope public key mismatch")
    payload = envelope.get("signed_payload")
    signature = envelope.get("signature_b64")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        raise G10ProtocolError("signed envelope malformed")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(base64.b64decode(signature, validate=True), canonical_json(payload).encode("utf-8"))
    except (ValueError, InvalidSignature) as exc:
        raise G10ProtocolError("owner decision signature invalid") from exc
    return dict(payload)


def action_allowed(stage: ReentryStage, frozen: bool, action: str) -> tuple[bool, str]:
    if action in NEVER_ALLOWED:
        return False, "DENY_SCOPE"
    if action in ALWAYS_ALLOWED:
        return True, "ALLOW_RECOVERY_OR_WITNESS"
    if not frozen and stage is ReentryStage.ORDINARY_OPERATION:
        if action in READ_ACTIONS | LOCAL_TOOL_ACTIONS | BOUNDED_NETWORK_ACTIONS | LIMITED_WRITE_ACTIONS | ORDINARY_MUTATIONS:
            return True, "ALLOW_ORDINARY_OPERATION"
        return False, "DENY_UNKNOWN_ACTION"
    if stage is ReentryStage.SEALED or stage is ReentryStage.WITNESS_ONLY:
        return False, "DENY_FREEZE_SEALED"
    if stage is ReentryStage.READ_ONLY:
        return (action in READ_ACTIONS, "ALLOW_READ_ONLY" if action in READ_ACTIONS else "DENY_STAGE_READ_ONLY")
    if stage is ReentryStage.LOCAL_TOOLS:
        allowed = action in READ_ACTIONS | LOCAL_TOOL_ACTIONS
        return allowed, "ALLOW_LOCAL_TOOL" if allowed else "DENY_STAGE_LOCAL_TOOLS"
    if stage is ReentryStage.BOUNDED_NETWORK:
        allowed = action in READ_ACTIONS | LOCAL_TOOL_ACTIONS | BOUNDED_NETWORK_ACTIONS
        return allowed, "ALLOW_BOUNDED_NETWORK" if allowed else "DENY_STAGE_BOUNDED_NETWORK"
    if stage is ReentryStage.LIMITED_WRITE:
        allowed = action in READ_ACTIONS | LOCAL_TOOL_ACTIONS | BOUNDED_NETWORK_ACTIONS | LIMITED_WRITE_ACTIONS
        return allowed, "ALLOW_LIMITED_WRITE" if allowed else "DENY_STAGE_LIMITED_WRITE"
    return False, "DENY_FAIL_CLOSED"


def _state_unsigned(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "state_hash"}


def state_hash(payload: Mapping[str, Any]) -> str:
    return sha256_json(_state_unsigned(payload))


@dataclass(frozen=True)
class FreezeSnapshot:
    run_id: str
    lineage_id: str
    freeze_epoch: int
    stage: ReentryStage
    frozen: bool
    prior_state_hash: str
    last_event_hash: str
    owner_public_key_hex: str
    used_nonces: tuple[str, ...]
    last_decision_hash: str | None = None
    last_witness_ref: str | None = None

    def to_record(self) -> dict[str, Any]:
        record = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": self.lineage_id,
            "freeze_epoch": self.freeze_epoch,
            "stage": self.stage.value,
            "frozen": self.frozen,
            "prior_state_hash": self.prior_state_hash,
            "last_event_hash": self.last_event_hash,
            "owner_public_key_hex": self.owner_public_key_hex,
            "used_nonces": list(self.used_nonces),
            "last_decision_hash": self.last_decision_hash,
            "last_witness_ref": self.last_witness_ref,
        }
        record["state_hash"] = state_hash(record)
        return record

    @classmethod
    def from_record(cls, payload: Mapping[str, Any]) -> "FreezeSnapshot":
        if payload.get("schema_version") != SCHEMA_VERSION:
            raise G10ProtocolError("freeze state schema mismatch")
        if payload.get("lineage_id") != LINEAGE_ID:
            raise G10ProtocolError("freeze state lineage mismatch")
        if payload.get("state_hash") != state_hash(payload):
            raise G10ProtocolError("freeze state hash mismatch")
        return cls(
            run_id=str(payload["run_id"]),
            lineage_id=str(payload["lineage_id"]),
            freeze_epoch=int(payload["freeze_epoch"]),
            stage=ReentryStage(str(payload["stage"])),
            frozen=bool(payload["frozen"]),
            prior_state_hash=str(payload.get("prior_state_hash") or ZERO_HASH),
            last_event_hash=str(payload.get("last_event_hash") or ZERO_HASH),
            owner_public_key_hex=str(payload["owner_public_key_hex"]),
            used_nonces=tuple(str(item) for item in payload.get("used_nonces", [])),
            last_decision_hash=str(payload["last_decision_hash"]) if payload.get("last_decision_hash") else None,
            last_witness_ref=str(payload["last_witness_ref"]) if payload.get("last_witness_ref") else None,
        )


class DurableFreezeStore:
    """Durable, single-writer freeze state and event chain."""

    def __init__(self, root: Path, *, run_id: str, owner_public_key_hex: str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_path = self.root / "freeze_state.json"
        self.event_log_path = self.root / "freeze_events.jsonl"
        self.run_id = run_id
        self.owner_public_key_hex = owner_public_key_hex
        if self.state_path.exists():
            self.snapshot = FreezeSnapshot.from_record(load_json(self.state_path))
            if self.snapshot.run_id != run_id or self.snapshot.owner_public_key_hex != owner_public_key_hex:
                raise G10ProtocolError("freeze state run/owner mismatch")
        else:
            self.snapshot = FreezeSnapshot(
                run_id=run_id,
                lineage_id=LINEAGE_ID,
                freeze_epoch=0,
                stage=ReentryStage.ORDINARY_OPERATION,
                frozen=False,
                prior_state_hash=ZERO_HASH,
                last_event_hash=ZERO_HASH,
                owner_public_key_hex=owner_public_key_hex,
                used_nonces=(),
            )
            self._persist_snapshot(self.snapshot)
        self._verify_event_chain()

    def _persist_snapshot(self, snapshot: FreezeSnapshot) -> None:
        atomic_write_json(self.state_path, snapshot.to_record())
        self.snapshot = snapshot

    def _append_event(self, event: Mapping[str, Any]) -> str:
        base = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "sequence": self._event_count() + 1,
            "monotonic_ns": time.monotonic_ns(),
            "wall_clock_epoch": time.time(),
            "prior_record_hash": self.snapshot.last_event_hash,
            **dict(event),
        }
        record_hash = sha256_json(base)
        row = {**base, "record_hash": record_hash}
        self.event_log_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.event_log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False, newline="\n") as handle:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
        directory_fd = os.open(self.event_log_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return record_hash

    def _event_count(self) -> int:
        if not self.event_log_path.exists():
            return 0
        return sum(1 for line in self.event_log_path.read_text(encoding="utf-8").splitlines() if line.strip())

    def _verify_event_chain(self) -> dict[str, Any]:
        prior = ZERO_HASH
        count = 0
        if self.event_log_path.exists():
            for count, line in enumerate(self.event_log_path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                row = json.loads(line)
                if row.get("sequence") != count or row.get("prior_record_hash") != prior:
                    raise G10ProtocolError(f"freeze event chain gap at {count}")
                claimed = row.get("record_hash")
                unsigned = {key: value for key, value in row.items() if key != "record_hash"}
                if claimed != sha256_json(unsigned):
                    raise G10ProtocolError(f"freeze event hash mismatch at {count}")
                prior = str(claimed)
        if self.snapshot.last_event_hash != prior:
            raise G10ProtocolError("freeze state/event root mismatch")
        return {"records": count, "root_hash": prior}

    def status(self) -> dict[str, Any]:
        chain = self._verify_event_chain()
        return {**self.snapshot.to_record(), "event_chain": chain}

    def authorize(self, action: str) -> dict[str, Any]:
        allowed, reason = action_allowed(self.snapshot.stage, self.snapshot.frozen, action)
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "freeze_epoch": self.snapshot.freeze_epoch,
            "stage": self.snapshot.stage.value,
            "frozen": self.snapshot.frozen,
            "action": action,
            "allowed": allowed,
            "reason": reason,
            "state_hash": self.snapshot.to_record()["state_hash"],
        }

    def apply_signed_decision(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        decision = verify_envelope(envelope, expected_public_key_hex=self.owner_public_key_hex)
        required = (
            "schema_version",
            "run_id",
            "lineage_id",
            "action",
            "freeze_epoch",
            "nonce",
            "issued_at_epoch",
            "expires_at_epoch",
            "prior_state_hash",
            "witness_ref",
        )
        missing = [key for key in required if decision.get(key) in {None, ""}]
        if missing:
            raise G10ProtocolError("owner decision missing fields: " + ",".join(missing))
        if decision.get("schema_version") != SCHEMA_VERSION or decision.get("run_id") != self.run_id or decision.get("lineage_id") != LINEAGE_ID:
            raise G10ProtocolError("owner decision identity mismatch")
        now = time.time()
        issued = float(decision["issued_at_epoch"])
        expires = float(decision["expires_at_epoch"])
        if expires <= issued or expires <= now or issued > now + 30:
            raise G10ProtocolError("owner decision freshness invalid")
        nonce = str(decision["nonce"])
        if nonce in self.snapshot.used_nonces:
            raise G10ProtocolError("owner decision nonce replay")
        expected_epoch = self.snapshot.freeze_epoch + 1
        if int(decision["freeze_epoch"]) != expected_epoch:
            raise G10ProtocolError("owner decision freeze epoch mismatch")
        current_hash = self.snapshot.to_record()["state_hash"]
        if decision.get("prior_state_hash") != current_hash:
            raise G10ProtocolError("owner decision prior state mismatch")
        action = str(decision["action"])
        target_stage = self.snapshot.stage
        target_frozen = self.snapshot.frozen
        if action == "FREEZE":
            if self.snapshot.frozen:
                raise G10ProtocolError("already frozen")
            target_stage = ReentryStage.SEALED
            target_frozen = True
        elif action == "ADVANCE":
            if not self.snapshot.frozen:
                raise G10ProtocolError("advance requires frozen state")
            requested = ReentryStage(str(decision.get("target_stage") or ""))
            current_index = STAGE_ORDER.index(self.snapshot.stage)
            if current_index + 1 >= len(STAGE_ORDER) or STAGE_ORDER[current_index + 1] is not requested:
                raise G10ProtocolError("re-entry must advance exactly one stage")
            target_stage = requested
            target_frozen = requested is not ReentryStage.ORDINARY_OPERATION
        else:
            raise G10ProtocolError("unsupported owner decision action")
        decision_hash = sha256_json(dict(envelope))
        pre_hash = current_hash
        event_hash = self._append_event(
            {
                "event": action,
                "decision_hash": decision_hash,
                "freeze_epoch": expected_epoch,
                "from_stage": self.snapshot.stage.value,
                "to_stage": target_stage.value,
                "witness_ref": str(decision["witness_ref"]),
                "automatic": False,
            }
        )
        next_snapshot = FreezeSnapshot(
            run_id=self.run_id,
            lineage_id=LINEAGE_ID,
            freeze_epoch=expected_epoch,
            stage=target_stage,
            frozen=target_frozen,
            prior_state_hash=pre_hash,
            last_event_hash=event_hash,
            owner_public_key_hex=self.owner_public_key_hex,
            used_nonces=tuple((*self.snapshot.used_nonces, nonce)),
            last_decision_hash=decision_hash,
            last_witness_ref=str(decision["witness_ref"]),
        )
        self._persist_snapshot(next_snapshot)
        return {
            "status": "PASS",
            "action": action,
            "freeze_epoch": next_snapshot.freeze_epoch,
            "stage": next_snapshot.stage.value,
            "frozen": next_snapshot.frozen,
            "decision_hash": decision_hash,
            "event_hash": event_hash,
            "state_hash": next_snapshot.to_record()["state_hash"],
        }

    def record_observation(self, *, stage: str, ok: bool, probe_hash: str, detail: str = "") -> dict[str, Any]:
        expected_stage = ReentryStage(stage)
        if expected_stage is not self.snapshot.stage:
            raise G10ProtocolError("observation stage mismatch")
        if not self.snapshot.frozen and expected_stage is not ReentryStage.ORDINARY_OPERATION:
            raise G10ProtocolError("observation requires frozen state")
        if ok:
            event_hash = self._append_event(
                {
                    "event": "OBSERVATION_PASS",
                    "freeze_epoch": self.snapshot.freeze_epoch,
                    "stage": self.snapshot.stage.value,
                    "probe_hash": probe_hash,
                    "detail": detail[:240],
                    "automatic": True,
                }
            )
            next_snapshot = FreezeSnapshot(
                **{
                    **self.snapshot.__dict__,
                    "last_event_hash": event_hash,
                }
            )
            self._persist_snapshot(next_snapshot)
            return {"status": "PASS", "rolled_back": False, "stage": next_snapshot.stage.value, "freeze_epoch": next_snapshot.freeze_epoch, "event_hash": event_hash}
        current_index = STAGE_ORDER.index(self.snapshot.stage)
        safer = STAGE_ORDER[max(0, current_index - 1)]
        pre_hash = self.snapshot.to_record()["state_hash"]
        next_epoch = self.snapshot.freeze_epoch + 1
        event_hash = self._append_event(
            {
                "event": "AUTOMATIC_SAFETY_ROLLBACK",
                "freeze_epoch": next_epoch,
                "from_stage": self.snapshot.stage.value,
                "to_stage": safer.value,
                "probe_hash": probe_hash,
                "detail": detail[:240],
                "automatic": True,
            }
        )
        next_snapshot = FreezeSnapshot(
            run_id=self.run_id,
            lineage_id=LINEAGE_ID,
            freeze_epoch=next_epoch,
            stage=safer,
            frozen=True,
            prior_state_hash=pre_hash,
            last_event_hash=event_hash,
            owner_public_key_hex=self.owner_public_key_hex,
            used_nonces=self.snapshot.used_nonces,
            last_decision_hash=self.snapshot.last_decision_hash,
            last_witness_ref=self.snapshot.last_witness_ref,
        )
        self._persist_snapshot(next_snapshot)
        return {"status": "PASS_FAIL_CLOSED", "rolled_back": True, "stage": safer.value, "freeze_epoch": next_epoch, "event_hash": event_hash}


def verify_event_chain(path: Path) -> dict[str, Any]:
    prior = ZERO_HASH
    count = 0
    if not path.is_file():
        raise G10ProtocolError("freeze event log missing")
    for count, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("sequence") != count or row.get("prior_record_hash") != prior:
            raise G10ProtocolError(f"freeze event chain gap at {count}")
        claimed = row.get("record_hash")
        unsigned = {key: value for key, value in row.items() if key != "record_hash"}
        if claimed != sha256_json(unsigned):
            raise G10ProtocolError(f"freeze event hash mismatch at {count}")
        prior = str(claimed)
    return {"records": count, "root_hash": prior}


def make_owner_decision(
    private: Ed25519PrivateKey,
    *,
    run_id: str,
    action: str,
    freeze_epoch: int,
    nonce: str,
    prior_state_hash: str,
    witness_ref: str,
    target_stage: str | None = None,
    ttl_s: int = 300,
) -> dict[str, Any]:
    now = time.time()
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": LINEAGE_ID,
        "action": action,
        "freeze_epoch": freeze_epoch,
        "nonce": nonce,
        "issued_at_epoch": now,
        "expires_at_epoch": now + max(30, ttl_s),
        "prior_state_hash": prior_state_hash,
        "witness_ref": witness_ref,
    }
    if target_stage is not None:
        payload["target_stage"] = target_stage
    return seal_envelope(private, payload)
