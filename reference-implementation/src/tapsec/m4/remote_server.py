"""Append-only M4 remote-witness server semantics.

The server operates on already authenticated transport metadata.  A production
adapter must obtain ``observed_client_certificate_fingerprint`` from a mutually
authenticated TLS session; accepting it from an untrusted request body would
not satisfy M4-G05.
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from .key_provider import KeyProvider
from .remote_protocol import (
    CertificatePinMismatch,
    LineageMismatch,
    NodeBindingMismatch,
    NonceReplayConflict,
    PriorReceiptMismatch,
    RemoteAppendRequest,
    RemoteChainInvalid,
    RemoteProtocolError,
    RemoteReceipt,
    RemoteReceiptPayload,
    RequestIdConflict,
    SequenceAlreadyAnchored,
    SequenceRegression,
    SequenceRootConflict,
    build_remote_record_hash,
    canonical_json,
    sha256_hex,
    verify_request_receipt_binding,
)


class RemoteWitnessRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    request: RemoteAppendRequest
    receipt: RemoteReceipt
    request_hash: str
    receipt_hash: str


class RemoteSecurityEvent(BaseModel):
    """Hash-only conflict entry in a separate append-only event chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    security_event_sequence: int = Field(ge=1)
    event_type: str
    request_id: UUID
    authenticated_request_hash: str
    latest_remote_record_hash: str | None
    prior_security_event_hash: str | None
    details: dict[str, str | int | None]
    observed_at: datetime
    security_event_hash: str


def _append_jsonl(path: Path, value: BaseModel) -> None:
    """Durably append one canonical JSON object without rewriting history."""

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    encoded = canonical_json(value.model_dump(mode="json")) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        written = 0
        while written < len(encoded):
            written += os.write(fd, encoded[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _load_jsonl(path: Path, model: type[BaseModel]) -> list[Any]:
    if not path.exists():
        return []
    rows: list[Any] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.endswith("\n"):
                    raise RemoteChainInvalid(
                        f"incomplete JSONL record at {path}:{line_number}"
                    )
                rows.append(model.model_validate_json(line))
    except RemoteProtocolError:
        raise
    except Exception as exc:
        raise RemoteChainInvalid(f"cannot load append-only store {path}: {exc}") from exc
    return rows


class RemoteWitnessStore:
    """In-memory index with optional durable append-only JSONL backing."""

    def __init__(
        self,
        directory: Path | None = None,
        *,
        read_only: bool = False,
    ):
        self.read_only = read_only
        self.directory = directory.resolve() if directory is not None else None
        if self.directory is not None:
            if self.read_only:
                if not self.directory.is_dir():
                    raise RemoteChainInvalid(
                        "read-only remote store directory is absent"
                    )
            else:
                self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(self.directory, 0o700)
            self.records = _load_jsonl(
                self.directory / "remote_records.jsonl", RemoteWitnessRecord
            )
            self.security_events = _load_jsonl(
                self.directory / "security_events.jsonl", RemoteSecurityEvent
            )
        else:
            self.records: list[RemoteWitnessRecord] = []
            self.security_events: list[RemoteSecurityEvent] = []
        self._reindex()

    def _reindex(self) -> None:
        self._by_request_id = {
            record.request.request_id: record for record in self.records
        }
        self._by_nonce = {
            record.request.request_nonce: record for record in self.records
        }

    @property
    def latest(self) -> RemoteWitnessRecord | None:
        return self.records[-1] if self.records else None

    def lookup(self, request_id: UUID | str) -> RemoteWitnessRecord | None:
        return self._by_request_id.get(UUID(str(request_id)))

    def lookup_nonce(self, nonce: str) -> RemoteWitnessRecord | None:
        return self._by_nonce.get(nonce)

    def sequence_record(self, local_sequence: int) -> RemoteWitnessRecord | None:
        for record in reversed(self.records):
            if record.request.local_witness_sequence == local_sequence:
                return record
        return None

    def append(self, record: RemoteWitnessRecord) -> None:
        if self.read_only:
            raise RemoteChainInvalid("read-only remote store rejects append")
        if record.request.request_id in self._by_request_id:
            raise RemoteChainInvalid("store append would duplicate request_id")
        if record.request.request_nonce in self._by_nonce:
            raise RemoteChainInvalid("store append would duplicate request_nonce")
        if self.directory is not None:
            _append_jsonl(self.directory / "remote_records.jsonl", record)
        self.records.append(record)
        self._by_request_id[record.request.request_id] = record
        self._by_nonce[record.request.request_nonce] = record

    def append_security_event(self, event: RemoteSecurityEvent) -> None:
        if self.read_only:
            raise RemoteChainInvalid(
                "read-only remote store rejects security-event append"
            )
        if self.directory is not None:
            _append_jsonl(self.directory / "security_events.jsonl", event)
        self.security_events.append(event)

    def verify_chain(
        self,
        *,
        client_verifier: KeyProvider,
        remote_verifier: KeyProvider,
        expected_lineage_id: str,
        expected_node_id: UUID,
        expected_client_certificate_fingerprint: str,
        expected_remote_host_identity_hash: str,
    ) -> None:
        """Verify the complete accepted and conflict chains before serving."""

        expected_node_id = UUID(str(expected_node_id))
        previous: RemoteWitnessRecord | None = None
        seen_ids: set[UUID] = set()
        seen_nonces: set[str] = set()
        for index, record in enumerate(self.records, start=1):
            request = record.request
            receipt = record.receipt
            request.verify(client_verifier)
            receipt.verify(remote_verifier)
            verify_request_receipt_binding(request, receipt)
            if request.request_id in seen_ids:
                raise RemoteChainInvalid("duplicate request_id in remote chain")
            if request.request_nonce in seen_nonces:
                raise RemoteChainInvalid("duplicate nonce in remote chain")
            seen_ids.add(request.request_id)
            seen_nonces.add(request.request_nonce)
            if request.lineage_id != expected_lineage_id:
                raise RemoteChainInvalid("remote chain contains wrong lineage")
            if request.node_id != expected_node_id:
                raise RemoteChainInvalid("remote chain contains wrong node")
            if receipt.remote_sequence != index:
                raise RemoteChainInvalid("remote sequence is not contiguous")
            if not hmac.compare_digest(
                receipt.observed_client_certificate_fingerprint,
                expected_client_certificate_fingerprint,
            ):
                raise RemoteChainInvalid("remote chain contains an unpinned certificate")
            if not hmac.compare_digest(
                receipt.remote_host_identity_hash,
                expected_remote_host_identity_hash,
            ):
                raise RemoteChainInvalid("remote host identity changed inside chain")
            expected_prior_record = (
                previous.receipt.remote_record_hash if previous is not None else None
            )
            expected_prior_receipt = (
                previous.receipt.receipt_hash() if previous is not None else None
            )
            if receipt.prior_remote_record_hash != expected_prior_record:
                raise RemoteChainInvalid("remote record hash chain is broken")
            if request.prior_remote_receipt_hash != expected_prior_receipt:
                raise RemoteChainInvalid("request prior-receipt chain is broken")
            expected_record_hash = build_remote_record_hash(
                request,
                remote_sequence=index,
                prior_remote_record_hash=expected_prior_record,
                observed_client_certificate_fingerprint=(
                    receipt.observed_client_certificate_fingerprint
                ),
                received_at=receipt.received_at,
                remote_host_identity_hash=receipt.remote_host_identity_hash,
            )
            if not hmac.compare_digest(
                receipt.remote_record_hash, expected_record_hash
            ):
                raise RemoteChainInvalid("remote record hash does not match request")
            if not hmac.compare_digest(record.request_hash, request.request_hash()):
                raise RemoteChainInvalid("stored request hash mismatch")
            if not hmac.compare_digest(record.receipt_hash, receipt.receipt_hash()):
                raise RemoteChainInvalid("stored receipt hash mismatch")
            if (
                previous is not None
                and request.local_witness_sequence
                <= previous.request.local_witness_sequence
            ):
                raise RemoteChainInvalid("accepted local sequence did not increase")
            previous = record

        prior_security_hash: str | None = None
        for index, event in enumerate(self.security_events, start=1):
            if event.security_event_sequence != index:
                raise RemoteChainInvalid("security event sequence is not contiguous")
            if event.prior_security_event_hash != prior_security_hash:
                raise RemoteChainInvalid("security event hash chain is broken")
            payload = event.model_dump(
                mode="json", exclude={"security_event_hash"}
            )
            expected = sha256_hex(payload)
            if not hmac.compare_digest(expected, event.security_event_hash):
                raise RemoteChainInvalid("security event hash mismatch")
            prior_security_hash = event.security_event_hash


class RemoteWitnessServer:
    """Protocol state machine for one explicitly configured Katy node."""

    def __init__(
        self,
        *,
        lineage_id: str,
        node_id: UUID | str,
        pinned_client_certificate_fingerprint: str,
        client_verifier: KeyProvider,
        remote_signer: KeyProvider,
        remote_host_identity_hash: str,
        store: RemoteWitnessStore | None = None,
        clock: Any | None = None,
    ):
        # Let protocol models validate hashes/lineage through a harmless minimal
        # construction would be awkward; normalize here and verify exact lengths.
        self.lineage_id = lineage_id
        self.node_id = UUID(str(node_id))
        self.pinned_client_certificate_fingerprint = _digest(
            pinned_client_certificate_fingerprint
        )
        self.remote_host_identity_hash = _digest(remote_host_identity_hash)
        self.client_verifier = client_verifier
        self.remote_signer = remote_signer
        self.store = store or RemoteWitnessStore()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self.store.verify_chain(
            client_verifier=client_verifier,
            remote_verifier=remote_signer,
            expected_lineage_id=lineage_id,
            expected_node_id=self.node_id,
            expected_client_certificate_fingerprint=(
                self.pinned_client_certificate_fingerprint
            ),
            expected_remote_host_identity_hash=self.remote_host_identity_hash,
        )

    def append(
        self,
        request: RemoteAppendRequest,
        *,
        observed_client_certificate_fingerprint: str,
    ) -> RemoteReceipt:
        observed_pin = _digest(observed_client_certificate_fingerprint)
        if not hmac.compare_digest(
            observed_pin, self.pinned_client_certificate_fingerprint
        ):
            raise CertificatePinMismatch("client certificate is not pinned")
        if request.lineage_id != self.lineage_id:
            raise LineageMismatch("request lineage is not configured")
        if request.node_id != self.node_id:
            raise NodeBindingMismatch("request node is not configured")
        request.verify(self.client_verifier)

        with self._lock:
            existing = self.store.lookup(request.request_id)
            if existing is not None:
                if hmac.compare_digest(
                    existing.request_hash, request.request_hash()
                ):
                    return existing.receipt
                self._record_conflict(RequestIdConflict.code, request)
                raise RequestIdConflict(
                    "request_id was reused with different authenticated content"
                )

            nonce_record = self.store.lookup_nonce(request.request_nonce)
            if nonce_record is not None:
                self._record_conflict(NonceReplayConflict.code, request)
                raise NonceReplayConflict(
                    "request nonce was reused outside an exact request_id retry"
                )

            latest = self.store.latest
            expected_prior_receipt = (
                latest.receipt.receipt_hash() if latest is not None else None
            )
            if request.prior_remote_receipt_hash != expected_prior_receipt:
                self._record_conflict(PriorReceiptMismatch.code, request)
                raise PriorReceiptMismatch(
                    "prior_remote_receipt_hash does not match remote latest"
                )

            if latest is not None:
                latest_local_sequence = (
                    latest.request.local_witness_sequence
                )
                if request.local_witness_sequence < latest_local_sequence:
                    self._record_conflict(SequenceRegression.code, request)
                    raise SequenceRegression(
                        "local witness sequence is lower than remote latest"
                    )
                if request.local_witness_sequence == latest_local_sequence:
                    if request.local_witness_root != latest.request.local_witness_root:
                        self._record_conflict(SequenceRootConflict.code, request)
                        raise SequenceRootConflict(
                            "same local sequence is bound to a different root"
                        )
                    self._record_conflict(SequenceAlreadyAnchored.code, request)
                    raise SequenceAlreadyAnchored(
                        "same sequence/root requires exact request_id retry"
                    )

            remote_sequence = len(self.store.records) + 1
            prior_record_hash = (
                latest.receipt.remote_record_hash if latest is not None else None
            )
            received_at = self.clock()
            if received_at.tzinfo is None or received_at.utcoffset() is None:
                raise RemoteProtocolError("remote clock must return timezone-aware time")
            record_hash = build_remote_record_hash(
                request,
                remote_sequence=remote_sequence,
                prior_remote_record_hash=prior_record_hash,
                observed_client_certificate_fingerprint=observed_pin,
                received_at=received_at,
                remote_host_identity_hash=self.remote_host_identity_hash,
            )
            receipt = RemoteReceiptPayload(
                request_id=request.request_id,
                remote_sequence=remote_sequence,
                lineage_id=request.lineage_id,
                node_id=request.node_id,
                observed_client_certificate_fingerprint=observed_pin,
                accepted_local_witness_sequence=request.local_witness_sequence,
                accepted_local_witness_root=request.local_witness_root,
                prior_remote_record_hash=prior_record_hash,
                remote_record_hash=record_hash,
                request_nonce=request.request_nonce,
                received_at=received_at,
                remote_host_identity_hash=self.remote_host_identity_hash,
            ).signed(self.remote_signer)
            record = RemoteWitnessRecord(
                request=request,
                receipt=receipt,
                request_hash=request.request_hash(),
                receipt_hash=receipt.receipt_hash(),
            )
            self.store.append(record)
            return receipt

    def latest(self) -> RemoteReceipt | None:
        """Read-only latest receipt."""

        record = self.store.latest
        return record.receipt if record is not None else None

    def lookup(self, request_id: UUID | str) -> RemoteReceipt | None:
        """Read-only exact request lookup."""

        record = self.store.lookup(request_id)
        return record.receipt if record is not None else None

    def verify_startup_chain(self) -> None:
        self.store.verify_chain(
            client_verifier=self.client_verifier,
            remote_verifier=self.remote_signer,
            expected_lineage_id=self.lineage_id,
            expected_node_id=self.node_id,
            expected_client_certificate_fingerprint=(
                self.pinned_client_certificate_fingerprint
            ),
            expected_remote_host_identity_hash=self.remote_host_identity_hash,
        )

    def _record_conflict(
        self,
        event_type: str,
        request: RemoteAppendRequest,
    ) -> None:
        previous = (
            self.store.security_events[-1]
            if self.store.security_events
            else None
        )
        latest = self.store.latest
        payload = {
            "security_event_sequence": len(self.store.security_events) + 1,
            "event_type": event_type,
            "request_id": str(request.request_id),
            "authenticated_request_hash": request.request_hash(),
            "latest_remote_record_hash": (
                latest.receipt.remote_record_hash if latest is not None else None
            ),
            "prior_security_event_hash": (
                previous.security_event_hash if previous is not None else None
            ),
            "details": {
                "presented_local_witness_sequence": request.local_witness_sequence,
                "presented_local_witness_root": request.local_witness_root,
                "presented_prior_remote_receipt_hash": (
                    request.prior_remote_receipt_hash
                ),
            },
            "observed_at": self.clock().isoformat(),
        }
        event = RemoteSecurityEvent(
            **payload,
            security_event_hash=sha256_hex(payload),
        )
        self.store.append_security_event(event)


def _digest(value: str) -> str:
    normalized = value.lower()
    if len(normalized) != 64:
        raise ValueError("fingerprints and identity hashes must be SHA-256 hex")
    try:
        bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError("fingerprints and identity hashes must be hexadecimal") from exc
    return normalized
