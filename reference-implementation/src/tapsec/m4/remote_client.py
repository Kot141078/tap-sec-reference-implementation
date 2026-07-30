"""Fail-closed M4 remote-witness client and transport model."""

from __future__ import annotations

import hmac
import time
from datetime import datetime, timezone
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from .key_provider import KeyProvider
from .remote_protocol import (
    CertificatePinMismatch,
    OutcomeUncertain,
    RemoteAppendPayload,
    RemoteAppendRequest,
    RemoteAttestation,
    RemoteChainInvalid,
    RemoteReceipt,
    RemoteUnavailable,
    verify_request_receipt_binding,
)
from .remote_server import RemoteWitnessServer


class RemoteWitnessTransport(Protocol):
    """Transport contract implemented by mTLS adapters or the local test model."""

    @property
    def server_certificate_fingerprint(self) -> str:
        ...

    def append(self, request: RemoteAppendRequest) -> RemoteReceipt:
        ...

    def latest(self) -> RemoteReceipt | None:
        ...

    def lookup(self, request_id: UUID) -> RemoteReceipt | None:
        ...


class InProcessRemoteTransport:
    """No-network semantic transport for protocol fixtures.

    It is useful for correctness tests only.  Its failure domain is necessarily
    the same process/physical host and can never satisfy M4-G05 or M4-G06.
    """

    def __init__(
        self,
        server: RemoteWitnessServer,
        *,
        client_certificate_fingerprint: str,
        server_certificate_fingerprint: str,
    ):
        self.server = server
        self.client_certificate_fingerprint = client_certificate_fingerprint
        self._server_certificate_fingerprint = server_certificate_fingerprint
        self.available = True
        self.drop_next_response_after_append = False

    @property
    def server_certificate_fingerprint(self) -> str:
        return self._server_certificate_fingerprint

    def append(self, request: RemoteAppendRequest) -> RemoteReceipt:
        if not self.available:
            raise RemoteUnavailable("remote witness transport is unavailable")
        receipt = self.server.append(
            request,
            observed_client_certificate_fingerprint=(
                self.client_certificate_fingerprint
            ),
        )
        if self.drop_next_response_after_append:
            self.drop_next_response_after_append = False
            raise OutcomeUncertain(
                "remote append may have succeeded but response was lost",
                request=request,
            )
        return receipt

    def latest(self) -> RemoteReceipt | None:
        if not self.available:
            raise RemoteUnavailable("remote witness transport is unavailable")
        return self.server.latest()

    def lookup(self, request_id: UUID) -> RemoteReceipt | None:
        if not self.available:
            raise RemoteUnavailable("remote witness transport is unavailable")
        return self.server.lookup(request_id)


class RemoteHealthState(StrEnum):
    HEALTHY = "HEALTHY"
    EMPTY = "EMPTY"
    LOCAL_BEHIND_REMOTE = "LOCAL_BEHIND_REMOTE"
    REMOTE_BEHIND_RETAINED_RECEIPT = "REMOTE_BEHIND_RETAINED_RECEIPT"
    REMOTE_ROLLBACK_OR_CONFLICT = "REMOTE_ROLLBACK_OR_CONFLICT"
    UNAVAILABLE = "UNAVAILABLE"


class RemoteHealth(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)

    state: RemoteHealthState
    append_allowed: bool
    critical_commit_allowed: bool
    reasons: tuple[str, ...]
    latest_remote_sequence: int | None = None
    latest_local_witness_sequence: int | None = None


class RemoteWitnessClient:
    """One-node client with a pinned server and explicit uncertain outcomes."""

    def __init__(
        self,
        *,
        lineage_id: str,
        node_id: UUID | str,
        boot_id: UUID | str,
        anchor_document_hash: str,
        signer: KeyProvider,
        remote_verifier: KeyProvider,
        transport: RemoteWitnessTransport,
        pinned_server_certificate_fingerprint: str,
    ):
        self.lineage_id = lineage_id
        self.node_id = UUID(str(node_id))
        self.boot_id = UUID(str(boot_id))
        self.anchor_document_hash = anchor_document_hash
        self.signer = signer
        self.remote_verifier = remote_verifier
        self.transport = transport
        self.pinned_server_certificate_fingerprint = (
            pinned_server_certificate_fingerprint.lower()
        )
        self._check_server_pin()

    def build_request(
        self,
        *,
        local_witness_sequence: int,
        local_witness_root: str,
        prior_remote_receipt: RemoteReceipt | None,
        attestation: RemoteAttestation | None = None,
        monotonic_ns: int | None = None,
        wall_clock: datetime | None = None,
    ) -> RemoteAppendRequest:
        attestation = attestation or RemoteAttestation(
            claim_class=self.signer.descriptor.claim_class,
            evidence_hashes=self.signer.descriptor.evidence_hashes,
        )
        return RemoteAppendPayload(
            lineage_id=self.lineage_id,
            node_id=self.node_id,
            boot_id=self.boot_id,
            local_witness_sequence=local_witness_sequence,
            local_witness_root=local_witness_root,
            prior_remote_receipt_hash=(
                prior_remote_receipt.receipt_hash()
                if prior_remote_receipt is not None
                else None
            ),
            monotonic_ns=(
                time.monotonic_ns() if monotonic_ns is None else monotonic_ns
            ),
            wall_clock=wall_clock or datetime.now(timezone.utc),
            anchor_document_hash=self.anchor_document_hash,
            attestation=attestation,
        ).signed(self.signer)

    def append(self, request: RemoteAppendRequest) -> RemoteReceipt:
        """Append once; a lost response remains ``OutcomeUncertain``."""

        self._check_server_pin()
        if request.lineage_id != self.lineage_id or request.node_id != self.node_id:
            raise RemoteChainInvalid("client refused request outside configured binding")
        request.verify(self.signer)
        try:
            receipt = self.transport.append(request)
        except OutcomeUncertain:
            raise
        except RemoteUnavailable:
            raise
        except OSError as exc:
            raise OutcomeUncertain(
                "transport failed after dispatch; outcome requires lookup/retry",
                request=request,
            ) from exc
        return self._verify_receipt(request, receipt)

    def recover_uncertain(self, request: RemoteAppendRequest) -> RemoteReceipt:
        """Resolve a lost response via lookup, then one exact authenticated retry."""

        self._check_server_pin()
        receipt = self.transport.lookup(request.request_id)
        if receipt is not None:
            return self._verify_receipt(request, receipt)
        # Lookup not found means the append had no recorded effect at that
        # instant.  Retrying the exact signed request preserves idempotency.
        return self.append(request)

    def append_with_recovery(
        self, request: RemoteAppendRequest
    ) -> RemoteReceipt:
        try:
            return self.append(request)
        except OutcomeUncertain:
            return self.recover_uncertain(request)

    def latest(self) -> RemoteReceipt | None:
        self._check_server_pin()
        receipt = self.transport.latest()
        if receipt is not None:
            receipt.verify(self.remote_verifier)
            if receipt.lineage_id != self.lineage_id or receipt.node_id != self.node_id:
                raise RemoteChainInvalid("remote latest has wrong lineage/node binding")
        return receipt

    def lookup(self, request_id: UUID) -> RemoteReceipt | None:
        """Return one verified exact receipt from the pinned remote store."""

        self._check_server_pin()
        receipt = self.transport.lookup(request_id)
        if receipt is None:
            return None
        receipt.verify(self.remote_verifier)
        if (
            receipt.request_id != request_id
            or receipt.lineage_id != self.lineage_id
            or receipt.node_id != self.node_id
        ):
            raise RemoteChainInvalid(
                "remote lookup returned a receipt outside the exact binding"
            )
        return receipt

    def health(
        self,
        *,
        retained_receipt: RemoteReceipt | None,
        local_witness_sequence: int,
    ) -> RemoteHealth:
        try:
            latest = self.latest()
        except RemoteUnavailable:
            return RemoteHealth(
                state=RemoteHealthState.UNAVAILABLE,
                append_allowed=False,
                critical_commit_allowed=False,
                reasons=("REQUIRED_REMOTE_WITNESS_UNAVAILABLE",),
            )
        if latest is None:
            if retained_receipt is not None:
                return RemoteHealth(
                    state=RemoteHealthState.REMOTE_ROLLBACK_OR_CONFLICT,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("REMOTE_EMPTY_BUT_LOCAL_RETAINS_SIGNED_RECEIPT",),
                )
            return RemoteHealth(
                state=RemoteHealthState.EMPTY,
                append_allowed=local_witness_sequence == 0,
                critical_commit_allowed=False,
                reasons=("REMOTE_WITNESS_HAS_NO_GENESIS_ANCHOR",),
            )

        if retained_receipt is not None:
            retained_receipt.verify(self.remote_verifier)
            if (
                retained_receipt.lineage_id != self.lineage_id
                or retained_receipt.node_id != self.node_id
            ):
                return RemoteHealth(
                    state=RemoteHealthState.REMOTE_ROLLBACK_OR_CONFLICT,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("RETAINED_RECEIPT_HAS_WRONG_BINDING",),
                    latest_remote_sequence=latest.remote_sequence,
                    latest_local_witness_sequence=(
                        latest.accepted_local_witness_sequence
                    ),
                )
            try:
                retained_at_remote = self.lookup(retained_receipt.request_id)
            except RemoteUnavailable:
                return RemoteHealth(
                    state=RemoteHealthState.UNAVAILABLE,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("RETAINED_RECEIPT_LOOKUP_UNAVAILABLE",),
                    latest_remote_sequence=latest.remote_sequence,
                    latest_local_witness_sequence=(
                        latest.accepted_local_witness_sequence
                    ),
                )
            except RemoteChainInvalid:
                retained_at_remote = None
            if (
                retained_at_remote is None
                or retained_at_remote.receipt_hash()
                != retained_receipt.receipt_hash()
            ):
                return RemoteHealth(
                    state=RemoteHealthState.REMOTE_ROLLBACK_OR_CONFLICT,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("RETAINED_RECEIPT_NOT_IN_REMOTE_CHAIN",),
                    latest_remote_sequence=latest.remote_sequence,
                    latest_local_witness_sequence=(
                        latest.accepted_local_witness_sequence
                    ),
                )
            if retained_receipt.remote_sequence > latest.remote_sequence:
                return RemoteHealth(
                    state=RemoteHealthState.REMOTE_BEHIND_RETAINED_RECEIPT,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("REMOTE_STORE_ROLLBACK_DETECTED",),
                    latest_remote_sequence=latest.remote_sequence,
                    latest_local_witness_sequence=(
                        latest.accepted_local_witness_sequence
                    ),
                )
            if (
                retained_receipt.remote_sequence == latest.remote_sequence
                and retained_receipt.receipt_hash() != latest.receipt_hash()
            ):
                return RemoteHealth(
                    state=RemoteHealthState.REMOTE_ROLLBACK_OR_CONFLICT,
                    append_allowed=False,
                    critical_commit_allowed=False,
                    reasons=("REMOTE_RECEIPT_CONFLICT_AT_SAME_SEQUENCE",),
                    latest_remote_sequence=latest.remote_sequence,
                    latest_local_witness_sequence=(
                        latest.accepted_local_witness_sequence
                    ),
                )

        if local_witness_sequence < latest.accepted_local_witness_sequence:
            return RemoteHealth(
                state=RemoteHealthState.LOCAL_BEHIND_REMOTE,
                append_allowed=False,
                critical_commit_allowed=False,
                reasons=("WHOLE_DISK_OR_LOCAL_WITNESS_ROLLBACK_DETECTED",),
                latest_remote_sequence=latest.remote_sequence,
                latest_local_witness_sequence=(
                    latest.accepted_local_witness_sequence
                ),
            )
        if local_witness_sequence > latest.accepted_local_witness_sequence:
            return RemoteHealth(
                state=RemoteHealthState.REMOTE_BEHIND_RETAINED_RECEIPT,
                append_allowed=False,
                critical_commit_allowed=False,
                reasons=("LOCAL_STATE_NOT_YET_EXTERNALLY_ANCHORED",),
                latest_remote_sequence=latest.remote_sequence,
                latest_local_witness_sequence=(
                    latest.accepted_local_witness_sequence
                ),
            )
        return RemoteHealth(
            state=RemoteHealthState.HEALTHY,
            append_allowed=True,
            critical_commit_allowed=True,
            reasons=("LOCAL_AND_REMOTE_WITNESS_STATE_CONSISTENT",),
            latest_remote_sequence=latest.remote_sequence,
            latest_local_witness_sequence=latest.accepted_local_witness_sequence,
        )

    def _verify_receipt(
        self,
        request: RemoteAppendRequest,
        receipt: RemoteReceipt,
    ) -> RemoteReceipt:
        receipt.verify(self.remote_verifier)
        verify_request_receipt_binding(request, receipt)
        return receipt

    def _check_server_pin(self) -> None:
        actual = self.transport.server_certificate_fingerprint.lower()
        expected = self.pinned_server_certificate_fingerprint
        if (
            len(actual) != 64
            or len(expected) != 64
            or not hmac.compare_digest(actual, expected)
        ):
            raise CertificatePinMismatch("remote server certificate is not pinned")
        try:
            bytes.fromhex(actual)
            bytes.fromhex(expected)
        except ValueError as exc:
            raise CertificatePinMismatch(
                "server certificate fingerprint is malformed"
            ) from exc


def critical_commit_gate(
    *,
    local_witness_valid: bool,
    remote_required: bool,
    receipt: RemoteReceipt | None,
    request: RemoteAppendRequest | None = None,
    remote_verifier: KeyProvider | None = None,
) -> bool:
    """Return true only for a verified local and, when required, remote witness."""

    if not local_witness_valid:
        return False
    if not remote_required:
        return True
    if receipt is None or request is None or remote_verifier is None:
        return False
    try:
        receipt.verify(remote_verifier)
        verify_request_receipt_binding(request, receipt)
    except Exception:
        return False
    return True
