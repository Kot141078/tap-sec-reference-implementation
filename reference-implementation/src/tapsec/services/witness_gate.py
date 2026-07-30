from __future__ import annotations

from typing import Any

from ..errors import IPCUnavailable
from .config import ServiceConfig


def require_anchored_witness(
    receipt: dict[str, Any],
    config: ServiceConfig,
    *,
    method: str,
) -> dict[str, Any]:
    """Require host anchoring only for new witness append receipts.

    Read-only witness operations such as ``verify`` and ``lookup`` do not
    produce an append receipt and therefore cannot carry ``anchor_status``.
    Applying the gate to those operations would incorrectly turn health
    verification into an outage.
    """

    if method != "append":
        return receipt
    if config.host_hardening.rollback_anchor_required:
        status = receipt.get("anchor_status")
        if status != "ANCHORED":
            raise IPCUnavailable(
                f"host rollback anchor is incomplete: anchor_status={status!r}"
            )
    return receipt
