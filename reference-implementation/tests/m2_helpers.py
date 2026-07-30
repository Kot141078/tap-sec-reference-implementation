from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path


def authority_context() -> dict:
    return {
        "subject_id": "runtime-m2",
        "task_id": "owned-test",
        "scope": ["read", "write", "memory"],
        "resources": ["file:owned", "memory:immune"],
        "budget": {"mcu": 10.0},
        "source": "ANCHOR",
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "witness_ref": None,
        "self_authorized": False,
    }


def event(event_type: str, *, critical: bool = False, payload: dict | None = None) -> dict:
    return {
        "type": event_type,
        "subject": "runtime-m2",
        "critical": critical,
        "payload": payload or {},
    }

