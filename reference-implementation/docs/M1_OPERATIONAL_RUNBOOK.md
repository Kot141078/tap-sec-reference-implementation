# M1 Operational Runbook

## 1. Scope

This runbook is for the local synthetic reference kernel only. Use an owned test directory, synthetic identifiers, and no production credentials.

## 2. Initialize a kernel

```python
from pathlib import Path
from tapsec.persistence import PersistentKernel

kernel = PersistentKernel(Path("state/kernel.db"))
```

On first clean initialization, M1 bootstraps the constitutional root and capability epoch. The database should be owner-readable only.

## 3. Clean shutdown

```python
kernel.close()
```

A clean shutdown appends a witness event and closes the current session transactionally.

Do not rely on object garbage collection or interpreter exit as a clean-shutdown signal.

## 4. Synthetic crash boundary

For a test-only unclean close:

```python
kernel.crash_close()
```

This intentionally leaves the durable session open. On restart, the kernel enters fail-closed recovery.

## 5. Recovery after unclean restart

```python
kernel = PersistentKernel("state/kernel.db")
assert kernel.recovery_required
```

Before acknowledgement:

- new capability grants are denied;
- capability authorization returns false;
- new memory admission is denied;
- prepared memory intents are moved to `RECOVERY_HOLD`;
- kernel mode is `AUTHORITY_DENIED_MEMORY_READ_ONLY`.

List and explicitly dispose pending memory intents:

```python
for intent in kernel.memory.pending_intents():
    kernel.memory.abort_intent(
        intent.commit_id,
        reason="operator reviewed synthetic interrupted update",
    )
```

Then acknowledge recovery with an owner-controlled reference:

```python
kernel.acknowledge_recovery(owner_approval_ref="owner-review-record")
```

Recovery acknowledgement does not clear an active emergency restriction.

## 6. Apply an emergency restriction

```python
restriction = kernel.emergency.execute(
    "freeze",
    {
        "reason": "synthetic investigation",
        "scope": {"kind": "kernel"},
    },
)
```

Supported persistent restrictions:

```text
revoke
freeze
isolate
read_only
stop
controlled_shutdown
```

Forbidden emergency actions include authority grant, active-memory commit, continuity declaration, lineage merge, permanent exception, and external retaliation.

## 7. Lift an emergency restriction

First resolve crash recovery. Then:

```python
kernel.emergency.lift(
    restriction.restriction_id,
    owner_approval_ref="owner-decision-record",
    reason="investigation completed",
)
```

Lifting `revoke` does not revive old grants invalidated by a prior capability epoch. New authority must be issued separately.

## 8. Issue and revoke a capability

```python
from datetime import datetime, timedelta, timezone
from tapsec.models import AuthorityContext

authority = AuthorityContext(
    subject_id="fixture-agent",
    task_id="owned-test",
    scope={"read"},
    resources={"file:owned"},
    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
)

grant = kernel.capabilities.issue(
    authority,
    capabilities={"read"},
    resources={"file:owned"},
    expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
)

assert kernel.capabilities.authorize(
    grant.grant_id, "read", "file:owned"
)

kernel.capabilities.revoke(grant.grant_id, "fixture completed")
```

Never cache a positive authorization result across a trusted action boundary. Re-check the broker for every action.

## 9. Memory admission

Only a typed `MemoryCandidate` with staged features and passed owned-system synthetic fixtures can be prepared.

Use explicit idempotency keys for retried operations. A direct `GarageObject` is rejected.

For deliberate two-phase operation:

```python
intent = kernel.memory.prepare_candidate(...)
item = kernel.memory.finalize_prepared(
    intent.commit_id,
    operator_approval_ref="review-record",
)
```

If a process fails after prepare, do not assume commit. Restart and inspect `pending_intents()`.

## 10. Roll back active immune memory

```python
kernel.memory.rollback_item(
    item.item_id,
    reason="synthetic false-positive adjudication",
)
```

Rollback appends a new status event; it does not erase history.

## 11. Create a checkpoint

```python
record = kernel.checkpoints.create(Path("checkpoints/kernel-checkpoint.db"))
```

Retain the returned SHA-256 and witness reference separately from the mutable runtime directory.

## 12. Restore a checkpoint

Stop all processes using the destination first.

```python
from tapsec.persistence import CheckpointManager

result = CheckpointManager.restore(
    Path(record.checkpoint_path),
    Path("state/restored.db"),
    expected_sha256=record.checkpoint_sha256,
)
```

Expected result:

```text
restored = true
continuity_admissible = false
recovery_required = true
```

A restored service may run, but it is not automatically the same continuity line and does not automatically regain authority.

## 13. Integrity and health

```python
kernel.store.integrity_check()
kernel.witness.verify()
kernel.memory.verify_atomicity()
kernel.constitution.verify_history()
kernel.emergency.verify()
kernel.health()
```

Any unexpected failure should lead to a frozen copy of the owned synthetic test state and manual inspection. Do not repair a failing witness chain by editing rows in place.

## 14. Reproduce the release checks

```bash
PYTHONPATH=src python tools/run_m1.py
```

Expected high-level result:

```text
17 / 17 reference-check groups PASS
TLC gate may remain BLOCKED_MISSING_TOOL_BINARY
energy may remain ENERGY_UNAVAILABLE
normative claim remains false
production claim remains false
```
