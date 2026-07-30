# Persistence and Crash Semantics

## 1. Failure model

M1 models:

- Python process termination;
- exception after a named operation checkpoint;
- unclean shutdown;
- SQLite transaction rollback;
- restart with durable database state;
- stale WAL/SHM sidecars during restore;
- local table mutation after append-only guards are bypassed;
- schema-contract metadata tamper.

M1 does not model a malicious kernel, firmware, physical disk substitution, arbitrary rollback by a storage administrator or Byzantine replication.

## 2. Commit rules

| Operation | Atomic unit |
|---|---|
| Capability issue | witness + immutable grant |
| Individual revoke | witness + immutable revocation |
| Revoke all | witness + new immutable epoch |
| Constitution amendment | witness + immutable version |
| Memory prepare | prepare witness + PREPARED intent |
| Memory finalization | final witness + item + ACTIVE event + COMMITTED intent |
| Memory rollback | rollback witness + append-only ROLLED_BACK event |
| Clean shutdown | shutdown witness + closed session marker |

## 3. Crash decisions

| Persistent state at restart | Required decision |
|---|---|
| clean session, valid witness, no pending intent | `CLEAN` |
| prior session unclean | `HOLD` |
| `PREPARED` intent | move to `RECOVERY_HOLD` |
| checkpoint restored | `HOLD`, continuity unresolved |
| witness mismatch | `FAIL_CLOSED` |
| database integrity failure | `FAIL_CLOSED` |

## 4. Idempotency

A memory idempotency key can return the already committed item only when the candidate hash and requested scope match the original intent. Reuse for different input is a conflict, not a new update.

## 5. Continuity boundary

Persistence is necessary for continuity evidence, but not sufficient for continuity itself:

```text
same database bytes
≠ same causal line

valid checkpoint hash
≠ Resume

restored grants
≠ authority readmission
```

For this reason checkpoint restore sets `recovery_required` and cannot set `continuity_admissible`.
