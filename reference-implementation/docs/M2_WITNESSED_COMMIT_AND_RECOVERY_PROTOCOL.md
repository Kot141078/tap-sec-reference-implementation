# M2 Witnessed Commit and Recovery Protocol

## Problem

Separate databases remove one global ACID transaction. A naive sequence such as:

```text
commit local state
→ append witness
```

can leave an unwitnessed mutation. Reversing it:

```text
append witness
→ commit local state
```

can leave a witness for a mutation that did not commit.

M2 therefore represents the uncertainty explicitly instead of pretending to provide distributed atomicity.

## Protocol

```text
1. PREPARE_LOCAL_INTENT
2. obtain signed process-external witness receipt
3. persist receipt in intent
4. re-check current base version and base hash
5. commit local mutation and local append-only event
6. return committed disposition
```

## Failure states

| Failure | Result |
|---|---|
| witness unavailable | `WITNESS_HOLD` |
| crash before witness | `RECOVERY_HOLD` after restart |
| crash after witness, before local commit | `RECOVERY_HOLD` after restart |
| base version/hash changed | `CONFLICT_HOLD` |
| exact request retry | cached response or idempotent witness lookup |

A hold is not trust and is not an automatic retry authorization. Owner resolution chooses an explicit commit or abort where the service supports it.

## Why the witness precedes commit

The architecture prioritizes avoiding unobserved authority and memory mutation. A surplus witness record is visible and classifiable; an invisible committed mutation is not. M2 therefore permits a witnessed-but-uncommitted intent, but never silently treats it as completed.

## Formal pilot

`M2_WitnessedCommit.tla` models receipt validity, version conflict, crash and recovery. The bounded Python explorer finds:

```text
safe profile: no violation
unsafe forged-receipt profile: CommitRequiresValidReceipt violation
```

The explorer is not TLC. The TLC gate remains separately blocked until the pinned tool is executed.
