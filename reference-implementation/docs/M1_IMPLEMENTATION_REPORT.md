# M1 Implementation Report — Durable State and Crash Recovery

## 1. Objective

M1 addresses the first weakness intentionally left in M0: all authority, witness and active-memory state disappeared with the Python process. The objective is to make ordinary crashes and restarts unable to create silent authority resurrection, partial memory admission, witness loss or false continuity.

## 2. Transaction boundary

All state-bearing trusted-kernel components share a single SQLite transaction domain. This is deliberate. M1 prefers one small, reviewable atomicity boundary over distributed partial commits whose reconciliation would itself require a larger trusted protocol.

SQLite configuration:

```text
journal_mode = WAL
synchronous = FULL
foreign_keys = ON
trusted_schema = OFF
secure_delete = ON
application_id = TAPS
schema version = 1
schema source hash = pinned
```

The database file is set to mode `0600` where the host permits it.

## 3. Persistent object model

### 3.1 Append-only facts

The following histories reject update and delete:

- witness records;
- constitution versions;
- capability epochs;
- capability grants;
- capability revocations;
- garage objects;
- extracted features;
- synthetic fixtures;
- memory items;
- memory status events.

Mutable workflow state is limited to commit intents and kernel mode markers. This distinction is intentional:

```text
historical fact → append-only
workflow disposition → bounded mutable state
```

### 3.2 Capability semantics

Capability issue and its witness are one transaction. Revocation and its witness are one transaction. Global revocation increments an immutable epoch. A grant is authorized only when:

- the kernel is not in recovery;
- the grant exists;
- neither individual nor epoch revocation applies;
- it has not expired;
- capability and resource match the envelope.

### 3.3 Memory semantics

The admissible route remains:

```text
GarageObject
→ ExtractedFeature
→ SyntheticFixture
→ MemoryCandidate
→ PREPARED intent
→ final witness + immutable item + ACTIVE event + COMMITTED intent
```

Failure checkpoints cover:

```text
memory.after_prepare_commit
memory.finalize.after_witness
memory.finalize.after_item_insert
memory.finalize.after_status_update
```

The final three points execute inside one database transaction. An injected process-boundary exception rolls them all back.

### 3.4 Recovery semantics

A kernel session is unclean until clean shutdown commits both:

- the shutdown witness;
- the closed-session marker.

On startup, recovery evaluates:

- SQLite integrity and foreign keys;
- witness chain integrity;
- prior session cleanliness;
- checkpoint-restore marker;
- pending memory intents.

Outcomes:

```text
CLEAN
HOLD
FAIL_CLOSED
```

`HOLD` and `FAIL_CLOSED` set `AUTHORITY_DENIED_MEMORY_READ_ONLY`.

## 4. Evidence

M1 has four evidence layers:

1. Unit tests over component contracts.
2. Named synthetic fixtures with safe-scope declarations.
3. Persistence and SQLite schema self-checks.
4. Release evidence binding source, inputs, environment and results.

The evidence class remains `E2_SYNTHETIC_REFERENCE_EXECUTION`. Running on an owned node does not by itself make the result an independent verifier result.

## 5. Safety boundary

M1 contains no third-party target, real credential, live exploit payload, external propagation or autonomous retaliation. The only use of deception or fault injection is local, synthetic and bounded to transaction checkpoints.

## 6. Known limits

SQLite durability is conditional on the host honoring filesystem and storage flush semantics. Database triggers do not resist a privileged administrator who can alter schema or bytes. M1 detects several forms of tamper after the fact, but it does not provide a hardware root, remote immutable witness or Byzantine storage protocol.

Checkpoint restore proves byte integrity against a supplied hash. It does not prove provenance of the hash, continuity of `c`, absence of hidden provider state or authority legitimacy.

## 7. Exit criteria achieved

- persistent restart-safe capability revocation;
- append-only local witness and restart verification;
- atomic memory commit and durable rollback;
- fail-closed unclean boot;
- checkpoint restore gate;
- crash-point fixtures;
- clean-checkout reproducibility.

## 8. Next milestone

M2 should separate the current single transaction domain into hardened control-plane boundaries without losing atomic semantics. The likely scope is:

- external capability enforcement adapter on owned infrastructure;
- independently keyed witness root export;
- migration protocol and dual-version recovery;
- encrypted secret references without storing secret material;
- bounded multi-process contention and lease expiry;
- external owner-controlled emergency stop;
- crash/restore testing across filesystem and container boundaries.
