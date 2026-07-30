# M1 Durability and Crash-Recovery Report

## 1. Status

```text
release: TAP_SEC_REFERENCE_IMPLEMENTATION_M1_v0_1
status: NON_NORMATIVE_REFERENCE_M1
production claim: false
normative claim: false
source tranche: CUMULATIVE_METABOLIC_DEFENSE_TRANCHE_II_v0_4
source implementation: TAP_SEC_REFERENCE_IMPLEMENTATION_M0_v0_1
```

M1 is the first durable implementation milestone. Its purpose is narrow: trusted-kernel facts must survive ordinary process failure without turning interrupted work into authority, memory, continuity, or trust.

## 2. Implemented claim

M1 supports the following bounded claim:

> On an owned node, under ordinary process-crash and restart conditions, a single SQLite/WAL transaction domain can preserve capability revocation, append-only witness ordering, staged memory admission, constitutional versioning, emergency restrictions, and recovery state without exposing a partially committed trusted mutation.

This is `E2_SYNTHETIC_REFERENCE_EXECUTION` evidence. It is not evidence against a malicious OS or privileged raw-storage attacker.

## 3. Persistent transaction domain

The database is opened with:

```text
foreign_keys = ON
journal_mode = WAL
synchronous = FULL
secure_delete = ON
trusted_schema = OFF
application_id = TAPS
user_version = 1
schema SHA-256 pinned in schema_meta
```

Where the host permits it, the main database file is set to mode `0600`.

Every trusted multi-row mutation uses `BEGIN IMMEDIATE` and a dedicated connection. On exception, the whole transaction rolls back.

## 4. Persistent facts

### 4.1 Constitutional root

Each constitution version stores:

- ordered version number;
- canonical JSON document;
- document hash;
- prior version hash;
- owner approval reference;
- witness reference;
- creation time.

A constitutional amendment and its witness are inserted in one transaction. Runtime-requested amendment is rejected.

### 4.2 Capabilities

Capability grants are immutable records with:

- subject and task;
- bounded capability/resource sets;
- budget;
- issue and expiry times;
- authority-context reference;
- witness reference;
- global epoch at issue;
- grant hash.

Revocation exists in two forms:

1. an append-only individual revocation record;
2. an append-only global epoch advancement invalidating every older handle.

Authorization is re-evaluated from durable state on every call. A cached grant object cannot override a later revocation.

### 4.3 Emergency restrictions

The following reduction-only actions are durable:

```text
revoke
freeze
isolate
read_only
stop
controlled_shutdown
```

They are recorded as append-only `APPLY` events with witness linkage. Current active restrictions are derived from the latest event for each restriction ID. A `LIFT` event requires a non-empty owner approval reference and is denied while crash recovery remains unresolved.

One-shot `snapshot` and `external_alarm` events are witnessed as `EXECUTE` and do not become active restrictions.

### 4.4 Memory admission

Memory admission uses a durable two-phase protocol.

#### Prepare transaction

```text
validate typed MemoryCandidate
validate features and owned-system synthetic fixtures
append memory_commit_prepared witness
insert PREPARED intent
commit
```

#### Final transaction

```text
reload PREPARED / RECOVERY_HOLD intent
append memory_candidate_admitted witness
insert immutable memory item
insert ACTIVE memory event
change intent to COMMITTED
commit atomically
```

A crash after prepare leaves no active memory. A crash anywhere inside finalization rolls back the final witness, item, event, and status update together.

### 4.5 Witness

Witness records are append-only under database triggers and form a single sequence/hash chain across process sessions. Restart verification checks:

- contiguous sequence numbers;
- prior-record linkage;
- payload hash;
- complete record hash;
- non-regressing wall clock.

A detected failure blocks further append.

### 4.6 Sessions and recovery

Every boot opens a durable session with `clean_shutdown=0`. A clean close appends a shutdown witness and marks the session closed in the same transaction.

If the previous session is unclean, a restored checkpoint is detected, a witness gap exists, or a prepared memory operation remains unresolved, startup enters:

```text
AUTHORITY_DENIED_MEMORY_READ_ONLY
```

Recovery acknowledgement requires an owner-controlled reference and disposition of all pending memory intents. It does not silently remove persistent emergency restrictions.

### 4.7 Checkpoints

Checkpoint creation uses SQLite backup and SHA-256 verification. Restore removes stale `-wal`/`-shm` sidecars before replacing the main database and always opens recovery with continuity unresolved.

## 5. Fault injection

Named crash checkpoints are deterministic and synthetic. Examples:

```text
capability.revoke.after_witness
constitution.after_witness
memory.after_prepare_commit
memory.finalize.after_witness
memory.finalize.after_item_insert
memory.finalize.after_status_update
emergency.apply.after_witness
emergency.apply.after_epoch
emergency.apply.after_insert
emergency.lift.after_witness
```

The fault injector raises before the transaction commits, allowing tests to assert the absence of orphan rows and orphan witness records.

## 6. Executed evidence

```text
M0 safe fixtures:           18 / 18 PASS
M0 unsafe expectations:      3 / 3 rejected
M1 persistence fixtures:    16 / 16 PASS
Python tests:               54 / 54 PASS
Reference-check groups:     17 / 17 PASS
Schema validation:          20 / 20 PASS
Registry validation:        PASS
Release-evidence binding:   PASS
```

The M1 registry contains:

```text
threats:          80
controls:         41
hard invariants:  44
fixtures:        105
trusted kernel:    9 components
```

## 7. Engineering defects found during M1

### 7.1 Emergency state was initially process-local

The first M1 aggregate still used the M0 in-memory emergency plane. That meant `freeze`, `read_only`, and `isolate` could disappear after restart even though capability revocation was durable.

Resolution:

- append-only emergency event store;
- restart-derived active restrictions;
- capability authorization consults active restrictions;
- owner-witnessed lift;
- recovery acknowledgement does not clear restrictions.

### 7.2 Stale SQLite sidecars on restore

Replacing a destination main database while old `-wal` or `-shm` files remain can create an ambiguous or unsafe restore boundary.

Resolution:

- stale destination sidecars are removed before atomic main-file replacement;
- restored state still enters recovery;
- continuity remains inadmissible until separate review.

### 7.3 Missing physical energy sensor

The energy probe found no admissible direct Joule source in the current environment. The result remains:

```text
ENERGY_UNAVAILABLE
incremental_energy_j: null
```

No CPU-time or TDP proxy is represented as measured energy.

## 8. Explicit limitations

M1 does not provide:

- Byzantine or malicious-host storage protection;
- remote witness independence;
- hardware-root attestation;
- anti-rollback monotonic hardware counters;
- multi-node consensus;
- provider-side erasure proof;
- fully persistent metabolic/release/time components;
- actual TLC execution without the pinned external tool;
- production certification.

## 9. Next engineering boundary

The next milestone should not expand the threat catalogue. It should harden service boundaries and evidence independence:

```text
separate-process capability and memory brokers
external append-only witness adapter
hardware or external monotonic anchor
persistent multidimensional CState
cross-process authorization protocol
schema migration ceremony
field energy adapter
actual TLC execution
```
