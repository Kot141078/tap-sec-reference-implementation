# M1 Storage and Transaction Model

## 1. Design objective

The M1 store prevents an ordinary process crash from leaving a trusted operation in a state that is half witnessed, half authorized, or half admitted into active memory.

The core rule is:

```text
one trusted logical mutation
→ one SQLite transaction domain
→ all required rows and witness facts commit
   or none commit
```

## 2. Trust boundary

The store assumes:

- the Python process and imported SQLite implementation execute as intended during a committed transaction;
- the filesystem implements the requested local durability semantics;
- the host is owned and used only for synthetic validation;
- the database path is not concurrently replaced by a privileged adversary.

The store does not assume that ordinary runtime cognition is trusted.

It does **not** defend against:

- malicious kernel or hypervisor;
- firmware compromise;
- raw block-device rewriting;
- whole-disk rollback;
- stolen owner keys;
- compromised backup infrastructure.

## 3. Table classes

### 3.1 Append-only / immutable facts

```text
witness_records
constitution_versions
capability_epochs
capability_grants
capability_revocations
emergency_events
garage_objects
extracted_features
synthetic_fixtures
memory_items
memory_item_events
```

Update/delete triggers reject normal SQL mutation.

### 3.2 Explicit lifecycle rows

```text
memory_commit_intents
```

Allowed status transitions:

```text
PREPARED → COMMITTED
PREPARED → RECOVERY_HOLD
PREPARED → ABORTED
RECOVERY_HOLD → COMMITTED
RECOVERY_HOLD → ABORTED
```

No path exists from `ABORTED` to active memory.

### 3.3 Mutable control state

```text
kernel_state
kernel_sessions
```

These rows represent current mode/session lifecycle and are not historical authority by themselves. Material transitions are separately witnessed.

### 3.4 Recovery artefact registries

```text
recovery_reports
checkpoints
```

They retain report/checkpoint metadata and hashes. Their presence does not prove continuity, erasure, or external immutability.

## 4. Transaction boundaries

### 4.1 Constitution amendment

```text
BEGIN IMMEDIATE
  append witness
  insert next immutable constitution version
COMMIT
```

Failure after the witness insert but before version insert rolls back both.

### 4.2 Capability issue

```text
BEGIN IMMEDIATE
  re-check recovery and emergency state
  validate authority envelope
  append grant witness
  insert immutable grant
COMMIT
```

### 4.3 Individual revocation

```text
BEGIN IMMEDIATE
  load current grant
  append revocation witness
  insert append-only revocation
COMMIT
```

### 4.4 Global revocation / emergency revoke

```text
BEGIN IMMEDIATE
  calculate next global epoch
  append witness
  insert new epoch
  optionally insert emergency APPLY event
COMMIT
```

Old grants never regain validity when an emergency restriction is later lifted.

### 4.5 Emergency restriction

```text
BEGIN IMMEDIATE
  append emergency witness
  optionally advance capability epoch
  insert append-only APPLY/EXECUTE event
  set restrictive kernel mode when applicable
COMMIT
```

A lift is a new append-only event. No existing emergency row is edited.

### 4.6 Memory prepare

```text
BEGIN IMMEDIATE
  validate candidate and references
  append PREPARED witness
  insert PREPARED intent
COMMIT
```

### 4.7 Memory finalize

```text
BEGIN IMMEDIATE
  reload intent under write serialization
  append final admission witness
  insert immutable memory item
  insert ACTIVE event
  mark intent COMMITTED
COMMIT
```

### 4.8 Recovery hold / abort

Each disposition appends its own witness and changes only the intent lifecycle row in one transaction.

### 4.9 Clean shutdown

```text
BEGIN IMMEDIATE
  append clean-shutdown witness
  mark current session clean with ending witness root
COMMIT
```

## 5. Concurrency

Each write operation uses a separate SQLite connection and `BEGIN IMMEDIATE`. This serializes writers before they calculate sequence numbers, capability epochs, or final memory dispositions.

The witness sequencer also uses a process-local re-entrant lock for threads sharing one instance. The database transaction remains the cross-instance serialization boundary on one database.

M1 does not claim correct multi-host concurrent access to a shared database file.

## 6. Idempotency

Memory admission accepts an explicit idempotency key. Reuse with the same candidate returns the existing intent/item. Reuse with a different candidate hash raises `IdempotencyConflict`.

Garage objects and synthetic fixtures bind stable IDs to content hashes. A reused ID with different content is rejected.

## 7. Integrity checks

On open and during recovery, M1 checks:

```text
SQLite integrity_check
foreign_key_check
required append-only triggers
application_id
user_version
pinned schema SHA-256
witness sequence/hash chain
memory item/intent/event atomicity
constitution hash lineage
capability grant hashes
emergency event hashes
```

A structural store mismatch prevents trusted open. A witness mismatch blocks append and opens fail-closed recovery.

## 8. Checkpoint boundary

Checkpoint creation uses the SQLite backup API rather than copying a live WAL database directly. The destination is fsynced and atomically replaced.

Restore verifies the checkpoint hash and removes old destination sidecars before installation. It then marks the store as restored and recovery-required. This is a technical restore, not a continuity judgment.

## 9. Evidence ceiling

The strongest justified claim is:

```text
local ordinary-crash atomicity and restart persistence
```

The following remain outside the evidence ceiling:

```text
external immutability
organizational independence
hardware anti-rollback
physical deletion
remote-provider state
hostile-admin resistance
production availability
```
