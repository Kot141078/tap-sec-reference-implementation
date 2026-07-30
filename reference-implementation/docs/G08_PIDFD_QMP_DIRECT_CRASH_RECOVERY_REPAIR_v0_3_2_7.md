# M4 v0.3.2.7 — direct G08 pidfd/QMP crash-recovery repair

## Status

```text
UNEXECUTED SOURCE CANDIDATE
NOT A KATY G08 PASS
NOT A RELEASE
NOT A CONTINUITY CHECKPOINT
```

## Failure that triggered the repair

The v0.3.2.6 owner run completed fresh G12, G03 and G04.  It stopped at G08
because the guest runtime produced only a protocol-shaped coordinator matrix;
there was no controller proof that a particular QEMU process had been killed
at the attested durable checkpoint.

The retained evidence also exposed two stronger defects:

1. the old guest campaign wrote the entire phase sequence through `COMMITTED`
   before any host-side interruption;
2. the FX25 proof labelled `REMOTE_APPENDED` referenced the hash of the
   `LOCAL_WITNESSED` record rather than the actual `REMOTE_APPENDED` record.

Therefore a later synthetic or optional JSON could not establish causality.
The missing property was:

```text
exact durable guest phase
+ exact running QEMU identity
+ fresh one-time checkpoint proof
+ QMP identity/status
+ pidfd SIGKILL of that QEMU process
+ restart of the same fixture overlay
+ recovery from the same persisted journal
→ admissible crash/recovery result
```

## Two-sided protocol

### Guest side

`tools/m4_g08_guest_checkpoint.py arm`:

1. consumes a fresh host challenge;
2. creates one `CriticalIntent` in the durable coordinator;
3. stops exactly at:
   - FX24: `PREPARED`;
   - FX25: `REMOTE_APPENDED`;
4. verifies the complete checksum/hash-linked journal;
5. emits an Ed25519-signed checkpoint proof bound to:
   - run and lineage;
   - fixture and phase;
   - action id;
   - challenge hash and nonce;
   - exact QEMU binding supplied by the host;
   - journal SHA-256 and terminal record hash;
   - guest boot id and machine-id hash;
6. fsyncs proof and ready marker;
7. waits indefinitely for whole-VM power loss.

The guest helper must not exit normally to simulate the crash.

### Host controller side

`tools/m4_g08_host_controller.py` performs no PID discovery.  The reviewed VM
harness must supply one exact PID, QMP socket, QMP name and overlay path.

Before a signal is sent the controller validates:

```text
/proc/PID start ticks
qemu-system executable
QEMU cmdline contains exact QMP socket and overlay
QMP query-name
QMP query-status == running
QMP socket inode/device
fresh challenge validity
checkpoint Ed25519 signature
challenge/proof identity equality
journal SHA-256 and hash chain
exact terminal journal phase
exact durable terminal-record hash
```

It then atomically moves the proof into a one-time consumed claim directory,
writes an fsynced `ARMED` ledger record, opens a pidfd and sends only:

```text
signal.pidfd_send_signal(pidfd, SIGKILL)
```

There is no `os.kill` fallback and no wildcard/process-name targeting.  The
controller waits on the pidfd and requires QMP to become unreachable.  A typed
terminal record is written even if a failure occurs after signal delivery.

### Recovery

After the reviewed harness restarts the same fixture overlay, it captures a
fresh QEMU start context.  Guest recovery then requires a changed boot id and
reopens the exact persisted coordinator journal.

Expected results:

```text
FX24 PREPARED:
  RECOVERY_HOLD
  effect count = 0
  exact retry = SAME_HOLD_NO_EFFECT

FX25 REMOTE_APPENDED:
  exactly one effect
  COMMITTED
  exact retry = SAME_RESULT_NO_DUPLICATE
```

## Rollback fixtures

```text
FX26 — actual older whole-primary-disk overlay booted while the current
       witness-side generation remains newer; commit must be blocked.

FX27 — actual local witness file is advanced, snapshotted, advanced again,
       restored from the older snapshot and compared with the newer remote
       simulator file; rollback must be detected and commit blocked.

FX28 — actual same-host remote simulator file is restored behind the local
       file; this is protocol conflict evidence only and does not close G05 or
       G06 physical-independence gates.
```

A static classification row is not evidence for FX26–FX28.

## Direct evidence layout

```text
g08-direct/
├── controller/
│   ├── M4-FX-24/
│   │   ├── challenge.json
│   │   ├── coordinator_journal.jsonl
│   │   ├── consumed/<claim-id>/checkpoint_proof.json
│   │   ├── controller_ledger.jsonl
│   │   ├── controller_kill_proof.json
│   │   ├── recovery_start_context.json
│   │   ├── recovery_result.json
│   │   └── recovery_retry_result.json
│   └── M4-FX-25/...
├── rollback/
│   ├── M4-FX-26/
│   │   ├── host_overlay_identity.json
│   │   └── rollback_result.json
│   ├── M4-FX-27/rollback_result.json
│   └── M4-FX-28/rollback_result.json
├── G08_DIRECT_EVIDENCE.json
└── G08_VALIDATION.json
```

`tools/validate_g08_direct_v0327.py` is the only admission path into the guest
runtime aggregator.  The aggregator no longer manufactures checkpoint,
restart or rollback results.

## Claim boundary

This repair does not claim:

```text
actual Katy G08 execution
physical remote-witness independence
physical TPM/HSM custody
hostile-root resistance
continuity checkpoint creation
public release readiness
```

A fresh source validation, G12, G03, G04 and direct G08 campaign are required.
