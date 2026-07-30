# G03 runtime harness repair — v0.3.2.4

## Status

```text
SOURCE REPAIR CANDIDATE
NOT A KATY G03 PASS
NOT A RELEASE
```

## Adjudication of the previous run

The previous run completed M4-G12 and booted a fresh Katy overlay.  G03 was
stopped after approximately 199 seconds while the active child was:

```text
actor=memory
operation=private_key_read
target=garage
child elapsed in the captured snapshot=2 seconds
```

That snapshot does **not** establish that one DAC read blocked for 199 seconds.
The old harness launched 252 operations serially through `runuser`; the observed
edge was operation 69 of the first 98-row key/DB phase.  Under a two-vCPU
QEMU/TCG guest, PAM/process startup churn and the lack of progress output can
look like a hang.

## Defects repaired

1. `runuser`/PAM was invoked once per matrix operation.
2. `subprocess.run(timeout=...)` did not own a full descendant process group.
3. The wrapper PID was not a reliable target PID for `/proc` identity evidence.
4. No durable progress record existed until the whole gate finished.
5. Peer-socket parent ownership was implicit.
6. The guest runtime orchestrator did not stop immediately on the first local
   non-PASS result.

## New execution design

```text
root orchestrator
├── 7 fixed service identities: UID/GID 35000..35006
├── 7 direct setpriv sleeper targets
├── 7 direct setpriv SO_PEERCRED servers
└── 7 direct setpriv actor batches
    └── 36 operations per actor
```

The 36 operations per actor are:

```text
7 key reads
7 database appends
14 /proc reads
7 Unix peercred connections
1 source/config mutation attempt
```

Total:

```text
98 DAC key/DB rows
98 /proc rows
49 SO_PEERCRED rows
7 source mutation rows
252 rows
```

## Timeout and evidence semantics

Each actor batch has an explicit timeout.  The batch is launched in a new
process session; timeout cleanup sends TERM and then KILL to that exact process
group.  A timeout produces typed `INCOMPLETE` evidence and cannot silently
continue.

After every actor, the harness fsyncs a progress row:

```text
g03/g03_progress.jsonl
```

The actor helper never prints file bytes, environment contents, database
contents or `/proc` contents.

## Development validation boundary

A direct Linux development run of the repaired harness produced:

```text
rows: 252
mismatches: 0
duration: 7.5 seconds
```

This validates the harness implementation only.  It is not evidence that Katy
G03 passed; the owner-authorized Katy VM campaign must execute it again.
