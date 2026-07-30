# M2 Operational Runbook

## Start a disposable owned-scope cluster

The reference cluster is intended for synthetic local validation only. It creates temporary keys, Unix sockets, SQLite stores and logs below a caller-selected root.

```python
from pathlib import Path
from tapsec.ipc import ServiceCluster

with ServiceCluster(Path('/tmp/tap-m2'), source_root=Path('.')) as cluster:
    print(cluster.health())
```

## Required startup order

```text
witness
→ state
→ authority
→ memory
```

Mutation services fail closed when witness is unavailable.

## Recovery inspection

Inspect service health and unresolved intents before accepting new mutation activity:

```text
state.list_intents
memory.list_intents
authority.list_intents
witness.verify
```

Do not delete hold rows. Resolve them through owner-only methods so the disposition itself is retained.

## Key handling

The reference launcher generates ephemeral Ed25519 keys. Never package generated `.key`, `.db`, `.sock`, `-wal` or `-shm` files. The scope checker fails if these artefacts appear in the repository.

Production-oriented work must replace same-account files with separate OS identities and hardware- or service-backed custody.

## Release checks

```bash
PYTHONPATH=src python tools/run_m2.py --phase a
PYTHONPATH=src python tools/run_m2.py --phase b
PYTHONPATH=src python tools/run_m2.py --phase finalize
```

A successful TLC-attempt command may still report `BLOCKED_MISSING_TOOL_BINARY`; this means the gate was honestly evaluated, not that TLC passed.
