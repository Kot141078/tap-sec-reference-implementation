# G04 delegated-subgroup single-writer repair — v0.3.2.6

## Failure adjudication

The owner run `katy_m4_g03_host_neutral_guest_identity_resume_20260727_123428`
completed source preflight, fresh G12, G02 and the 252-row G03 matrix.  It then
failed while the root-owned runtime campaign tried to create and configure
`v032-runtime/memory-oom` below the systemd service cgroup.  The write to
`memory.max` returned `EACCES`.

This does not show that cgroup v2 failed to enforce a limit.  The workload was
never started.  It shows that the wrong process attempted to own the delegated
subtree.

## Repaired ownership model

```text
systemd PID 1
└── katy-supervisor.service          # systemd-owned unit root
    ├── supervisor/                  # main service process (DelegateSubgroup)
    └── jobs/                        # supervisor-owned empty inner node
        ├── memory-oom/              # fixed synthetic workload
        ├── cpu-throttle/            # fixed synthetic workload
        └── pids-denial/             # fixed synthetic workload
```

`katy-supervisor.service` is the only writer below the delegated unit root.  The
runtime campaign connects to a root-only AF_UNIX socket and never writes to
`/sys/fs/cgroup`.

The service accepts only typed `status` and `run_g04` requests.  It rejects
command, argv, path, environment and shell fields.  Workers are built-in Python
profiles gated on a pipe so the supervisor moves each exact PID into its child
cgroup before workload execution.

## Direct acceptance evidence

A Katy G04 PASS requires all of the following in one fresh run:

- current supervisor process is in the `supervisor` subgroup;
- delegated unit root has no processes;
- `cpu`, `memory` and `pids` are enabled at the delegated root and `jobs/`;
- `memory.max=32MiB` produces a positive `oom_kill` delta;
- `cpu.max=10000 100000` produces a positive `nr_throttled` delta;
- `pids.max=8` produces a positive `pids.events:max` delta;
- unit-root attribute write, parent-slice escape and harmless foreign-process
  migration are denied;
- `katy-supervisor.service` stays active with `NRestarts=0`;
- no worker or child cgroup survives cleanup.

Static tests and development checks do not close G04.  The direct guest run is
mandatory.
