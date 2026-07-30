# TAP-SEC Reference Implementation — M4 v0.3.2

> **Release status:** `M4_PARTIAL_PASS_WITH_BLOCKED_GATES`  
> **M4 local-host boundary:** `PASS`  
> **M4 full pass:** `false`  
> **Published:** `false`  
> **Normative:** `false`  
> **Production-ready:** `false`

This public-safe local release closes G00/G01/G02/G03/G04/G08/G09/G10/G11/G12/G14. G05/G06/G07/G13 remain blocked by absent physical/external evidence. It contains no private keys, qcow2 images, raw private sister state, or external attack tooling.

## Evidence summary

- 42 fixtures exactly once: 16 PASS, 24 PASS_FAIL_CLOSED, 2 BLOCKED_EXTERNAL, 0 FAIL.
- `evidence/public/` contains public projections and hash-bound fixture references only.
- Full internal validator commands, streams and host paths remain outside this public package.

## Historical source-candidate revisions

## v0.3.2.13 G14 public-evidence projection and host-path disclosure repair

The internal accepted-evidence validator remains exact and audit-complete. A new allow-list projection exports only gate IDs, capsule hashes, validator source hashes, semantic PASS summaries, direct-evidence hashes and claim boundaries. Commands, stdout/stderr, PIDs and absolute workspace paths remain internal. The public release builder refuses the raw validation file, the public-safety scanner performs structural generated-JSON checks, and the final release validator requires the public projection.

FX12, static fixtures, same-host protocol fixtures and the 42-row aggregate are protected and unchanged. The next owner-authorized run must revalidate the accepted v0.3.2.12 G14 evidence and complete preliminary/final clean-extraction closure. No VM boot, physical campaign, publication, promotion or predecessor change is authorized.

## v0.3.2.12 G14 FX12 transient-object capacity and runner fail-fast repair

The v0.3.2.11 owner run proved that the loopback-TCP transport and both software-TPM contexts were healthy, but context A failed at `tpm2_load` with TPM code `0x902` (`out of memory for object contexts`).  Direct TCTI access had no resource manager and the active fixture did not explicitly release transient primary objects between separate tpm2-tools processes.

This revision persists each disposable primary parent, explicitly flushes transient object slots, records handle inventories before and after load, requires exact same-context unseal, accepts the wrong-context branch only for typed TPM code `0x1DF`, and short-circuits the package runner immediately after any FX12 non-PASS.

Actual dual-swtpm execution on Liya remains required.  This source candidate claims no FX12, G14, local-boundary or public-release PASS.

## v0.3.2.11 G14 FX12 TCP-TCTI and evidence-semantics repair

The v0.3.2.10 owner run correctly stopped at M4-FX-12. Every TPM command in both software-TPM contexts returned nonzero, so no same-context seal/load/unseal round trip was established. The old fixture then treated the wrong-context nonzero result as a meaningful denial even though it could have been the same transport/toolchain failure.

This revision:

- uses two independent loopback-TCP `swtpm` contexts;
- configures tpm2-tools through `swtpm:host=127.0.0.1,port=<port>`;
- requires startup, capability and primary-key health in each context;
- requires a successful same-context create/load/unseal round trip;
- accepts wrong-context denial only when it is classified as a TPM object/parent integrity rejection, not a TCTI transport failure;
- records bounded, redacted diagnostics and tool hashes;
- keeps the physical TPM/HSM claim false;
- leaves the public target at `TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2`.

Source tests do not close FX12. The actual dual-swtpm fixture must execute on the authorized Liya host before G14 or a public-safe local release can pass.

## v0.3.2.10 G14 release-coherence candidate

No M4 runtime, formal, systemd or remote-witness implementation file is changed in this revision. Changes are limited to release tooling, schemas, registries, tests, documentation and active candidate metadata. G05/G06/G07/G13 remain external evidence gates.

## v0.3.2.9 G10/G11 live freeze, re-entry and memory-gate repair

The accepted v0.3.2.8 owner run closed G09 with direct durable-lease topology
evidence and intentionally stopped for review. This source candidate moves to
the next local gates without treating that run as a predecessor.

G10 now uses an Ed25519 owner-signed, fsynced, hash-chained freeze service, a
monotonic `freeze_epoch`, explicit capability envelopes for each re-entry
stage, persistence across service restart and guest reboot, no automatic thaw,
and automatic rollback after a failed observation window. A separate bounded
mutation adapter performs only synthetic, locally observable effects after live
authorization.

G11 now uses a live SO_PEERCRED-bound memory gate. Direct garage writes,
quorumless commits, foreign-lineage access and external targeting are rejected
and witnessed. Only hash-bound abstract defensive features may enter a
candidate queue; no raw payload is imported or executed.

A successful campaign stops after G10/G11 for owner review. G14, public release,
promotion and predecessor change are not authorized by this source revision.
Full details are in
`docs/G10_G11_LIVE_FREEZE_REENTRY_MEMORY_GATE_v0_3_2_9.md`.

## v0.3.2.8 G09 durable lease and real continuity-topology repair

The v0.3.2.7 owner run closed G08 with signed guest checkpoints, exact
QEMU/QMP bindings, one-time proof consumption, `pidfd_send_signal(SIGKILL)`,
restart recovery and direct rollback actions.  It intentionally stopped before
G09.

The prior G09 surface used an in-memory lease model and classification JSON.
The repaired profile adds a signed, durable owner lease registry; a fsynced
hash-chained event log; guest-signed identity proofs bound to exact QEMU
instances; and direct multi-VM branches for reboot, split brain, fork, replay,
guest wall-clock rollback and service-only availability with missing evidence.
The guest system clock must be observed directly; the runtime CLI provides no
wall-clock override.

A successful campaign stops after G09 for owner review.  It does not create a
public release, change the authoritative predecessor or claim physical
TPM/HSM/witness independence.  Full details are in
`docs/G09_DURABLE_LEASE_AND_REAL_CONTINUITY_TOPOLOGY_v0_3_2_8.md`.


## v0.3.2.7 G08 direct pidfd/QMP crash-recovery repair

The v0.3.2.6 owner run completed fresh G12, G03 and G04, then stopped at
G08 because no action-bound host controller proof existed.  Its guest runtime
had already written all coordinator phases before any interruption, and the
FX25 `REMOTE_APPENDED` label referenced the hash of the preceding
`LOCAL_WITNESSED` record.  A later optional JSON could not establish that the
whole VM was killed at the claimed durable phase.

The repaired protocol is two-sided:

```text
host challenge bound to exact QEMU PID/start ticks/QMP/overlay
→ guest durable checkpoint at PREPARED or REMOTE_APPENDED
→ signed proof + copied journal
→ host revalidation + one-time proof consumption
→ pidfd SIGKILL of that exact QEMU process
→ restart same fixture overlay
→ recovery and exact-retry validation
```

The host controller performs no PID discovery and has no `os.kill` fallback.
The guest runtime admits G08 only through the package-local direct evidence
validator.  Static rollback rows and synthetic checkpoint matrices are no
longer accepted.  Full details are in
`docs/G08_PIDFD_QMP_DIRECT_CRASH_RECOVERY_REPAIR_v0_3_2_7.md`.

Source tests and development pidfd/QMP checks do not close G08.  A fresh Katy
campaign is required.

## v0.3.2.6 G04 delegated-subgroup single-writer repair

The v0.3.2.5 owner run completed source preflight, fresh TLC, VM boot, the
guest identity transition and all 252 direct G03 rows.  It stopped before any
G04 workload because the root-owned runtime campaign created a child cgroup
and attempted to write `memory.max` itself.  That process did not own the
subtree delegated to `katy-supervisor.service`.

The repair follows a strict ownership split:

```text
systemd owns the service-unit cgroup attributes
katy-supervisor.service owns only descendants of its delegated unit root
runtime campaign owns no cgroup files and uses a root-only AF_UNIX client
```

`DelegateSubgroup=supervisor` keeps the supervisor process in a leaf while the
service creates an empty sibling `jobs/` subtree.  The service enables only
`cpu`, `memory` and `pids`, launches only fixed synthetic profiles, migrates
each blocked worker before releasing it, records direct kernel counters, and
cleans all descendants.  Arbitrary command, path, argv and environment fields
are rejected.

Static validation and development tests do not close G04.  A fresh Katy run is
required.

## v0.3.2.5 host-neutral source-preflight repair

The v0.3.2.4 owner run stopped before G12 because two unit tests tried to execute
`setpriv --clear-groups` as the unprivileged Liya host user.  The kernel rejected
`setgroups(2)` with `EPERM`, so the actor helper never ran.  This was a source-test
environment coupling defect, not G03 runtime evidence.

The source tests now exercise actor serialization, redaction, and fail-closed
operation semantics in-process.  The production `setpriv --clear-groups` command
remains mandatory and is proved by a new typed preflight inside the Katy guest,
after fresh G12 PASS and before any G03 target or actor batch.

## v0.3.2.4 G03 runtime-harness repair

The prior owner run completed the four-model checksum-pinned TLC suite, then
appeared to hang in G03.  Evidence shows the campaign had progressed to the
69th serial `runuser` edge after about 199 seconds inside a QEMU/TCG guest.
The old harness required 252 PAM-backed process launches and emitted no durable
per-actor progress.  That observation is insufficient to prove a kernel/DAC
hang.

The repaired active harness now uses:

```text
7 fixed UID/GID identities (35000..35006)
7 persistent target processes
7 persistent SO_PEERCRED servers
7 setpriv actor batches (36 operations each)
252 direct rows total
process-group-owned timeouts
durable g03_progress.jsonl heartbeats
exact-PID cleanup and fail-fast gate sequencing
```

`runuser` is absent from the active v0.3.2 harness.  Actor output reports only
allow/deny, errno, UID/GID and peer credentials; file or `/proc` contents are
never emitted.  A local development execution completed all 252 rows with zero
mismatches in 7.5 seconds, but that is not Katy evidence and does not close G03.

## M4 surfaces

```text
src/tapsec/m4/                 typed boot/key/TPM/remote/attestation logic
deploy/systemd/                named identities, slices and fail-closed units
deploy/remote-witness/         distinct-node deployment templates
formal/M4_ExternalAnchoredCommit.tla
registry/m4_*.yaml             topology, gates, claims and fixtures
schemas/*m4*.json              strict run and fixture evidence contracts
tools/run_m4.py                evidence-aware M4 orchestrator
```

The following M3 documentation is retained as the cumulative implementation
base.

M0 established typed contracts and deterministic guards. M1 made authority, witness, memory admission, emergency restrictions and recovery durable across ordinary crashes. M2 separated mutation-sensitive functions into authenticated service processes. M3 assigns the services distinct Linux identities and adds host-enforced boundaries:

```text
anchor service     UID/GID 33001
witness service    UID/GID 33002
state service      UID/GID 33003
authority service  UID/GID 33004
memory service     UID/GID 33005
```

## Core M3 result

A critical trusted mutation now requires all of the following:

```text
correct client signature
+ role/method authorization
+ SO_PEERCRED UID/GID match
+ service confinement active
+ witness receipt
+ signed host-anchor receipt
+ local version/hash re-check
→ commit
```

If the anchor is unavailable, the witness database is rolled back, the peer UID is wrong, the IPC service dies, or the request outcome is uncertain, the mutation remains absent or enters an explicit hold. Restart does not silently re-admit authority, memory, or continuity.

## Enforced host controls

The executable M3 laboratory profile includes:

- five distinct numeric Linux UID/GID identities;
- separate writable databases, private-key directories, configs, sequence state and sockets;
- Unix `SO_PEERCRED` validation in addition to Ed25519 request signatures;
- `no_new_privs`;
- empty capability bounding, ambient and inheritable sets at launch;
- zero effective capabilities in service health evidence;
- dumpability disabled;
- a libseccomp denylist blocking Internet/netlink sockets, exec, ptrace, mount, namespace and selected kernel-management syscalls;
- AF_UNIX-only trusted transport;
- RLIMIT envelopes;
- root-owned source tree that service UIDs cannot modify;
- same-host signed append-only rollback anchor;
- statically checked systemd confinement profiles;
- kill/restart, IPC-partition, rollback and tamper fault injection.

## Host rollback anchor

M3 adds a fifth service, `anchor`, with its own UID, key and database. The witness service must bind every critical witness root to that anchor before state, authority or memory commits may complete.

The anchor detects a witness database restored behind the latest anchored root. It is useful against ordinary service compromise and accidental/local store rollback across DAC boundaries. It is **not** an external A3/A4 witness because the same kernel, root administrator, storage, power and physical host remain shared.

## Explicit claim boundary

M3 does **not** claim:

```text
hostile kernel or root-administrator resistance
TPM/HSM-backed key custody
A3 or A4 witness independence
Landlock enforcement in this environment
cgroup v2 delegated service enforcement in this environment
runtime activation of the supplied systemd units
actual TLC execution without the pinned external JAR
direct Joule measurement without a physical sensor
independent human or organizational audit
normative compliance
production readiness
```

Presence of a TPM device path, cgroup filesystem, Landlock ABI, or systemd binary is not treated as proof that the corresponding policy was enforced.

## Safe scope

```yaml
scope:
  owned_systems_only: true
  synthetic_fixtures: true
  real_credentials: false
  live_payloads: false
  third_party_targeting: false
  external_propagation: false
  autonomous_retaliation: false
  purpose: defense_detection_containment_recovery
```

## Run

M3 integration fixtures require an owned Linux laboratory and root permission because the launcher creates files owned by distinct numeric service UIDs and drops privileges with `setpriv`.

```bash
python -m pip install -e '.[test]' --no-build-isolation
PYTHONPATH=src python tools/run_m3.py --phase a1
PYTHONPATH=src python tools/run_m3.py --phase a2
PYTHONPATH=src python tools/run_m3.py --phase a3
PYTHONPATH=src python tools/run_m3.py --phase b1
PYTHONPATH=src python tools/run_m3.py --phase b2
PYTHONPATH=src python tools/run_m3.py --phase finalize
```

Or:

```bash
make m3
```

The release run regenerates current evidence. A stored `PASS` file does not satisfy the release gate if checker sources, inputs or environment binding have changed.

## Main artefacts

```text
src/tapsec/host/cluster.py
src/tapsec/host/security.py
src/tapsec/services/anchor.py
src/tapsec/services/witness_gate.py
deploy/systemd/tapsec-*.service
fixtures/m3/safe/FX-128.yaml ... FX-152.yaml
formal/M3_HostAnchoredCommit.tla
registry/m3_host_boundary_profile.yaml
registry/m3_service_topology.yaml
evidence/M3_RUN_REPORT.json
evidence/RELEASE_EVIDENCE.json
```

See:

- `docs/M3_HOST_BOUNDARY_HARDENING_REPORT.md`
- `docs/M3_OS_IDENTITY_AND_KEY_CUSTODY.md`
- `docs/M3_HOST_ROLLBACK_ANCHOR_PROTOCOL.md`
- `docs/M3_OPERATIONAL_RUNBOOK.md`
- `docs/M3_SECURITY_FINDINGS.md`
