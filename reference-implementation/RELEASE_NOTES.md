# M4 v0.3.2 local partial release

- Closes the local-host boundary through direct G03/G04/G08/G09/G10/G11 evidence and checksum-pinned G12.
- Produces an exact 42-fixture aggregate with only FX14 and FX38 blocked externally.
- Publishes only an allow-listed accepted-evidence projection; raw commands, streams and host paths remain internal.
- Keeps G05/G06/G07/G13 explicitly blocked; no physical or full-pass claim.
- Adds public-safety, evidence-binding, schema and clean-extraction release checks.
- Does not publish, promote, sign, timestamp, or change the authoritative predecessor.

# v0.3.2.14 internal release-self-test context repair

- Distinguishes unexecuted source-candidate metadata from truthful final-release metadata.
- Requires the final G14 release validator to run source-surface validation in release mode.
- Adds post-finalization self-test regression coverage.
- Does not change runtime gates, accepted evidence, fixture outcomes, or external blocked gates.

# Internal source-candidate revision v0.3.2.13 — not a public release

- Separates full internal accepted-evidence validation from an allow-listed public projection.
- Removes exact commands, stdout/stderr, PIDs and absolute host paths from public evidence.
- Forbids the raw internal validation filename in `evidence/public/`.
- Adds structural generated-public JSON scanning and workspace-path detection.
- Requires the final release validator to verify the public projection and source revision.
- Preserves FX12, static/protocol fixture and aggregate implementation byte-for-byte.
- Makes no G14, publication, promotion, predecessor-change or physical-gate claim before owner-authorized execution.

# Internal source-candidate revision v0.3.2.12 — not a public release

- Reclassifies TPM `0x902` as transient-object capacity exhaustion, not an object-integrity rejection.
- Persists each disposable software-TPM primary parent and explicitly flushes transient objects before load.
- Records transient and persistent handle inventories around the same-context round trip.
- Requires exact same-context unseal and typed wrong-parent TPM code `0x1DF`.
- Adds `tpm2_evictcontrol` and `tpm2_flushcontext` to the pinned local toolchain surface.
- Short-circuits the protocol runner immediately after any FX12 non-PASS; FX16–FX21 are not executed after failure.
- Preserves the physical G07 block and makes no G14, local-boundary or public-release claim.

# Internal source-candidate revision v0.3.2.11 — not a public release

- Adjudicates the v0.3.2.10 FX12 result as a local fixture/TCTI integration failure, not a wrong-context TPM proof.
- Replaces the active Unix-path swtpm TCTI string with two independent loopback-TCP contexts.
- Requires positive same-context TPM round trip and healthy context B before evaluating wrong-context rejection.
- Distinguishes TPM object-integrity rejection from TCTI transport, loader, command-timeout and toolchain failures.
- Adds bounded redacted diagnostics, exact command labels, tool hashes, cleanup proof and a strict FX12 validator.
- Preserves the external G07 physical TPM/HSM block and makes no G14, local-boundary or public-release claim.

# Internal source-candidate revision v0.3.2.10 — not a public release

- Adds evidence-capsule admission and protected-runtime-surface checks.
- Adds direct dual-swtpm wrong-context and same-host remote-protocol fixtures.
- Adds exact 42-fixture aggregate and local-partial gate semantics.
- Adds deterministic public-safe release assembly, public-safety scan and clean-extraction validation.
- Makes no G14 PASS, publication, promotion, predecessor change or physical-gate claim.

# Source-candidate revision v0.3.2.9

- Accepts the direct G09 durable-lease topology closure as audit evidence only.
- Adds an Ed25519 owner-signed, fsynced, hash-chained live freeze service.
- Adds a bounded live mutation adapter with filesystem and loopback-only effects.
- Adds restart and guest-reboot freeze persistence, no-auto-thaw and staged re-entry evidence.
- Adds automatic fail-closed rollback to a safer stage after a failed observation.
- Adds a live SO_PEERCRED-bound memory gate for direct garage-write rejection.
- Adds candidate-only antibody export, no-quorum rejection, synthetic foreign-lineage denial and external-target denial.
- Adds a strict idempotent direct G10/G11 validator and source/runtime admission tests.
- Keeps public target `TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2`; this internal revision is not a release.

# Source-candidate revision v0.3.2.8

- Adds a signed and hashed durable owner launch-lease registry.
- Adds guest-signed identity proofs bound to exact QEMU/QMP/overlay challenges.
- Replaces model-only G09 admission with direct reboot, split-brain, fork, replay, guest-clock rollback and service-only uncertainty evidence.
- Adds a strict G09 direct validator and 8 new targeted tests.
- Keeps public target `TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2`; this internal revision is not a release.
- Does not claim physical TPM/HSM custody, physical remote-witness independence, full M4 closure or predecessor promotion.

# Internal candidate notes — M4 v0.3.2 repair v0.3.2.3


This file accompanies an unexecuted internal source candidate. It is not a public release note and does not claim G12 PASS.

M4 cumulatively adds boot/DMI/disk continuity binding, key-provider and vTPM
claim separation, an authenticated idempotent remote-witness protocol, strict
M4 schemas and registries, named systemd/cgroup deployment surfaces, 42 M4
fixture definitions, and a safe/unsafe TLC model. Physical TPM/HSM custody,
second-physical-node witness independence, and direct Joule telemetry remain
evidence-gated and must be reported `BLOCKED` when absent.

The M3 notes below are retained as historical implementation evidence.

M3 is the distinct-UID host-boundary milestone of the TAP-SEC reference implementation.

## Added

- fifth trusted process: host rollback anchor;
- five distinct numeric Linux UID/GID service identities;
- `SO_PEERCRED` UID/GID binding in addition to Ed25519 client signatures;
- separate DAC custody for keys, databases, configs, sequence files and sockets;
- `no_new_privs`, zero capability sets and dumpability reduction;
- libseccomp denylist with AF_UNIX-only service transport;
- RLIMIT envelopes;
- root-owned source tree that services cannot mutate;
- host-local signed append-only rollback anchor;
- witness rollback detection relative to latest anchor;
- five systemd confinement profiles;
- host feature probe with explicit availability/enforcement/claim separation;
- 25 executable M3 fixtures (`FX-128`–`FX-152`);
- M3 TLA+ host-anchored-commit model and bounded safe/unsafe explorer;
- 9 M3 controls and 14 M3 hard invariants;
- explicit `DISTINCT_UID_SAME_KERNEL_ADMIN` claim boundary.

## Security corrections during implementation

1. Added OS peer-credential binding because possession of a stolen valid client key did not prove the caller's service identity.
2. Added a separate host-anchor chain because an internally valid old witness database cannot reveal whole-store rollback by itself.
3. Converted invalid anchor signatures from raw startup crash into an explicit degraded fail-closed state.
4. Separated mechanism presence from actual enforcement for Landlock, cgroups, systemd and TPM.
5. Bounded fixture cluster churn to avoid build-sandbox process-launch instability.

## Expected release counts

```text
Schemas:                    27
Threat cards:               80
Controls:                   59
Hard invariants:            75
Registered fixtures:       152
M0 safe fixtures:       18/18
M0 unsafe cases:          3/3 rejected
M1 fixtures:            16/16
M2 fixtures:            22/22
M3 fixtures:            25/25
```

Python core tests: **57/57 PASS**. Current release-check groups: **25/25 PASS**. See `QA_REPORT.json` and `evidence/M3_RUN_REPORT.json` for the exact bound execution.

## Open gates

```text
actual TLC execution:               BLOCKED_MISSING_TOOL_BINARY
direct Joule measurement:           ENERGY_UNAVAILABLE
systemd runtime activation:         NOT EXECUTED IN BUILD CONTAINER
Landlock enforcement:               NOT ENFORCED
cgroup delegated service controls:  NOT ENFORCED
TPM/HSM key custody:                OPEN
A3/A4 external witness audit:       OPEN
independent human review:           OPEN
owner signature/timestamp:          OPEN
```

## Explicitly not claimed

- hostile-root or hostile-kernel resistance;
- A3/A4 witness independence;
- TPM/HSM key custody;
- activated systemd confinement from static unit verification;
- production readiness;
- normative compliance.

## Unreleased formal-harness repair v0.3.2.1

- repaired active FX13 TLA+ layout without rewriting the embedded historical source copy;
- added explicit M2/M3 terminal hold actions while retaining deadlock checking;
- removed the unsupported v1.7.4 `-dumpTrace` invocation;
- restored the M4 external-anchored model as the primary G12 model;
- added typed formal-run failure classification and regression tests.

## Internal repair revision v0.3.2.6 — not a public release

- adjudicates `G04_CGROUP_MEMORY_MAX_PERMISSION_DENIED` as a cgroup ownership
  and orchestration defect before workload execution;
- makes `katy-supervisor.service` the single writer for its delegated subtree;
- uses `Delegate=cpu memory pids` and `DelegateSubgroup=supervisor`;
- adds a root-only, SO_PEERCRED-authenticated AF_UNIX control surface;
- rejects arbitrary commands, paths, argv and environment values;
- launches only built-in memory, CPU and pids synthetic profiles behind a
  pre-migration start gate;
- changes the runtime campaign into a read/evidence client with no direct
  cgroupfs writes;
- adds typed G04 static/source validation and acceptance tests;
- makes no Katy G04 PASS, local-boundary PASS or public-release claim.

## Internal repair revision v0.3.2.7 — not a public release

- accepts the fresh G12, G03 and G04 results of the v0.3.2.6 owner run as audit
  evidence only;
- rejects the old G08 optional-controller JSON as insufficient causal proof;
- fixes the FX25 phase/hash mismatch by deriving checkpoint proof from the
  actual terminal durable coordinator record;
- adds a signed guest checkpoint bound to a fresh host challenge and exact QEMU
  identity;
- adds QMP `query-name` / `query-status` binding and exact overlay/cmdline/start
  ticks validation;
- atomically consumes each checkpoint proof once before opening a pidfd;
- uses `signal.pidfd_send_signal(SIGKILL)` with no `os.kill` fallback;
- writes typed fsynced controller ledger records before and after the signal;
- requires a fresh QEMU start context and changed guest boot id on recovery;
- requires exactly-zero FX24 effects and exactly-one FX25 effect across retry;
- replaces declarative FX26–FX28 rows with direct rollback evidence contracts;
- removes all G08 result synthesis from the guest runtime aggregator;
- makes no Katy G08 PASS, local-boundary PASS or public-release claim.
