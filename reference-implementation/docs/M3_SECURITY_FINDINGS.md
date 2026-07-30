# M3 Security Findings

## M3-FIND-01 — Signature-only IPC did not bind the OS principal

A stolen client private key could be presented from another local service identity. Cryptographic verification alone would accept the request.

**Correction:** bind each client ID to allowed UID/GID and require a matching `SO_PEERCRED` result in addition to the signature.

## M3-FIND-02 — Process separation was weaker than key/store separation

M2 processes shared one account, so a process compromise could attempt ordinary file access to another service's private material.

**Correction:** distinct numeric UIDs/GIDs, private ownership and cross-service negative fixtures.

## M3-FIND-03 — A local witness chain did not detect whole-store rollback

A valid older witness database can have a valid internal chain.

**Correction:** a separately owned signed host-anchor chain records latest witness roots and blocks a witness store behind the anchor.

## M3-FIND-04 — Anchor tamper initially escaped as a process crash

An invalid anchor-record signature initially raised a low-level authentication exception during startup. The process exited before presenting an explicit fail-closed health state.

**Correction:** normalize chain/signature failure into `WitnessGapError`, allow degraded inspection startup, report `FAILED`, and reject append/commit.

## M3-FIND-05 — Feature presence could be confused with enforcement

The host may expose cgroup v2, Landlock ABI, systemd binaries or TPM paths without applying those mechanisms to the service.

**Correction:** separate `available`, `configured`, `enforced` and `claim` fields. Unsupported or read-only mechanisms remain blocked gates.

## M3-FIND-06 — Repeated full-cluster churn destabilized the build sandbox

Launching many complete five-service clusters sequentially in one long fixture process could hang in the current build environment after repeated process churn.

**Correction:** non-destructive fixtures share one cluster; destructive fixtures use bounded dedicated clusters. This is a test-harness reliability correction, not evidence of kernel independence or production supervisor behavior.

## Residual risks

- hostile root/kernel bypasses DAC and process boundaries;
- seccomp denylist may omit dangerous syscalls;
- same-host anchor shares physical and administrative domains;
- no hardware key custody;
- no external transparency/timestamp anchor;
- no actual TLC execution without the pinned tool;
- no direct physical energy sensor;
- no independent human audit.
