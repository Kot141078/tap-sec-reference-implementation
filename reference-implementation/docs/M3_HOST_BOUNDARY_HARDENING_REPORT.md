# M3 Host-Boundary Hardening Report

## 1. Purpose

M2 authenticated processes but still placed them under one OS account. A code-execution defect in one trusted service could therefore attempt to read another service's file-protected key or database. M3 moves the reference boundary from process identity to distinct Linux UID/GID identity and adds host policy enforcement.

## 2. Topology

```text
runtime/root client
     │
     ├── state UID 33003 ─────┐
     ├── authority UID 33004 ─┼── witness UID 33002 ─── anchor UID 33001
     └── memory UID 33005 ────┘
```

All trusted service transport is AF_UNIX. The anchor bus and witness bus use narrow supplementary groups only for socket reachability. Private keys and databases remain owned by their service's primary UID/GID.

## 3. Enforced controls

- distinct numeric UID/GID identities;
- UID/GID-aware client policy;
- `SO_PEERCRED` verification at accept time;
- Ed25519 request, response, witness and anchor signatures;
- `no_new_privs`;
- zero service capabilities;
- dumpability disabled;
- seccomp denylist;
- restrictive key/store/socket modes;
- source tree read-only to services;
- RLIMIT controls;
- static systemd confinement profiles;
- host rollback anchor;
- fault-injection matrix.

## 4. Witnessed and anchored commit

```text
local PREPARED intent
→ witness append request
→ witness signature
→ host-anchor append
→ anchor signature verification
→ witness returns ANCHORED receipt
→ local version/hash/guard re-check
→ local COMMIT
```

There is no claim of atomicity across three SQLite stores. Uncertain intermediate outcomes are represented and reconciled; they are not silently interpreted as success.

## 5. Fault model tested

M3 fixtures exercise:

- wrong peer UID with a cryptographically valid stolen client key;
- cross-service key read;
- cross-service database write;
- Internet socket creation;
- exec after service confinement;
- anchor outage;
- witness rollback behind anchor;
- service kill and restart;
- IPC partition;
- source-tree write;
- process-environment inspection;
- anchor database tamper;
- stale or unsupported assurance claims.

## 6. Assurance result

M3 provides E2 laboratory evidence that distinct-UID boundaries and the host-anchor protocol work on the tested owned Linux environment. It does not convert the host into an independent organizational or hardware root.

```text
same host anchor
≠ external witness

distinct UID
≠ distinct kernel failure domain

file-protected key
≠ TPM/HSM custody

static systemd verification
≠ activated systemd enforcement
```
