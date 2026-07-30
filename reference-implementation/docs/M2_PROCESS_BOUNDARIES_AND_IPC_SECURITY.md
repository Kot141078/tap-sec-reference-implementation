# M2 Process Boundaries and IPC Security

## Objective

M2 removes the assumption that all trusted functions share one in-process object graph. Four services receive separate process identity, socket, database, replay state and response-signing key.

## Services

| Service | Primary fact | Writable store |
|---|---|---|
| Witness | ordered signed evidence | `witness.db` |
| State | composite `CState` and transition intents | `state.db` |
| Authority | grants, revocations, emergency restrictions | `authority.db` |
| Memory | staged admission and active immune items | `memory.db` |

No service receives a general TCP listener. The local supervisor launches fixed Python module entry points; `shell=True` is forbidden by the scope checker.

## Authentication

### Requests

Each client identity has its own Ed25519 private key. The receiving service stores only the corresponding public key and role binding. The signature covers the canonical request body, including:

```text
protocol version
request ID
client ID
role
service
method
sequence
sent time
nonce
parameters
```

### Responses

Each service has a distinct response-signing private key. Clients hold only the service public key. A response binds the exact request hash and request ID.

This replaced an earlier symmetric-HMAC prototype. That prototype allowed a client possessing the shared key to forge a service response to itself. M2 treats that as a security defect, not as an acceptable implementation detail.

### Replay behavior

```text
new sequence + new request ID → evaluate
exact signed retry → return immutable cached response
stale sequence + new request → reject
same request ID + altered body → reject
```

## Key-custody boundary

Private files are created with mode `0600`; private directories use `0700`. Public keys are separate files. However, all reference processes run under one OS account in the present harness. File modes protect against accidental broad access, not a malicious peer process or privileged host operator.

Consequently:

```text
process isolation = demonstrated
same-account key isolation = not demonstrated
hardware custody = not demonstrated
A3/A4 independence = not demonstrated
```

## Socket path safety

A service will remove only a stale Unix socket. It refuses to replace:

- a regular file;
- a symlink-like non-socket path;
- an active service socket;
- a path whose stale status cannot be established.

## Evidence

Primary fixtures: `FX-106`–`FX-111`, `FX-123`–`FX-127`.
