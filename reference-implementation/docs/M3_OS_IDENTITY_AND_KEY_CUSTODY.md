# M3 OS Identity and Key Custody

## Identity model

M3 uses fixed numeric identities rather than requiring `/etc/passwd` entries. The privileged laboratory launcher creates the directories, assigns ownership, writes service/client keys, then launches each service with `setpriv` and drops all capability sets.

| Service | UID | Primary GID | Supplementary bus GIDs |
|---|---:|---:|---|
| anchor | 33001 | 33001 | 33100 |
| witness | 33002 | 33002 | 33100, 33101 |
| state | 33003 | 33003 | 33101 |
| authority | 33004 | 33004 | 33101 |
| memory | 33005 | 33005 | 33101 |

## Key classes

```text
client request private key
service response private key
witness record private key
anchor record private key
```

These are separate asymmetric keys. A client request key cannot manufacture a service response, witness record or anchor receipt.

## Peer credential binding

A valid signature proves possession of a key. It does not prove that the process presenting it is the OS identity to which the key was issued. The M3 server therefore binds each client ID to allowed UID/GID values and verifies the kernel-provided Unix peer credentials for the connected socket.

A copied runtime key used from another service UID is rejected even when its Ed25519 signature is mathematically valid.

## Custody boundary

M3 custody is DAC-based:

```text
private key: service UID, mode 0600
service DB:  service UID, mode 0600
private dir: service UID, mode 0700
source code: root-owned, read-only to services
```

This blocks ordinary cross-service access after code execution inside one unprivileged service. It does not block host root, kernel compromise, raw disk access, boot-time substitution or firmware compromise.

## Hardware custody gate

`GATE-NR-HARDWARE-KEY-CUSTODY` remains open. TPM device presence is only a probe result. A future milestone must implement key generation/use through a real TPM/HSM interface, define recovery and rotation, and retain independent attestation evidence before making a hardware-custody claim.
