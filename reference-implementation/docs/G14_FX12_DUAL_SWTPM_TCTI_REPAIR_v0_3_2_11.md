# G14 FX12 dual-swtpm TCTI and evidence-semantics repair — v0.3.2.11

## Status

```text
UNEXECUTED REPAIR CANDIDATE
FX12 PASS CLAIM: false
G14 PASS CLAIM: false
PUBLIC RELEASE CREATED: false
```

## Observed failure

The v0.3.2.10 owner run started two software-TPM contexts, but every tpm2-tools command in each context returned nonzero. In context A, startup, create-primary, create, load and unseal all failed. In context B, startup, create-primary and the attempted wrong-context load also failed.

Therefore:

```text
same-context success: not established
wrong-context object binding: not established
```

A nonzero return code from the wrong-context command is not admissible when the positive control and the independent context health checks also fail.

## Root cause addressed

The active runner used a Unix-path TCTI string while the package-local tpm2-tss swtpm TCTI had not demonstrated that transport. The repair uses loopback TCP for both the swtpm server and control channel and configures tools with:

```text
swtpm:host=127.0.0.1,port=<server-port>
```

No public network or third-party target is used.

## Acceptance sequence

Context A:

```text
startup
→ getcap
→ createprimary
→ create sealed object
→ load object
→ unseal exact synthetic secret
```

Context B:

```text
startup
→ getcap
→ createprimary
→ attempt to load A object under B parent
→ TPM object/parent integrity rejection
```

PASS requires all positive commands to return zero, exact same-context plaintext equality, a nonzero wrong-context load classified as `TPM_OBJECT_REJECTED`, and complete process cleanup.

## Claim boundary

This fixture proves only a software-TPM wrong-context protocol property. It does not prove physical TPM/HSM custody, non-exportability, hostile-root resistance or external failure-domain independence. M4-G07 remains `BLOCKED_EXTERNAL`.
