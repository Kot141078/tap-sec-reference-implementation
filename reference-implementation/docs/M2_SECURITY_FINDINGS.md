# M2 Security Findings

## M2-FINDING-01 — Symmetric response authentication was forgeable by the client

**Severity:** High  
**Disposition:** fixed before release

The initial IPC prototype used one HMAC key for both client request authentication and service response authentication. Any client holding that key could construct a response that verified under the same key. This defeated the intended claim that a mutation service could rely on an independently authenticated witness receipt.

### Correction

- requests are signed with client-specific Ed25519 private keys;
- services store client public keys and role bindings;
- responses are signed with service-specific Ed25519 private keys;
- clients hold only service public keys;
- witness records use a separate Ed25519 record key;
- `FX-125` proves that a client request key cannot forge a service response.

## M2-FINDING-02 — State hash alone was insufficient for optimistic concurrency

**Severity:** High  
**Disposition:** fixed before release

Two transitions can preserve the same serialized state while still representing distinct ordered events. Comparing only the state hash allowed a delayed intent to commit after another transition if both yielded the same state.

### Correction

State intents bind both:

```text
base_state_version
base_state_hash
```

`FX-122` confirms that one concurrent transition commits and the other enters `CONFLICT_HOLD`.

## M2-FINDING-03 — Process separation is not failure-domain independence

**Severity:** Architectural limitation  
**Disposition:** explicit gate remains open

Four processes under one OS account can be stopped and restarted independently, but they share kernel, administrator and filesystem authority. M2 therefore reports `PROCESS_ONLY_SAME_OS_ACCOUNT` and refuses A3/A4 claims. `FX-126` enforces this claim boundary.
