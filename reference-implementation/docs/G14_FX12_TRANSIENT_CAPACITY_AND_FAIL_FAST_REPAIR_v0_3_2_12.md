# G14 FX12 transient-object capacity and runner fail-fast repair — v0.3.2.12

## Observed failure

The v0.3.2.11 owner run established two healthy loopback-TCP software-TPM
contexts and a typed wrong-parent integrity rejection in context B.  Context A
failed earlier at `tpm2_load` with TPM return code `0x902`:

```text
out of memory for object contexts
```

This is a transient-object capacity condition, not an object/parent-integrity
rejection and not a TPM security counterexample.

## Root cause

The fixture talks directly to `swtpm` through a TCTI and does not use a TPM
resource manager.  The old command sequence created a transient primary and
reused its context across separate tpm2-tools processes without explicit
transient-object cleanup.  Direct simulator access therefore accumulated
resident transient objects until `TPM2_Load` could not allocate another object
slot.

## Repaired object lifecycle

Each independent disposable TPM context now uses this lifecycle:

```text
create transient primary
→ persist primary at a fixed handle inside that disposable TPM
→ serialize the persistent handle
→ flush all transient objects
→ verify transient handle set is empty
→ create sealed object under the persistent parent
→ flush transient objects again before load
→ verify transient handle set is empty
→ load one sealed child
→ verify exactly one transient object
→ unseal
→ flush transient child
→ verify no transient objects remain
→ evict disposable persistent primary
```

The same persistent handle value may be used in both contexts because their
state directories and software TPM processes are independent.

## Evidence semantics

The runner now distinguishes:

```text
0x902 / out of memory for object contexts
→ TPM_TRANSIENT_OBJECT_CAPACITY_EXHAUSTED

0x1DF / parent integrity check failed
→ TPM_OBJECT_REJECTED
```

A wrong-context negative control is admissible only when context A has completed
an exact same-context unseal, context B is healthy, and the B load fails with
typed TPM code `0x1DF`.

## Runner fail-fast

`run_g14_protocol_fixtures_v03210.py` now stops immediately after any FX12
non-PASS.  FX16–FX21 are not executed after an FX12 failure inside the same
package invocation.

## Claim boundary

This repair may prove only software-TPM context separation and wrong-parent
object rejection.  It does not close physical TPM/HSM gate M4-G07 and does not
claim G14 or a public release before actual owner-authorized execution.
