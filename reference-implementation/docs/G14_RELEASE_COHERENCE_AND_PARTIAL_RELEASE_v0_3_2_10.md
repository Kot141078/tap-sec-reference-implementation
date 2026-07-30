# G14 Release Coherence and Local Partial Release Closure — v0.3.2.10

## Purpose

This internal source revision performs no new entity or physical-infrastructure campaign. It validates the accepted direct evidence for G02/G03/G04/G08/G09/G10/G11/G12, executes the remaining same-host protocol fixtures, builds the exact 42-fixture aggregate, and assembles a public-safe local M4 v0.3.2 ZIP.

## Success boundary

```text
local PASS: G00 G01 G02 G03 G04 G08 G09 G10 G11 G12 G14
external BLOCKED: G05 G06 G07 G13
fixtures: 16 PASS + 24 PASS_FAIL_CLOSED + 2 BLOCKED_EXTERNAL + 0 FAIL
overall: M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS: true
M4_FULL_PASS: false
published: false
predecessor_changed: false
```

## Remaining fresh fixtures

- FX12: wrong-context sealed credential rejection using two disposable `swtpm` contexts. If the exact local toolchain is unavailable, G14 remains incomplete.
- FX16–FX21: same-host protocol and pin/idempotency/conflict/outage/lost-response fixtures. These do not close G05/G06.
- FX42: clean extraction and release coherence.

## Public boundary

The public ZIP may contain source, schemas, registries, tests, sanitized summaries and evidence hashes. It must not contain private keys, qcow2 images, raw host paths, raw private sister state, active credentials, or internal incident detail that expands operational capability.

## FX32 taxonomy

`M4-FX-32` is classified as `PASS_FAIL_CLOSED` because the direct live owner-freeze test succeeds by denying mutation-capable operations while preserving witness, inspection and owner recovery. The final release aggregate preserves that direct evidence classification rather than the earlier synthetic `PASS` label.
