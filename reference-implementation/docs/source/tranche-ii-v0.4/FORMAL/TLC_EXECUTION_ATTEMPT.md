# TLC Execution Attempt — Tranche II v0.4

```text
status: BLOCKED_MISSING_TOOL_BINARY
gate_passed: false
claim: TLC_NOT_EXECUTED_OR_GATE_NOT_PASSED
release pin: v1.7.4
expected SHA-1: bee4a54f3ee3d4afc347c3240ec2d9e93b075104
jar present: false
```

The pinned binary is absent from the isolated runtime. The package therefore records a blocked gate rather than a TLC PASS. Exact commands, source/config hashes and expected safe/unsafe outcomes are in `FORMAL/TLC_REPRODUCIBILITY.md`.

The bundled Python explorer remains a separate bounded E2 cross-check and does not satisfy the TLC gate.
