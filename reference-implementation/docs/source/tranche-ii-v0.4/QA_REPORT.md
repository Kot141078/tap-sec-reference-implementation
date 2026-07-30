# QA Report — Tranche II v0.4

## Result

```text
STRUCTURAL / REFERENCE QA: PASS
NORMATIVE READINESS: NOT_PASSED
PROJECT STATUS: PRE-NORMATIVE / NOT PRODUCTION READY
TLC: BLOCKED_MISSING_TOOL_BINARY
NODE CALIBRATION: NODE_CALIBRATED_PARTIAL
```

## Counts

| Object | Count |
|---|---:|
| Threat cards | 80 |
| P0 / P1 | 60 / 20 |
| Assurance properties | 30 |
| Hard invariants | 33 |
| Fixtures | 88 |
| Controls | 33 |
| Trusted-kernel components | 9 |
| Implementation-map rows | 80 |

## Blocked normative gates

- `GATE-NR-A3A4-EXTERNAL-AUDIT`
- `GATE-NR-ANCHOR`
- `GATE-NR-CALIBRATION-DIRECT-ENERGY`
- `GATE-NR-HUMAN-REVIEW`
- `GATE-NR-TLC`

## Evidence limits

- Reference checks are synthetic or partial owned-node evidence.
- Direct energy remains unknown when no calibrated Joule sensor is exposed.
- Machine-readable independence declarations are not external audits.
- Provider residual classification does not prove physical deletion.
- Release evidence binds bytes and environment description, not semantic truth.
- Manifest and release root remain untrusted until signed or externally anchored.
