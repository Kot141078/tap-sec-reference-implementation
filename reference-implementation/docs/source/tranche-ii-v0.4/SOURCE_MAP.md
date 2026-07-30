---
title: "Source-to-Document and Review-to-Patch Map"
version: "0.3"
status: "DRAFT"
---

# Source-to-Document and Review-to-Patch Map

| Документ | Основные внутренние источники | External/review input | Новые или изменённые конструкции |
|---|---|---|---|
| `10_TEMPORAL_AI_PRESENCE_CANONICAL_MODEL.md` | CMD-00, 01, 02, 05, 06, 07; IDEAS-01 | DeepSeek R1/R2 | L4 Gateway, composite state, STANDBY, Multi-ANCHOR, shadow branch, graded witness independence, MC/RDU binding |
| `11_SECURITY_OBJECTIVES_AND_ASSURANCE_PROPERTIES.md` | CMD-01–09; IDEAS-01 | R1 findings 01/04/05; R2 findings 02/03/05/06/10 | six profiles, nine conflict rules, 24 hard invariants and coverage requirements |
| `12_RESEARCH_EVIDENCE_AND_EPISTEMIC_STATUS.md` | CMD-03, 05, 08, 09; IDEAS-01 | R1 finding 03; R2 findings 08/10 | E0–E8, review ceiling, sealed submission limits and disclosure classification |
| `13_EXTENDED_THREAT_ATLAS.md` | complete internal corpus | R1 finding 06; R2 finding 10 | Metabolic Silence and Review Disclosure Contamination compositions |
| `14_STRUCTURED_ADVERSARIAL_REVIEW_AND_INTEGRATION_PROTOCOL.md` | document 12 | R1 finding 03; R2 findings 08/10 | atomic findings, blind commitment, reveal, classification and manual disclosure review |
| `15_EXTERNAL_REVIEW_R1_DEEPSEEK_ADJUDICATION.md` | R1 source and v0.1/v0.2 corpus | `SRC-REVIEW-DS-R1` | complete Round 1 source check and adjudication |
| `16_FORMALIZATION_PILOT_FX13_FAMILIAR_REPLAY.md` | FX-13, AP-01/02/04/21 | R1 finding 07; R2 finding 07 | TLA+ model, Python explorer, exact TLC blocked-state |
| `17_METABOLIC_CALIBRATION_AND_REALITY_DEBT_PROTOCOL.md` | documents 10/11, MC proposal | R2 findings 01/02 | numeric lab profile, sensitivity stability, RDU, profile caps and fixtures 71/72 |
| `18_WITNESS_INDEPENDENCE_MULTI_ANCHOR_AND_SHADOW_TERMINATION.md` | documents 10/11/14 | R2 findings 04/05/06 | A3/A4 checker, conflict semantics, residual-state lifecycle and fixtures 73–75 |
| `19_EXTERNAL_REVIEW_R2_DEEPSEEK_ADJUDICATION.md` | R2 source and v0.2 corpus | `SRC-REVIEW-DS-R2` | complete Round 2 source check, decisions and residual risks |

## Review sources

```text
SRC-REVIEW-DS-R1
file: REVIEW_SOURCE/DEEPSEEK_REVIEW_R1.md
sha256: cf8b95c18a32f6e52f1bb0c2156458ebe4495529d0e05a0d09ed368d005ce84c
evidence class: E1

SRC-REVIEW-DS-R2
file: REVIEW_SOURCE/DEEPSEEK_REVIEW_R2.md
sha256: 4d8791ce336b07ff77a24329cd3a921f7198cbd9583211fcd71f66ea988a9db9
evidence class: E1, correlated with R1
```

## Rule of non-silent revision

1. Prior packages remain recoverable.
2. Original review sources are retained and hashed.
3. Every source finding receives an explicit decision.
4. Patch, fixture and residual-risk references are recorded.
5. Modified/rejected/deferred proposals remain visible in dissent or adjudication.
6. No model review directly amends Zone 0 or creates authority.
7. Review agreement does not raise evidence class without demonstrated independence.

## v0.4 source additions

| ID | Source | Use | Evidence ceiling |
|---|---|---|---|
| `SRC-REVIEW-DS-R3` | `REVIEW_SOURCE/DEEPSEEK_REVIEW_R3.md` (`9164261594ab98a22b59e806f2cece51b7e3a5ae70709f3b2930201cf8461d26`) | operational/evidence-gap discovery | E1, correlated with R1/R2 |
| `EXT-TLAPLUS-174` | official TLA+ v1.7.4 release metadata | TLC version/checksum pin | external tool metadata only |
