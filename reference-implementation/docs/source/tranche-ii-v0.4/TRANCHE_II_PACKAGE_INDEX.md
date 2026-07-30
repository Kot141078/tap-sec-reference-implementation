---
title: "Temporal AI Presence — Tranche II v0.4 Package Index"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# Tranche II v0.4 — Evidence Hardening and Normative Readiness

## Назначение

v0.4 закрывает переход от пре-нормативной архитектуры к проверяемому кандидату: выделяет minimum trust kernel, связывает все 80 threats с implementation profiles, выполняет partial owned-node calibration, фиксирует Zone 0 emergency policy, типизирует provider residual state и связывает current checker evidence с релизом.

## Новые документы

| Файл | Назначение |
|---|---|
| `20_MINIMUM_TRUST_KERNEL_AND_IMPLEMENTATION_MAPPING.md` | минимальный TCB и implementation map |
| `21_NODE_CALIBRATION_AND_TRANSFER_GOVERNANCE.md` | node calibration, transfer gate и roadmap |
| `22_ZONE0_EMERGENCY_AND_PROVIDER_RESIDUAL_STATE.md` | emergency policy и residual-state protocol |
| `23_RELEASE_EVIDENCE_BINDING_AND_FORMAL_EXECUTION.md` | release evidence, reviewer dependency и TLC gate |
| `24_EXTERNAL_REVIEW_R3_DEEPSEEK_ADJUDICATION.md` | adjudication R3 |

## Машинные дополнения

- 9 trusted-kernel components;
- control dependency graph;
- complete threat implementation map YAML/CSV;
- 9 новых hard invariants (`HARD-25`–`HARD-33`);
- 10 новых fixtures (`FX-79`–`FX-88`);
- calibration classes and roadmap;
- Zone 0 emergency policies;
- provider residual-state protocol;
- reviewer dependency and release-evidence schemas;
- normative-readiness gate registry.

## Статус

```text
PRE-NORMATIVE: YES
NOT PRODUCTION READY: YES
TLC SOURCE/CONFIG PRESENT: YES
TLC CURRENT EXECUTION: CONDITIONAL / SEE QA
HUMAN EXPERT REVIEW GATE: NOT YET PASSED
SIGNED OR EXTERNALLY ANCHORED RELEASE ROOT: NO
```

Safety scope remains owned systems, synthetic fixtures, no real credentials, no third-party targeting, no external propagation and no autonomous retaliation.
