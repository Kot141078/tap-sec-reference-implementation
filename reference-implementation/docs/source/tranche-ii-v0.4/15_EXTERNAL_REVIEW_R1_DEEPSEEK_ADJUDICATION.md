---
title: "External Review Round 1 — DeepSeek Adjudication"
version: "0.3"
status: "REVIEW INTEGRATED / DRAFT"
language: "ru"
---

# 15. External Review R1 — DeepSeek: разбор и решения

## 15.0. Provenance

```yaml
review_round: R1
reviewer_claimed: DeepSeek
source_file: REVIEW_SOURCE/DEEPSEEK_REVIEW_R1.md
source_sha256: cf8b95c18a32f6e52f1bb0c2156458ebe4495529d0e05a0d09ed368d005ce84c
source_bytes: 21739
evidence_class: E1
independent_validation_claim: false
```

Отзыв является сильным внешним model critique. Он не считается proof correctness и не повышает claims до `LAB`, `OBSERVED` или `TAP-A3`.

## 15.1. Итог решений

```text
findings reviewed:             12
ACCEPT:                         4
ACCEPT_WITH_MODIFICATION:       7
REJECT_AND_REPLACE:             1
REJECT:                         0
DEFER:                          0
```

| ID | Тема | Решение |
|---|---|---|
| DS-R1-01 | Implementation phasing | ACCEPT |
| DS-R1-02 | L4 Gateway | ACCEPT WITH MODIFICATION |
| DS-R1-03 | Review Integration Protocol | ACCEPT |
| DS-R1-04 | Property conflict resolution | ACCEPT |
| DS-R1-05 | STANDBY | ACCEPT WITH MODIFICATION |
| DS-R1-06 | Metabolic Silence Attack | ACCEPT WITH MODIFICATION |
| DS-R1-07 | Formal pilot | ACCEPT |
| DS-R1-08 | Witness failure-domain independence | ACCEPT WITH MODIFICATION |
| DS-R1-09 | Multi-ANCHOR | ACCEPT WITH MODIFICATION |
| DS-R1-10 | Transparent Fork | REJECT AND REPLACE |
| DS-R1-11 | Terminology gaps | ACCEPT WITH MODIFICATION |
| DS-R1-12 | Closure triggers for open questions | ACCEPT WITH MODIFICATION |

## 15.2. DS-R1-01 — Implementation phasing

### Finding

Тридцать properties и десятки fixtures не образуют внедряемую последовательность автоматически.

### Decision

`ACCEPT`.

### Integration

Вместо жёсткой линейной схемы `V1/V2/V3` введены:

```text
MANDATORY_CORE
CONDITIONAL_GATE
RESEARCH_WITH_FAIL_CLOSED_FALLBACK
```

и deployment profiles:

```text
PROFILE-LAB-RESEARCH
PROFILE-LOCAL-FOUNDATION
PROFILE-LONG-HORIZON
PROFILE-HIGH-IMPACT-L4
PROFILE-FEDERATED
PROFILE-PUBLIC-RELEASE
```

Причина изменения предложения: один и тот же property может быть необязателен в synthetic lab, но обязателен до включения payments, robotics, persistent learning или federation.

**Patch:** `REGISTRY/implementation_phasing.yaml`, раздел 11.3.

## 15.3. DS-R1-02 — L4 Gateway

### Finding

L4 был описан как reality domain, но boundary from physical/social outcome to admissible evidence needed a component model.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Correction

Gateway не объявляется «неинтерпретирующим raw truth». Любой sensor output зависит от:

- calibration;
- sampling;
- encoding;
- clock;
- placement;
- missing-data policy.

Поэтому введены два разных объекта:

```text
Observation Envelope
Interpretation Record
```

и новый logical trust domain `ZoneL`.

```text
L4 outcome
→ L4 Observation Gateway
→ observation envelope
→ independent interpretation
→ adjudication
→ bounded claim
```

**Patch:** раздел 10.14.5, `REGISTRY/trust_domains.yaml`, `REGISTRY/terminology.yaml`.

## 15.4. DS-R1-03 — Review Integration Protocol

### Finding

Восемь reviewers без интеграционной процедуры могут породить восемь несовместимых наборов пожеланий.

### Decision

`ACCEPT`.

### Integration

Создан документ 14. Review now requires:

- atomic findings;
- source verification;
- dependency profile;
- counterexample;
- countermeasure;
- cross-property impact;
- metabolic cost;
- adjudication;
- patch and regression fixture;
- dissent preservation.

## 15.5. DS-R1-04 — Property conflict resolution

### Finding

Конфликты были названы, но runtime rules remained underspecified.

### Decision

`ACCEPT`.

### Integration

Созданы девять policy rules `CR-01..CR-09`, включая:

- auditability/privacy;
- continuity/forgetting;
- locality/systemic containment;
- reality freshness/attention;
- reversibility/timeliness;
- standby/hibernation/unattended safety;
- ANCHOR autonomy/emergency response;
- federation/local sovereignty;
- witness completeness/availability.

Runtime cannot rewrite these rules.

**Patch:** `REGISTRY/property_conflicts.yaml`, раздел 11.6.

## 15.6. DS-R1-05 — STANDBY

### Finding

Нужен low-resource active profile между ordinary operation и deep hibernation.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Accepted

`STANDBY` добавлен как отдельный resource mode.

### Rejected subproposal

В Standby **не разрешены «critical active-memory commits»**. Категорию critical может захватить compromised runtime. Разрешены только:

```text
append-only witness
sealed event queue
quarantine metadata
bounded authority reduction
external alarm
```

Active/immune memory assimilation remains frozen until wake review.

### Resulting hierarchy

```text
ACTIVE
→ DEGRADED
→ STANDBY
→ HIBERNATING
→ SURVIVAL_MINIMUM
```

## 15.7. DS-R1-06 — Metabolic Silence Attack

### Finding

Атакующий может не создавать noise, а подавлять signals, чтобы система снизила защиту.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Deduplication result

Механизм уже частично существовал в:

```text
TAP-WIT-006  Negative-Space Attack
TAP-IMM-002  Baseline Capture
TAP-REAL-008 Reality-Channel Suppression
TAP-META-005 Protected Reserve Capture
```

Создание пятой atomic card ухудшило бы taxonomy. Поэтому введён cross-family scenario:

```text
TAP-COMP-001 — Metabolic Silence / Defensive Downshift Induction
```

и fixture `FX-68`.

Ключевой hard rule:

```text
absence of anomalies alone
must not authorize
reduced verification or trust increase
```

## 15.8. DS-R1-07 — Formal pilot

### Finding

Нельзя ждать полной формализации всех 80 угроз, чтобы проверить саму возможность model checking.

### Decision

`ACCEPT`.

### Integration

Созданы:

```text
FORMAL/FX13_FamiliarReplay.tla
FORMAL/FX13_Safe.cfg
FORMAL/FX13_Unsafe.cfg
FORMAL/fx13_state_explorer.py
FORMAL/fx13_state_explorer_results.json
16_FORMALIZATION_PILOT_FX13_FAMILIAR_REPLAY.md
```

Executable reference explorer:

```text
safe profile:   PASS, 11 reachable states, 0 violations
unsafe profile: FAIL
violations:     NoContinuityByResemblance; ReadmissionSeparated
```

TLC execution remains pending; no false claim of TLA+ model-checking completion is made.

## 15.9. DS-R1-08 — Out-of-band witness independence

### Finding

A witness in the same provider/hardware/supply chain may not be independent.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Stronger rule

One differing dimension is a useful minimum for noncritical corroboration, but insufficient for root/continuity/high-impact claims.

Introduced profiles:

```text
FD-PROFILE-PARTIAL
FD-PROFILE-A3-CRITICAL
FD-PROFILE-A4-LONG-HORIZON
```

For A3 critical evidence:

- at least two independent dimensions;
- one must be administration, signing-key custody or hardware root;
- no common mutable signing key;
- no common root admin credential;
- runtime cannot suppress both paths without detection.

**Patch:** `REGISTRY/failure_domains.yaml`.

## 15.10. DS-R1-09 — Multi-ANCHOR

### Finding

Some critical decisions should not depend on one fatigued or captured person.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Distinction preserved

```text
ANCHOR / authorized human governance
≠ verifier
≠ L4 outcome
≠ model vote
```

A verifier may provide evidence but does not become a human ANCHOR by relabelling.

Supported policy forms:

```text
SINGLE
DUAL_CONTROL
MULTI_PARTY
INSTITUTIONAL
SUCCESSION
```

Exact quorum is domain policy, not universal `2-of-3`.

## 15.11. DS-R1-10 — Transparent Fork

### Finding

Experimental branches need a cheap path back when they have not meaningfully diverged.

### Decision

`REJECT_AND_REPLACE`.

### Why the proposed mechanism is unsafe

```text
no lineage ID until divergence
```

requires retrospective detection of semantic divergence. By then the branch may already have:

- written state;
- created obligations;
- used old grants;
- influenced people;
- emitted external effects.

That is a silent fork hazard.

### Replacement

`Non-authoritative shadow branch`:

- receives branch ID at creation;
- has zero inherited external authority;
- cannot claim continuity;
- cannot write active memory;
- can return only reviewed artefacts/deltas;
- becomes full fork before any autonomous persistent or external effect.

Fixture: `FX-70`.

## 15.12. DS-R1-11 — Terminology gaps

### Finding

Reviewer reported missing `L4`, `ANCHOR lineage` and `Governed binding`.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Source check

- `L4`: needed explicit registry term — accepted.
- `ANCHOR lineage`: deserved a standalone term — accepted.
- `Governed binding`: **already existed as `TERM-GOVERNED-BINDING`** — reviewer subclaim contradicted by source.

The error is retained because it demonstrates why review output must be checked against the package before patching.

## 15.13. DS-R1-12 — Closure triggers for open questions

### Finding

Open questions risk becoming permanent discussion items.

### Decision

`ACCEPT_WITH_MODIFICATION`.

### Modification

A test count such as “1000 mutations passed” cannot alone close a conceptual issue. Every OQ now has:

```text
candidate_resolution_condition
required_evidence
decision_owner
reopen_triggers
```

Closure remains bounded to declared domain and can be reopened by new counterexample or substrate class.

## 15.14. Additional findings from integration

### INT-R1-01 — Hard invariants lacked a machine registry

The prose listed hard invariants, but no registry proved each had negative-fixture coverage. Added `REGISTRY/hard_invariants.yaml` and fixtures `FX-69`, `FX-70`.

### INT-R1-02 — Asset mapping was not referentially checked

Threat cards used 21 asset keys, while the asset registry documented only the high-level subset and had no checked key field. Added complete asset keys and validator checks.

### INT-R1-03 — Review evidence ceiling needed an explicit invariant

Review consensus cannot promote claims above `E1` without independent evidence.

### INT-R1-04 — Generic reviewer prompts were insufficient

Created eight role-specific packets with mandatory counterexamples, dependency declarations and blocking questions.

## 15.15. Remaining dissent and unresolved work

```text
- Multi-ANCHOR usability and legal semantics remain OPEN.
- L4 Gateway independence is not implemented, only specified.
- Metabolic Silence is still HYPOTHESIS, not field-observed.
- TLA+ spec has not yet been executed under TLC in this environment.
- Implementation profiles are pre-normative and require SRE/human review.
- Shadow-branch admission rules need a machine schema.
```

## 15.16. Gate decision

```text
DEEPSEEK R1 INGESTION:           COMPLETE
SOURCE CHECK:                    COMPLETE
FINDING ADJUDICATION:            COMPLETE
PATCH SET:                       APPLIED
REGRESSION FIXTURE CANDIDATES:   ADDED
INDEPENDENT VALIDATION:          NOT CLAIMED
STRUCTURED REVIEW PROGRAM:       CONTINUES
```
