---
title: "References and Source Classification"
version: "0.3"
status: "DRAFT / RESEARCH TRANCHE"
language: "ru"
---

# References and Source Classification

## 1. Внутренний корпус проекта

| ID | Источник | Роль в транше II |
|---|---|---|
| `SRC-CMD-00` | `00_PACKAGE_INDEX.md` | Исходная модель `c = a + b`, метаболическая цепочка и пределы полезности |
| `SRC-CMD-01` | `01_CANONICAL_DEFINITION_AND_SCOPE.md` | Активы, допустимая автономия и классы угроз |
| `SRC-CMD-02` | `02_ARCHITECTURE_AND_TRUST_BOUNDARIES.md` | Зоны доверия, locality of damage и anti-autarky |
| `SRC-CMD-03` | `03_METABOLIC_CYCLE_AND_IMMUNE_MEMORY.md` | Цикл, immune memory, decay и false positives |
| `SRC-CMD-04` | `04_CONTAINMENT_GARAGE_AND_BOUNDED_DECEPTION.md` | Garage, canary и запрет прямой ассимиляции |
| `SRC-CMD-05` | `05_WITNESS_L4_AND_MEMORY_GATED_UPDATES.md` | Witness, L4, quorum, A/B slots и fail-closed |
| `SRC-CMD-06` | `06_RECOVERY_CONTINUITY_AND_REENTRY.md` | Resume, rollback, replay, fork, archive и re-entry |
| `SRC-CMD-07` | `07_FORMAL_STATE_MACHINE_AND_INVARIANTS.md` | Первая state machine, guards и инварианты |
| `SRC-CMD-08` | `08_SAFE_VALIDATION_PROFILE_AND_FIXTURES.md` | Safe lab profile и FX-01–FX-12 |
| `SRC-CMD-09` | `09_DISCLOSURE_AND_POLICY_BOUNDARY.md` | Public/internal/restricted boundary и owned-scope rule |
| `SRC-IDEAS-01` | `Мысли-и-идеи.txt` | Авторские гипотезы по continuity, poisoning, ANCHOR, L4, federation, drift, garage, witness и substrate |

## 1.1. Review sources

| ID | Источник | SHA-256 | Класс и предел |
|---|---|---|---|
| `SRC-REVIEW-DS-R1` | `REVIEW_SOURCE/DEEPSEEK_REVIEW_R1.md` | `cf8b95c18a32f6e52f1bb0c2156458ebe4495529d0e05a0d09ed368d005ce84c` | `E1`; defect discovery, не independent validation |
| `SRC-REVIEW-DS-R2` | `REVIEW_SOURCE/DEEPSEEK_REVIEW_R2.md` | `4d8791ce336b07ff77a24329cd3a921f7198cbd9583211fcd71f66ea988a9db9` | `E1`; коррелирован с R1 и видел R1-integrated package |

## 2. Внешние нормативные и исследовательские аналоги

Они используются как соседние системы координат, а не как доказательство полноты TAP-SEC.

| ID | Источник | Что заимствуется | Ограничение переноса |
|---|---|---|---|
| `EXT-NIST-AIRMF` | NIST AI RMF 1.0 / Generative AI Profile | Govern/Map/Measure/Manage и lifecycle risk framing | Не определяет causal continuity и authority inheritance `c` |
| `EXT-NIST-AML` | NIST AI 100-2e2025 | attacker goals, capabilities, knowledge and lifecycle stages | AML scope уже TAP human/continuity scope |
| `EXT-NIST-CYBERAI` | NIST Cyber AI Profile draft | Secure / Defend / Thwart crosswalk | Draft не является окончательным authority |
| `EXT-MITRE-ATLAS` | MITRE ATLAS | tactics/techniques against AI-enabled systems | Не является continuity ontology |
| `EXT-OWASP-AGENTIC` | OWASP Top 10 for Agentic Applications 2026 | tool, identity, memory and cascading-agent risks | Не long-horizon TAP model |
| `EXT-IETF-RATS` | RFC 9334 | Attester/Verifier/Relying Party, Evidence and freshness | Attestation не доказывает semantic truth/continuity |
| `EXT-SLSA` | SLSA Build Requirements | trusted control-plane provenance and signing separation | Build provenance — только аналог биографии `c` |
| `EXT-IN-TOTO` | in-toto | Step/actor/order transparency | Не определяет TAP identity or authority |
| `EXT-C2PA` | C2PA specifications | Transformation/source provenance | Provenance не равно factual correctness |
| `EXT-RFC9162` | Certificate Transparency v2.0 | Append-only consistency and split-view detection | Требует адаптации к witness semantics |
| `EXT-MODEL-COLLAPSE` | Shumailov et al., Nature 2024 | Analogue for tail loss under recursive generated data | Не прямое field evidence для всей `c` |
| `EXT-TLAPLUS-USE` | Official TLA+ tools usage documentation | Java requirement and command-line TLC invocation | Tool availability does not validate our model |
| `EXT-TLAPLUS-REL-174` | Official TLA+ v1.7.4 release metadata | Pinned runner version and published checksum | Binary was not available in the execution environment |

## 3. Классы происхождения положений

```text
[SOURCE]    прямо поддержано внутренним корпусом
[EXT]       внешний нормативный/исследовательский аналог
[DERIVED]   логический вывод из нескольких положений
[PROPOSED]  новая конструкция Транши II
[OPEN]      намеренно нерешённый вопрос
```

## 4. Правило интерпретации

Cryptographic provenance, attestation, signed logs, model agreement or successful synthetic tests do not automatically prove:

```text
truth
continuity
legitimate authority
human independence
safe L4 consequence
production readiness
```

## v0.4 formal-tool pin

- TLA+ tools stable release v1.7.4; package records expected SHA-1 and exact commands. The binary is not embedded.
