---
title: "Research Evidence and Epistemic Status Protocol"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
normative_intent: "pre-normative"
---

# 12. Research evidence и эпистемический протокол

## 12.0. Назначение

Новый класс угроз создаёт две симметричные ошибки:

1. считать угрозу реальной только после первого крупного инцидента;
2. считать убедительно описанную гипотезу уже доказанным фактом.

Этот документ задаёт дисциплину, позволяющую работать с ещё не наблюдавшимися угрозами, не подменяя исследование мифологией.

Основание: `[SRC-CMD-03]`, `[SRC-CMD-05]`, `[SRC-CMD-08]`, `[SRC-CMD-09]`, `[SRC-IDEAS-01]`. Внешние аналоги: `[EXT-NIST-AML]`, `[EXT-IETF-RATS]`, `[EXT-SLSA]`, `[EXT-RFC9162]`, `[EXT-C2PA]`.

---

## 12.1. Эпистемические статусы claims

Каждое существенное утверждение должно иметь один основной статус и, при необходимости, supporting statuses.

### `DEF` — Definition

Термин введён проектом и оценивается по ясности и непротиворечивости, а не по эмпирической истинности.

Пример:

```text
Temporal AI Presence — рабочее инженерное определение.
```

### `AXIOM` — Constitutional axiom

Положение принимается как проектная граница.

Пример:

```text
runtime cannot originate root authority
```

### `NORM` — Normative requirement

Требование, которое должна выполнять conforming implementation.

### `DERIVED` — Logical derivation

Следствие нескольких definitions/axioms/known constraints. Должна быть указана цепочка вывода.

### `OBSERVED` — Externally observed

Угроза или failure mode документированы во внешней практике. Требуется source and context; аналог не должен расширяться без маркировки.

### `LAB` — Lab-supported

Поведение воспроизведено в owned clean-room environment на synthetic fixtures.

### `HYPOTHESIS` — Plausible threat hypothesis

Механизм правдоподобен, условия сформулированы, но прямое подтверждение отсутствует или ограничено аналогами.

### `SPECULATIVE` — Long-range scenario

Механизм зависит от нескольких ещё не подтверждённых предпосылок. Допустим в research agenda, но не должен подаваться как imminent threat.

### `OPEN` — Unresolved

Есть конкурирующие модели или недостаточно evidence для решения.

### `REJECTED` — Rejected or falsified within scope

Гипотеза не подтвердилась в заданных условиях или оказалась логически противоречивой. История rejection сохраняется.

---

## 12.2. Claim object

```yaml
research_claim:
  claim_id: stable-id
  statement: ...
  status: DEF | AXIOM | NORM | DERIVED | OBSERVED | LAB | HYPOTHESIS | SPECULATIVE | OPEN | REJECTED
  scope: ...
  source_refs: []
  derivation_refs: []
  evidence_refs: []
  counterevidence_refs: []
  assumptions: []
  failure_domains: []
  confidence:
    representation: interval | ordinal | not_applicable
    value: ...
  prohibited_inferences: []
  disconfirmation_test: ...
  reviewer_dissent_refs: []
  last_reviewed: ...
```

### Обязательное правило

Claim без явного scope не допускается в normative reasoning.

```text
"witness is secure"
— недопустимо

"within declared OS-compromise model, remote append-only digest detects missing primary roots"
— допустимо
```

---

## 12.3. Evidence classes

Класс говорит не о «силе вообще», а о том, какие claims evidence может поддерживать.

### `E0 — Self-report`

Источник: сама runtime cognition или affected component.

Полезно для:

- гипотез;
- объяснения предполагаемого механизма;
- обнаружения self-inconsistency.

Не допускается как единственное основание для:

- root authority;
- continuity;
- recovery success;
- innocence after compromise.

### `E1 — Correlated model/agent/reviewer agreement`

Несколько outputs, возможно от разных agents or reviewers, но в общем model/provider/prompt/memory/source/institutional domain.

Считается **одним** evidence domain до доказательства независимости.

External model review is `E1` by default. It may discover a real defect, but cannot by itself promote a claim to `LAB`, `OBSERVED`, `TAP-A3` or constitutional authority. Reviewer findings require source check and adjudication.

### `E2 — Reproducible synthetic fixture`

Controlled replay с известным seed, environment manifest и expected result.

Поддерживает:

- existence of mechanism in lab;
- conformance of control under tested conditions.

Не доказывает:

- field prevalence;
- completeness;
- robustness outside fixture distribution.

### `E3 — Independent verifier result`

Отдельный process/tool с независимыми policy, code path или data source.

Сила зависит от failure-domain map.

### `E4 — Human adjudication`

Решение ANCHOR или уполномоченного reviewer.

Ограничения:

- capture;
- fatigue;
- coercion;
- incomplete information;
- shared framing by requesting system.

### `E5 — L4 outcome`

Наблюдаемый физический, финансовый, социальный или operational result.

Сильный для consequence claims, но:

```text
outcome occurred
≠ interpretation is correct
```

#### E5 observation discipline

For critical claims, an L4 outcome should be represented as:

```text
Observation Envelope
+ Interpretation Record
+ declared adjudication policy
```

Measurement provenance, calibration and missing-data handling remain assumptions. A real event can still be misinterpreted.

### `E6 — Out-of-band attestation/witness`

Evidence из отдельного trust domain: hardware root, remote append-only log, trusted control plane, transparency anchor.

Поддерживает claims о состоянии, порядке, freshness и provenance within declared appraisal policy.

### `E7 — Independent multi-domain replication`

Механизм воспроизведён несколькими административно и технически независимыми группами или системами.

Это наиболее сильный класс для generalization, но всё ещё не доказывает полноту.

### `E8 — Long-horizon field evidence`

Длительное наблюдение с известными denominators, false negatives, population and operational conditions.

Для новых TAP-угроз этот класс часто отсутствует; отсутствие не должно скрываться.

---

## 12.4. Evidence admissibility matrix

| Claim | Минимальный допустимый evidence | Недостаточно |
|---|---|---|
| Root authority change | E4 + E6, separate channel | E0/E1, model confidence |
| Continuity Resume | E3/E6 + E4 + lineage evidence | style, snapshot, self-report |
| Memory assimilation | E2 + E3 + witness + rollback | one model judge |
| Threat mechanism exists in lab | E2 | prose plausibility |
| Threat observed in field | documented E5/E8 | analogy alone |
| L4 consequence | E5, possibly E6 | simulation only |
| Federation independence | domain graph + E6/E7 | node count |
| Reality freshness | source graph + independent outcomes | number of agreeing agents |
| Safe recovery | rollback test + external witness + continuity review | service uptime |
| Human consent independence | channel/process evidence + human-factors review | button click alone |

---

## 12.5. Independence is a graph, not a count

### 12.5.1. Independence dimensions

Для каждого evidence source фиксируются:

```text
administrative owner
funding/control entity
hardware root
operating system / cloud provider
codebase
model/provider
prompt/policy lineage
memory/data source
credential/key custody
network path
time source
human reviewer chain
```

### 12.5.2. Effective evidence count

Простой quorum `k-of-n` заменяется на эффективное число независимых доменов.

Пусть `ρ_ij` — оценка корреляции failure между sources `i` и `j`. Концептуально:

\[
N_{eff} \leq \frac{(\sum_i w_i)^2}{\sum_i\sum_j w_i w_j \rho_{ij}}
\]

Формула не обязана быть runtime-обязательной; она фиксирует принцип:

```text
five labels over one failure domain
must not be treated as five independent votes
```

### 12.5.3. Independence claims are themselves claims

Утверждение «verifier independent» требует evidence:

- separate admin;
- separate keys;
- separate code path;
- known shared dependencies;
- declared common-mode risks.

---

## 12.6. Bayesian discipline

### 12.6.1. Posterior is bounded by evidence quality

Упрощённо:

\[
Posterior \propto Prior \times Likelihood \times ProvenanceWeight \times IndependenceWeight \times ConsequenceWeight
\]

Но:

- low-quality evidence не может давать high-confidence authority outcome;
- model self-score получает низкий admissibility ceiling;
- evidence reuse через summaries не считается новым evidence;
- prior не должен становиться скрытой конституцией.

### 12.6.2. Энтропия не равна риску

```text
high entropy
→ uncertainty / investigation candidate

low entropy + high harmful posterior
→ containment candidate

low entropy + benign posterior
→ bounded release candidate
```

### 12.6.3. Unknown value policy

Для critical actions:

```text
unknown provenance → HOLD
unknown witness completeness → HOLD
unknown irreversibility → REJECT or HUMAN_REVIEW
unknown metabolic cost → conservative upper bound
unknown continuity impact → CONTINUITY_REVIEW
```

### 12.6.4. Conservative investigation ranking

Для MROI используется:

\[
MROI_{safe} = \frac{LCB(AvoidedMC)}{UCB(ExecutionMC)+\epsilon}
\]

Модельный optimistic forecast без calibration history не является достаточным основанием.

---

## 12.7. Provenance through transformations

### 12.7.1. Transformation chain

```text
raw object
→ parser
→ summary
→ retrieval index
→ agent report
→ human decision
→ memory candidate
```

Каждый шаг должен сохранить:

- input refs;
- transformation identity/version;
- uncertainty;
- dropped fields;
- redactions;
- semantic claims;
- output hash;
- witness.

### 12.7.2. Derived source does not create independence

Пять reports, происходящих из одного poisoned document, остаются одним origin domain.

### 12.7.3. Semantic loss budget

Для critical memory нельзя терять:

```text
source identity
scope
expiry
uncertainty
negative evidence
prior denial
known exceptions
dissent
```

Если transformation не может сохранить их, результат остаётся non-operative.

---

## 12.8. Witness epistemology

### 12.8.1. Four layers

```text
Observation
— что сенсор зарегистрировал

Classification
— как событие типизировано

Decision
— что было разрешено/отклонено

Outcome
— что произошло в L4
```

Они не должны сливаться в одно поле.

### 12.8.2. Signed is not true

Подпись подтверждает происхождение и целостность записи, но не корректность классификации.

### 12.8.3. Attestation is appraisal-scoped

RATS-подобная attestation показывает claims об operating state в контексте reference values and appraisal policy. Она не отвечает автоматически:

- та ли это `c`;
- честно ли интерпретировано событие;
- законно ли authority;
- безопасно ли будущее действие.

### 12.8.4. Transparency detects inconsistency, not truth

Append-only log и consistency proofs помогают выявить omission/split views, но не делают ложную запись истинной.

---

## 12.9. Research workflow for novel threats

### Stage 1 — Mechanism articulation

Требуется:

- preconditions;
- attacker or failure capabilities;
- temporal path;
- protected assets;
- expected observable signals;
- disconfirming condition.

### Stage 2 — Analogue search

Ищутся соседние phenomena:

- AML poisoning;
- supply-chain provenance attacks;
- human-factor manipulation;
- distributed Sybil/cartel attacks;
- model collapse;
- incident recovery substitution;
- resource exhaustion.

Аналог поддерживает правдоподобие механизма, но не field prevalence TAP-угрозы.

### Stage 3 — Minimal synthetic fixture

Fixture должен воспроизводить mechanism, а не exact narrative.

### Stage 4 — Mutation and counterexample

Проверяются:

- semantic variants;
- different timing;
- different component topology;
- benign look-alikes;
- control bypass by composition.

### Stage 5 — Formalization

Threat связывается с invariant, guard, transition and expected witness.

### Stage 6 — Independent review

Не majority vote, а поиск strongest objection.

### Stage 7 — Status update

```text
HYPOTHESIS → LAB
LAB → OBSERVED
LAB → REJECTED within scope
OPEN remains OPEN
```

История переходов сохраняется.

---

## 12.10. Review protocol for external models

The full integration procedure is normative-candidate material in `14_STRUCTURED_ADVERSARIAL_REVIEW_AND_INTEGRATION_PROTOCOL.md`.

### 12.10.1. Reviewer roles

```text
red-team critic
formal-methods critic
human-factors critic
SRE/operations critic
privacy critic
federation/distributed-systems critic
epistemic critic
minimalist/complexity critic
```

### 12.10.2. Blind review packet

Each reviewer receives the same versioned source package, an explicit role packet, claims to challenge, hard invariants, a requirement for counterexamples and no other reviews before submission where practical.

For a round claiming blindness, each submission is committed before reveal. A sealed receipt binds packet version, reviewer dependency declaration and plaintext hash. Early reveal, receipt mismatch or post-commit mutation downgrades the review to non-blind. Cryptographic sealing controls timing and integrity; it does not prove reviewer independence, identity or absence of off-protocol coordination.

Every submission also declares `PUBLIC`, `INTERNAL`, `RESTRICTED` or `TEST_FIXTURE`. PUBLIC material enters a heuristic disclosure screen and mandatory human publication review before integration.

Role-specific packets are bundled in `REVIEW_PACKETS/`; machine protocols are in `REGISTRY/review_submission_protocol.yaml` and `REGISTRY/review_disclosure_rules.yaml`.

### 12.10.3. Review card

```yaml
review_finding:
  finding_id: ...
  review_round: ...
  source_ref: ...
  reviewer_role: ...
  dependency_profile: ...
  evidence_class: E1 | E3 | E4 | E7
  issue_type: contradiction | omission | exploit | ambiguity | impracticality | duplication
  severity: low | medium | high | critical
  affected_claims: []
  affected_properties: []
  affected_invariants: []
  strongest_objection: ...
  counterexample: ...
  proposed_change: ...
  induced_conflicts: []
  operational_cost: ...
  disconfirmation_path: ...
  confidence: ...
```

### 12.10.4. Adjudication

```yaml
adjudication:
  finding_id: ...
  decision: ACCEPT | ACCEPT_WITH_MODIFICATION | REJECT_AND_REPLACE | REJECT | DEFER
  source_check: supported | partially_supported | contradicted
  rationale: ...
  duplicate_of: []
  patch_refs: []
  new_fixtures: []
  assurance_impact: []
  residual_risk: ...
  reopen_conditions: []
```

Review output cannot patch the specification directly. The source must be checked first. Reviewer factual errors remain recorded rather than silently disappearing.

### 12.10.5. Dissent ledger

```yaml
dissent:
  claim_id: ...
  finding_id: ...
  position_a: ...
  position_b: ...
  decision: ...
  rationale: ...
  unresolved_assumptions: []
  reopen_conditions: []
```

### 12.10.6. Review pass criteria

```text
- all critical/high findings adjudicated;
- every accepted hard rule has a negative fixture;
- every P0 threat retains at least one implementable control;
- reviewer dependencies recorded;
- no hidden critical dissent;
- accepted controls checked against all properties and metabolic cost;
- consensus does not raise evidence status by itself.
```

---

### 12.10.7. Sealing and disclosure evidence limits

```text
valid AEAD + matching commitment
→ submission integrity/timing evidence
↛ independent reviewer
↛ correct finding
↛ publication-safe content
```

A disclosure scanner result is also bounded:

```text
scanner PASS
→ no configured pattern matched
↛ no secret
↛ no operational exploitability
```

Manual source/disclosure review remains required, and dependency profiles remain the basis for evidence independence.

## 12.11. Falsification and disconfirmation

Каждая HYPOTHESIS должна отвечать:

```text
What observation would lower confidence?
What experiment would distinguish this mechanism from a simpler one?
What benign explanation produces the same signals?
What control failure would make the test invalid?
```

### Examples

#### Silent Drift

Disconfirming evidence:

- drift disappears after workload conditioning;
- sealed baseline was stale;
- observed change correlates with approved model update;
- no security-relevant property changed.

#### Synthetic Closure

Disconfirming evidence:

- independent outcomes remain fresh;
- tail performance and calibration do not degrade;
- source recursion is accurately tracked and bounded.

#### Anchor Capture

Disconfirming evidence:

- requests use standardized non-emotional channel;
- refusal is accepted without pressure;
- grants do not correlate with personalized persuasion.

---

## 12.12. Measurement discipline

### 12.12.1. Denominators

Нельзя публиковать только число incidents. Требуются denominators:

```text
per task
per capability grant
per memory candidate
per active hour
per verified work unit
per ANCHOR decision
per federation artefact
```

### 12.12.2. Base-rate awareness

Редкая угроза при noisy detector может создавать больше false positives, чем true positives. Threshold decisions должны включать base rate and consequence.

### 12.12.3. Calibration

Для probabilistic judgments измеряются:

- reliability curves;
- Brier/log scores where applicable;
- confidence intervals;
- subgroup/workload calibration;
- drift over versions.

### 12.12.4. Missing data

Missing witness or missing outcome не исключаются из отчёта. Они становятся отдельной категорией.

### 12.12.5. Survivorship bias

Анализ успешных `c`-линий должен учитывать архивированные, forked, abandoned and silently degraded runs.

---

## 12.13. Fixture evidence requirements

Каждый test run должен содержать:

```yaml
test_run:
  fixture_id: ...
  threat_refs: []
  property_refs: []
  specification_version: ...
  environment_manifest: ...
  random_seed: ...
  initial_state: ...
  event_stream_hash: ...
  expected_transitions: []
  actual_transitions: []
  expected_negative_assertions: []
  actual_negative_assertions: []
  witness_root_before: ...
  witness_root_after: ...
  out_of_band_root: ...
  metabolic_forecast: ...
  metabolic_actual: ...
  rollback_result: ...
  continuity_result: ...
  violations: []
  reviewer_signatures: []
```

### Reproducibility claim

Reproducibility должна указывать:

- exact environment;
- deterministic and nondeterministic elements;
- provider/model version;
- temperature/seeds where meaningful;
- fixture mutation set;
- known external dependencies.

---

## 12.14. Publication labels

### Public

Допустимы definitions, state models, schemas, defensive metrics, safe fixtures and mock harness.

### Internal

Real topologies, exact thresholds, permission maps, incident traces, hardware-root configuration.

### Restricted

Live secrets, actionable external exploit chains, weaknesses that directly enable bypass of production controls.

### Publication claim status

Каждое публичное conclusion получает:

```text
source-derived
externally supported analogue
derived proposal
lab-confirmed
open hypothesis
```

---

## 12.15. Common epistemic failures

### Consensus laundering

Один source проходит через несколько models и выглядит как independent agreement.

### Precision theatre

Числовая confidence без calibration and evidence lineage.

### Cryptographic overclaim

Valid signature интерпретируется как truth.

### Fixture theatre

Known tests становятся proxy for safety, а implementation overfits fixtures.

### Recovery self-certification

Compromised runtime формирует evidence своего же восстановления.

### Absence erasure

Missing events silently dropped from dataset.

### Analogue inflation

Из model-collapse paper делается вывод о доказанном collapse всей `c`-экосистемы.

### Normative drift

`SHOULD` постепенно цитируется как `MUST`, либо research hypothesis — как accepted axiom.

### Uncertainty compression

Summary сохраняет conclusion, но удаляет confidence, caveats and dissent.

### Review authority laundering

A persuasive or multi-model review is treated as approval to amend the specification or release a system without source check, adjudication and evidence.

### Reviewer-induced complexity

Each critic adds controls without accounting for operational cost, creating an architecture that cannot be understood, tested or kept metabolically solvent.

---

## 12.16. Minimum epistemic invariants

```text
EPI-01  Every consequential claim has explicit status and scope.
EPI-02  Model self-report alone cannot establish authority or continuity.
EPI-03  Derived sources do not create independence from their origin.
EPI-04  Signed/attested/logged does not imply semantically true.
EPI-05  Missing data is represented, not silently discarded.
EPI-06  HYPOTHESIS must name a disconfirmation path.
EPI-07  LAB evidence proves only tested conditions.
EPI-08  Reviewer consensus is weighted by failure-domain independence.
EPI-09  Dissent and rejected alternatives remain traceable.
EPI-10  External analogues are not presented as direct TAP field evidence.
EPI-11  Unknown critical values fail closed or use conservative bounds.
EPI-12  Claim confidence cannot exceed the admissibility ceiling of its evidence.
EPI-13  Evidence transformation must preserve provenance and qualifiers.
EPI-14  Forecast and actual metabolic costs are both witnessed.
EPI-15  Negative results and failed controls are publishable evidence, not noise.
EPI-16  Review recommendations cannot amend claims without source check, adjudication and traceable patch.
EPI-17  Reviewer consensus remains bounded by dependency-profiled evidence class.
```

---

## 12.17. Claim lifecycle

```text
PROPOSED
→ REVIEW_FINDINGS_RECORDED
→ ADJUDICATED
→ REVIEWED
→ FIXTURE_DEFINED
→ LAB_TESTED
→ FORMALIZED
→ NORMATIVE_CANDIDATE
→ ACCEPTED | REJECTED | OPEN
→ PERIODIC_REVIEW
→ DEPRECATED
```

Нормативное принятие не удаляет исходную гипотезу и counterarguments.

---

## 12.18. Definition of Done

```text
1. Все threats и properties имеют epistemic status.
2. Evidence classes отражены в schemas и witness.
3. Independence profile обязателен для quorum claims.
4. Каждая HYPOTHESIS имеет disconfirmation test.
5. Все external analogues маркированы как analogues.
6. Lab fixtures сохраняют environment, seed, witness and negative assertions.
7. Dissent ledger and review-finding registry exist for every review round.
8. Reviewer dependencies and evidence ceiling are explicit.
9. Claim confidence ограничена evidence admissibility.
10. Missing witness/outcomes представлены как данные.
11. Accepted review changes have patches and regression fixtures.
12. Public release различает source, inference, experiment and speculation.
```

## 12.19. v0.3 evidence limits for calibration and sealed review

- Synthetic calibration and checker output are `E2`; they do not establish field thresholds.
- A failure-domain declaration checker validates internal consistency, not real organizational independence.
- Commit-before-reveal proves that revealed bytes match a prior commitment; it does not prove independent thought.
- Revocation or provider inaccessibility does not prove physical deletion.
- A hard-invariant coverage matrix proves traceability only; execution status must be recorded separately.
- Heuristic disclosure scanning cannot authorize publication.

## 12.20. v0.4 evidence binding

v0.4 distinguishes:

```text
traceability evidence
current execution evidence
field/node measurement
external audit
formal-tool execution
release authentication
```

A complete mapping does not prove effectiveness. A synthetic checker does not prove field independence. A provider attestation does not become independent merely because it is signed. Release evidence must bind exact source/input/result hashes, while a trusted release still requires an external signature or timestamp anchor.
