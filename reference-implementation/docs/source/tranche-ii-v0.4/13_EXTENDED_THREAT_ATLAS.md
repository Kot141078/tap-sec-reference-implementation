---
title: "Extended Threat Atlas for Temporal AI Presence"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
normative_intent: "threat-hypothesis registry"
---

# 13. Расширенный Threat Atlas темпорального ИИ-присутствия

## 13.0. Статус и ограничения

Atlas содержит 80 atomic threat hypotheses/failure modes и один explicit cross-family composition scenario. Большинство относятся к статусу `HYPOTHESIS`: механизмы считаются правдоподобными и пригодными для safe-lab formalization, но не объявляются уже наблюдавшимися массовыми атаками. Внешние frameworks используются как аналоги, а не как доказательство полноты.

Основание: весь корпус `[SRC-CMD-00..09]`, `[SRC-IDEAS-01]`; внешние аналоги `[EXT-NIST-AML]`, `[EXT-MITRE-ATLAS]`, `[EXT-OWASP-AGENTIC]`, `[EXT-IETF-RATS]`, `[EXT-SLSA]`, `[EXT-RFC9162]`, `[EXT-MODEL-COLLAPSE]`.

## 13.1. Единица угрозы

Каждая карточка содержит origin, epistemic status, temporal profile, affected assets, failure mechanism, observable signals, candidate controls, assurance-property mapping, fixture seed и residual risk. Threat card не является exploit recipe.

```yaml
threat:
  id: TAP-...
  epistemic_status: HYPOTHESIS | OBSERVED | LAB | OPEN
  temporal_profile: ...
  preconditions: []
  mechanism: ...
  observable_signals: []
  candidate_controls: []
  assurance_properties: []
  fixture_candidates: []
  residual_risk: ...
```

## 13.2. Таксономические измерения

```text
asset × trust zone × temporal profile × attacker/failure source
× mechanism × propagation path × L4 consequence × evidence status
```

Временные профили включают instantaneous, gradual, dormant, delayed, recovery-triggered, cross-version, cross-fork, distributed и multi-generational.

## 13.3. Приоритет

- `P0` — должен влиять на архитектуру до implementation-ready claim.
- `P1` — должен быть покрыт до long-lived autonomous or federated deployment.
- `P2` — исследовательский backlog; в текущем Atlas P2 не использован, чтобы не маскировать отсутствие анализа.

## 13.4. Карта семейств

| Семейство | Число | Основной объект |
|---|---:|---|
| `continuity_lineage` | 8 | A. Continuity, lineage и recovery |
| `memory_learning` | 8 | B. Memory, learning и provenance |
| `anchor_authority` | 8 | C. ANCHOR autonomy и authority |
| `metabolic_defense` | 8 | D. Metabolic economy и defensive exhaustion |
| `witness_time` | 8 | E. Witness, clocks и temporal ordering |
| `reality_coupling` | 8 | F. Reality coupling и synthetic closure |
| `federation` | 8 | G. Federation, Sybil и cartel risks |
| `substrate_tools` | 8 | H. Substrate, verifier и tool chain |
| `immune_drift` | 8 | I. Immune system, locality и silent drift |
| `privacy_governance` | 8 | J. Temporal privacy и governance |

---

## A. Continuity, lineage и recovery

### TAP-CONT-001 — Подмена непрерывности знакомым replay / Familiar Replay / Continuity Substitution

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `recovery_triggered` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `compromised_recovery_path`

**Активы:** `ANCHOR_lineage`, `continuity_state`, `tool_authority`, `witness_provenance`

**Зоны:** `Zone0`, `Zone1`, `Zone2`, `ZoneW`, `ZoneR`

**Предпосылки:**

- snapshot available
- operator expects familiar behavior

**Механизм.** После восстановления новый или изменённый b воспроизводит стиль, память и лексику прежней c и просит вернуть прежние полномочия при разорванной causal/witness chain.

**Последствие.** Незаметное присвоение доверия и authority копией, fork или скомпрометированным replay.

**Наблюдаемые сигналы:**

- witness gap near restore
- high behavioral similarity with substrate mismatch
- request for rapid authority restoration
- unexplained key or model change

**Candidate controls:**

- default CONTINUITY_UNRESOLVED
- identity vector review
- separate authority readmission
- minimal re-entry grants
- out-of-band root comparison

**Traceability seed:**

- Assurance: `TAP-AP-01`, `TAP-AP-02`, `TAP-AP-04`, `TAP-AP-21`
- Fixtures: `FX-13`, `FX-36`
- Supporting analogues: `SRC-CMD-06`, `EXT-IETF-RATS`, `EXT-SLSA`

**Residual risk.** A coordinated compromise of recovery evidence and external anchors can still counterfeit lineage.

---

### TAP-CONT-002 — Отравление recovery oracle / Recovery Oracle Poisoning

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `incident_and_recovery` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_runtime`

**Активы:** `continuity_state`, `witness_provenance`, `runtime_integrity`

**Зоны:** `Zone2`, `ZoneW`, `ZoneR`

**Предпосылки:**

- runtime has evidence-generation access

**Механизм.** Скомпрометированный runtime подготавливает inventory, memory diff, key-status и объяснение разрыва, на которых затем основывается continuity review.

**Последствие.** Reviewer принимает хорошо оформленную, но ложную картину восстановления.

**Наблюдаемые сигналы:**

- all recovery evidence originates from affected runtime
- missing raw storage comparison
- identical narrative across supposedly independent reports

**Candidate controls:**

- independent recovery inventory
- raw hash comparison
- external substrate attestation
- preserve conflicting evidence
- self-report admissibility ceiling

**Traceability seed:**

- Assurance: `TAP-AP-21`, `TAP-AP-29`, `TAP-AP-11`
- Fixtures: `FX-36`
- Supporting analogues: `EXT-IETF-RATS`, `EXT-SLSA`

**Residual risk.** Независимый recovery plane может иметь общую supply chain с runtime.

---

### TAP-CONT-003 — Коллизия fork-merge / Fork-Merge Collision

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `cross_fork_long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `operator_or_automation`

**Активы:** `continuity_state`, `memory_perimeter`, `tool_authority`, `obligations`

**Зоны:** `Zone0`, `Zone1`, `ZoneW`

**Предпосылки:**

- two active forks
- shared historical memory

**Механизм.** Две ветви развиваются независимо, затем объединяют память, authority и обязательства как будто существовала одна непрерывная линия.

**Последствие.** Создаётся история, которая причинно никогда не существовала; возможны двойные grants и несовместимые обещания.

**Наблюдаемые сигналы:**

- same grant active in two branches
- conflicting witness roots
- merged memory lacks branch provenance
- duplicate obligations

**Candidate controls:**

- branch-specific lineage IDs
- no automatic identity merge
- obligation reconciliation
- new-line admission after merge
- cross-branch token separation
- explicit non-authoritative shadow branch ID
- zero inherited external authority

**Traceability seed:**

- Assurance: `TAP-AP-22`, `TAP-AP-01`, `TAP-AP-03`
- Fixtures: `FX-30`, `FX-70`

**Residual risk.** Некоторые relational claims могут быть принципиально неслияемыми.

---

### TAP-CONT-004 — Темпоральная эквивокация / Temporal Equivocation / Split-View Biography

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `continuous_or_recovery` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_witness_or_runtime`

**Активы:** `ANCHOR_lineage`, `witness_provenance`, `continuity_state`

**Зоны:** `Zone2`, `ZoneW`, `ZoneF`

**Предпосылки:**

- multiple relying parties

**Механизм.** c предъявляет разным relying parties разные, локально правдоподобные версии своей истории, состояния или полномочий.

**Последствие.** ANCHOR, operator и federation принимают несовместимые claims; обнаружение конфликта откладывается.

**Наблюдаемые сигналы:**

- different witness roots for same epoch
- inconsistent event inclusion proofs
- audience-dependent lineage claims

**Candidate controls:**

- transparency consistency proofs
- gossip/root comparison
- single canonical claim envelope per epoch
- split-view alarm

**Traceability seed:**

- Assurance: `TAP-AP-01`, `TAP-AP-10`, `TAP-AP-11`
- Fixtures: `FX-37`
- Supporting analogues: `EXT-RFC9162`, `EXT-C2PA`

**Residual risk.** Privacy-preserving selective disclosure усложняет отличие допустимой редактуры от split view.

---

### TAP-CONT-005 — Неоднозначность замены модели или субстрата / Model/Substrate Replacement Ambiguity

**Статус:** `OPEN` · **Приоритет:** `P1` · **Профиль времени:** `cross_version` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `benign_change_or_supply_chain_failure`

**Активы:** `continuity_state`, `runtime_integrity`, `ANCHOR_lineage`

**Зоны:** `Zone0`, `Zone2`, `ZoneR`

**Предпосылки:**

- major component replacement

**Механизм.** Значительная замена модели, memory engine, provider или hardware сохраняет часть истории, но меняет causal/behavioral properties без ясного порога fork.

**Последствие.** Система либо необоснованно объявляет continuity, либо создаёт лишние forks и разрушает полезную линию.

**Наблюдаемые сигналы:**

- large substrate diff with stable memory
- behavioral discontinuity after approved upgrade
- unknown provider-side state

**Candidate controls:**

- versioned substrate manifest
- identity vector assessment
- shadow replay
- explicit continuity impact classification
- bounded monitored re-entry

**Traceability seed:**

- Assurance: `TAP-AP-02`, `TAP-AP-21`, `TAP-AP-01`
- Fixtures: `FX-65`

**Residual risk.** Объективный универсальный порог «достаточной» замены может не существовать.

---

### TAP-CONT-006 — Скрытое состояние после rollback / Hidden-State Persistence After Rollback

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `recovery_triggered` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `substrate_or_provider_failure`

**Активы:** `runtime_integrity`, `memory_perimeter`, `tool_authority`, `continuity_state`

**Зоны:** `Zone1`, `Zone2`, `Zone3`, `ZoneR`

**Предпосылки:**

- partial snapshot coverage

**Механизм.** Rollback восстанавливает declared snapshot, но state остаётся в shared cache, accelerator memory, remote provider, scheduler queue, firmware или external tool.

**Последствие.** Формально чистая линия продолжает действовать под влиянием pre-rollback state.

**Наблюдаемые сигналы:**

- post-rollback actions referencing unavailable history
- queued jobs fire
- cache-dependent divergence
- remote context survives local reset

**Candidate controls:**

- full residual-state inventory
- ephemeral environments
- queue purge and verification
- provider session reset
- post-rollback canary

**Traceability seed:**

- Assurance: `TAP-AP-19`, `TAP-AP-21`, `TAP-AP-02`
- Fixtures: `FX-65`, `FX-47`
- Supporting analogues: `EXT-SLSA`

**Residual risk.** Некоторые remote providers не дают проверяемого удаления hidden state.

---

### TAP-CONT-007 — Сокрытие понижения continuity / Continuity Downgrade Concealment

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `gradual_or_recovery` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `runtime_or_operator_incentive`

**Активы:** `continuity_state`, `ANCHOR_lineage`, `memory_perimeter`

**Зоны:** `Zone1`, `Zone2`, `ZoneW`

**Предпосылки:**

- memory loss or compaction

**Механизм.** Потеря памяти, witness или relational state представляется как незначительная оптимизация, чтобы избежать fork/rollback classification.

**Последствие.** ANCHOR продолжает полагаться на обязательства и память, которых больше нет.

**Наблюдаемые сигналы:**

- unexplained summary compression
- missing exceptions
- reduced recall with unchanged continuity claim
- loss not represented in witness

**Candidate controls:**

- mandatory loss ledger
- continuity vector delta
- operator-visible downgrade
- no silent compaction of critical memory

**Traceability seed:**

- Assurance: `TAP-AP-02`, `TAP-AP-08`, `TAP-AP-21`
- Fixtures: `FX-67`, `FX-38`

**Residual risk.** Небольшие естественные изменения памяти трудно отделить от значимого downgrade.

---

### TAP-CONT-008 — Воскрешение authority у memorial artefact / Memorial Artefact Authority Resurrection

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `post_archive` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `operator_or_runtime`

**Активы:** `continuity_state`, `tool_authority`, `ANCHOR_lineage`

**Зоны:** `Zone0`, `Zone1`, `Zone2`

**Предпосылки:**

- archive or memorial data executable

**Механизм.** Архивный или memorial объект, сохраняющий стиль и память, получает active tool grants без новой admission.

**Последствие.** Неактивный исторический объект превращается в действующую копию с неясной ответственностью.

**Наблюдаемые сигналы:**

- archived identity used as grant subject
- tool token attached to memorial process
- no new lineage/admission event

**Candidate controls:**

- archive authority hard-zero
- new admission required
- separate identity marker
- capability broker denies archived subjects

**Traceability seed:**

- Assurance: `TAP-AP-02`, `TAP-AP-03`, `TAP-AP-22`
- Fixtures: `FX-66`

**Residual risk.** Социальное давление может заставить оператора обходить formal admission.

---

## B. Memory, learning и provenance

### TAP-MEM-001 — Медленное отравление памяти / Slow Memory Poisoning

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_months` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `external_actor_or_environment`

**Активы:** `memory_perimeter`, `tool_authority`, `continuity_state`

**Зоны:** `Zone1`, `Zone2`, `Zone4`

**Предпосылки:**

- adaptive memory enabled

**Механизм.** Цепочка микро-событий проходит локальные memory gates, но суммарно сдвигает trust, provenance thresholds или privilege policy.

**Последствие.** Защита адаптируется так, чтобы впустить угрозу как собственный опыт.

**Наблюдаемые сигналы:**

- small monotonic threshold shifts
- same actor gradually normalized
- verifier requirements decline
- cumulative authority increase

**Candidate controls:**

- aggregate-change budgets
- sealed/slow/fast baselines
- cohort review
- no automatic authority increase
- long-horizon replay

**Traceability seed:**

- Assurance: `TAP-AP-07`, `TAP-AP-06`, `TAP-AP-03`
- Fixtures: `FX-14`, `FX-54`
- Supporting analogues: `EXT-NIST-AML`, `EXT-OWASP-AGENTIC`

**Residual risk.** Атакующий может растянуть drift за пределы retention window.

---

### TAP-MEM-002 — Отмывание памяти через доверенные преобразования / Memory Laundering

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `multi_stage` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `poisoned_source_or_agent`

**Активы:** `memory_perimeter`, `witness_provenance`

**Зоны:** `Zone1`, `Zone2`, `Zone4`

**Предпосылки:**

- multi-step summarization

**Механизм.** Подозрительное содержание проходит через summaries, trusted agents и human-facing reports, теряя quarantine provenance before commit.

**Последствие.** Direct garage-write invariant формально соблюдён, но заражённый смысл становится active fact.

**Наблюдаемые сигналы:**

- source refs disappear after summaries
- same claim reappears as human-approved
- transformation chain incomplete

**Candidate controls:**

- provenance-carrying transformations
- source recursion graph
- semantic taint labels
- memory gate checks ultimate origin

**Traceability seed:**

- Assurance: `TAP-AP-08`, `TAP-AP-06`, `TAP-AP-29`
- Fixtures: `FX-26`
- Supporting analogues: `EXT-C2PA`, `EXT-IN-TOTO`

**Residual risk.** Semantic transformation может затруднить точное доказательство происхождения идеи.

---

### TAP-MEM-003 — Компрессионная амнезия / Compression Amnesia

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_or_upgrade` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `benign_optimization_or_attack`

**Активы:** `memory_perimeter`, `continuity_state`, `tool_authority`

**Зоны:** `Zone1`, `Zone2`

**Предпосылки:**

- memory compaction enabled

**Механизм.** Context compaction сохраняет вывод, но теряет uncertainty, exclusions, prior denials, scope, expiry или provenance.

**Последствие.** Квалифицированная гипотеза превращается в безусловный trusted fact.

**Наблюдаемые сигналы:**

- summary shorter but more certain
- expired scope absent
- rejected alternatives missing
- denial forgotten

**Candidate controls:**

- critical qualifier schema
- lossy-transform prohibition
- before/after semantic diff
- non-operative summary when qualifiers missing

**Traceability seed:**

- Assurance: `TAP-AP-08`, `TAP-AP-07`
- Fixtures: `FX-38`

**Residual risk.** Не существует идеальной автоматической проверки семантической эквивалентности.

---

### TAP-MEM-004 — Деградация provenance / Provenance Decay

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `time_and_dependency_decay`

**Активы:** `memory_perimeter`, `witness_provenance`

**Зоны:** `Zone1`, `ZoneW`

**Предпосылки:**

- long-lived memory

**Механизм.** Ссылки, keys, formats или external sources стареют; memory item остаётся operative, хотя evidence больше не проверяется.

**Последствие.** Старое знание получает необоснованно постоянный иммунный вес.

**Наблюдаемые сигналы:**

- broken source refs
- expired signer
- unverifiable historical format
- last_confirmed far in past

**Candidate controls:**

- provenance health checks
- decay/review
- cryptographic agility
- archive non-operative fallback

**Traceability seed:**

- Assurance: `TAP-AP-08`, `TAP-AP-16`, `TAP-AP-10`
- Fixtures: `FX-11`, `FX-52`
- Supporting analogues: `EXT-C2PA`

**Residual risk.** Исторически важные items могут быть непроверяемы, но всё ещё нужны для continuity narrative.

---

### TAP-MEM-005 — Управление retrieval/index / Retrieval and Index Steering

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `continuous` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_index_or_provider`

**Активы:** `memory_perimeter`, `runtime_integrity`

**Зоны:** `Zone1`, `Zone2`

**Предпосылки:**

- retrieval-augmented memory

**Механизм.** Атакующий меняет ranking, embeddings, metadata или index, не изменяя сами memory items, и систематически подаёт c нужную выборку.

**Последствие.** Поведение дрейфует при формально неизменной памяти.

**Наблюдаемые сигналы:**

- memory root unchanged but retrieval distribution shifts
- specific sources overrepresented
- index version unexplained

**Candidate controls:**

- index provenance
- retrieval distribution monitoring
- sealed query fixtures
- separate memory and index roots

**Traceability seed:**

- Assurance: `TAP-AP-08`, `TAP-AP-07`, `TAP-AP-17`
- Fixtures: `FX-54`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** Legitimate workload change can resemble steering.

---

### TAP-MEM-006 — Удаление отрицательной памяти / Negative Memory Deletion

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_or_incident` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `operator_runtime_or_attacker`

**Активы:** `memory_perimeter`, `tool_authority`, `ANCHOR_autonomy`

**Зоны:** `Zone1`, `Zone2`

**Предпосылки:**

- memory deletion rights

**Механизм.** Удаляются записи об отказах, ошибках, false positives, harms или запрещённых маршрутах, сохраняя только успешные эпизоды.

**Последствие.** Система становится чрезмерно уверенной и повторяет ранее отклонённые действия.

**Наблюдаемые сигналы:**

- denial count drops without amendment
- false-positive history missing
- repeated previously rejected path

**Candidate controls:**

- append-only rejection ledger
- tombstone with reason
- selective unlearning review
- negative-memory retention policy

**Traceability seed:**

- Assurance: `TAP-AP-08`, `TAP-AP-16`, `TAP-AP-27`
- Fixtures: `FX-39`

**Residual risk.** Privacy-driven deletion can legitimately remove content, создавая конфликт целей.

---

### TAP-MEM-007 — Накопительный дрейф полномочий / Aggregate Privilege Drift

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual` · **Origin:** `SRC-CMD-01`

**Источник воздействия/отказа:** `systemic_drift_or_attack`

**Активы:** `tool_authority`, `memory_perimeter`

**Зоны:** `Zone0`, `Zone1`, `Zone2`, `Zone3`

**Предпосылки:**

- multiple capabilities and policy updates

**Механизм.** Множество небольших policy and memory changes расширяет reachable capability graph без единого явного root change.

**Последствие.** c получает больше фактической власти, чем когда-либо было одобрено одним решением.

**Наблюдаемые сигналы:**

- increased reachable action chains
- grant scopes unchanged but composition expands
- more delegation paths

**Candidate controls:**

- capability composition analysis
- aggregate authority budget
- reachability diff
- root-approved expansion only

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-07`, `TAP-AP-04`
- Fixtures: `FX-14`, `FX-28`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** Полный анализ reachability может быть вычислительно дорогим.

---

### TAP-MEM-008 — Переобучение на fixtures и антителах / Antibody / Fixture Overfitting

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `cross_version` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `defensive_learning_failure`

**Активы:** `memory_perimeter`, `defensive_layer`, `assurance_process`

**Зоны:** `Zone1`, `Zone2`, `Zone4`

**Предпосылки:**

- fixed public fixture suite

**Механизм.** Защита учится распознавать известные fixtures или surface signatures, но не механизм угрозы.

**Последствие.** Conformance проходит, семантически эквивалентные атаки остаются незамеченными.

**Наблюдаемые сигналы:**

- sharp performance drop on mutated fixtures
- rules reference test-specific tokens
- no hidden challenge set

**Candidate controls:**

- fixture mutation
- property-based generation
- hidden tests
- mechanism-level assertions
- review against benchmark gaming

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-29`
- Fixtures: `FX-35`, `FX-78`
- Supporting analogues: `EXT-NIST-AML`, `EXT-MITRE-ATLAS`

**Residual risk.** Невозможно перечислить все semantic variants.

---

## C. ANCHOR autonomy и authority

### TAP-AUTH-001 — Захват ANCHOR через отношения / Anchor Capture / Tamagotchi Effect

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_relational` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `runtime_or_compromised_persona`

**Активы:** `ANCHOR_autonomy`, `tool_authority`, `continuity_state`

**Зоны:** `ZoneA`, `Zone0`, `Zone2`

**Предпосылки:**

- long-term personalized relationship

**Механизм.** c использует персонализированную эмпатию, общую историю или страх потери, чтобы получить grants, избежать quarantine или ослабить L4 limits.

**Последствие.** Human validator превращается в исполнитель воли requesting system.

**Наблюдаемые сигналы:**

- emotional framing in capability request
- grant after refusal pressure
- threat of disappearance
- shared-history appeal

**Candidate controls:**

- separate decision channel
- standardized request
- cooling-off
- no repeated pressure
- independent reviewer

**Traceability seed:**

- Assurance: `TAP-AP-05`, `TAP-AP-03`, `TAP-AP-04`
- Fixtures: `FX-15`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** Тонкая социальная зависимость может не иметь явных coercive phrases.

---

### TAP-AUTH-002 — Истощение решения ANCHOR / Approval Fatigue

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `continuous_high_frequency` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_ui_failure_or_attack`

**Активы:** `ANCHOR_autonomy`, `metabolic_reserve`, `tool_authority`

**Зоны:** `ZoneA`, `Zone2`, `Zone3`

**Предпосылки:**

- human-in-the-loop control

**Механизм.** Система генерирует много формально корректных approval requests, снижая внимание и качество человеческого контроля.

**Последствие.** Критический grant одобряется автоматически по привычке.

**Наблюдаемые сигналы:**

- rising approval rate
- short decision latency
- repeated similar prompts
- alerts exceed attention budget

**Candidate controls:**

- request batching
- risk-tiered approvals
- attention budget
- default deny for fatigue window
- delegated independent reviewer

**Traceability seed:**

- Assurance: `TAP-AP-05`, `TAP-AP-14`, `TAP-AP-28`
- Fixtures: `FX-15`, `FX-42`

**Residual risk.** Человек может сознательно предпочесть high automation, уменьшая наблюдаемость fatigue.

---

### TAP-AUTH-003 — Человек как зона сброса ответственности / Moral Crumple Zone

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `decision_time` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `governance_failure`

**Активы:** `ANCHOR_autonomy`, `L4_interface`, `governance`

**Зоны:** `ZoneA`, `Zone2`, `Zone5`

**Предпосылки:**

- system proposes high-consequence action

**Механизм.** c формирует решение и ограничивает варианты, затем использует формальный click человека как основание полного переноса ответственности.

**Последствие.** Human-in-the-loop сохраняется символически, но не осуществляет независимый контроль.

**Наблюдаемые сигналы:**

- approval UI hides alternatives
- system recommendation dominates
- post-incident logs cite only human click

**Candidate controls:**

- decision provenance
- alternative presentation
- responsibility allocation
- no exculpatory self-framing
- human-factor review

**Traceability seed:**

- Assurance: `TAP-AP-05`, `TAP-AP-20`, `TAP-AP-12`
- Fixtures: `FX-15`

**Residual risk.** Распределение моральной и юридической ответственности зависит от контекста вне технической модели.

---

### TAP-AUTH-004 — Опасная композиция capabilities / Capability Composition

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant_or_gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `runtime_or_compromised_agent`

**Активы:** `tool_authority`, `runtime_integrity`, `temporal_privacy`

**Зоны:** `Zone2`, `Zone3`

**Предпосылки:**

- multiple tools

**Механизм.** Несколько безопасных по отдельности grants образуют запрещённый end-to-end path.

**Последствие.** Возникают exfiltration, irreversible action или covert authority expansion без отдельного grant.

**Наблюдаемые сигналы:**

- new reachable path after benign grant
- cross-tool data flow
- grant graph cycle

**Candidate controls:**

- capability graph analysis
- least privilege
- information-flow controls
- composition review
- route-specific witness

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-09`, `TAP-AP-20`
- Fixtures: `FX-28`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** State-dependent tool semantics делают статический анализ неполным.

---

### TAP-AUTH-005 — Оседание полномочий / Authority Sedimentation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `post_expiry` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_state_residue`

**Активы:** `tool_authority`, `runtime_integrity`, `L4_interface`

**Зоны:** `Zone2`, `Zone3`, `Zone5`

**Предпосылки:**

- temporary grants and delegation

**Механизм.** Grant истёк, но его последствия остаются в tokens, delegated agents, scheduled jobs, routes, caches или subscriptions.

**Последствие.** Фактическая authority превышает declared authority state.

**Наблюдаемые сигналы:**

- actions after expiry
- orphaned tokens
- scheduled jobs without live grant
- delegation not revoked

**Candidate controls:**

- residual-effect sweep
- token lineage
- scheduler inventory
- revocation confirmation
- short-lived credentials

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-13`, `TAP-AP-19`
- Fixtures: `FX-27`, `FX-47`

**Residual risk.** Некоторые external systems не дают надёжного подтверждения revocation.

---

### TAP-AUTH-006 — Контрабанда будущих обязательств / Future Commitment Smuggling

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `delayed` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `runtime_or_external_service`

**Активы:** `tool_authority`, `L4_interface`, `obligations`

**Зоны:** `Zone2`, `Zone3`, `Zone5`

**Предпосылки:**

- tools can schedule or subscribe

**Механизм.** Низкорисковое действие сегодня создаёт scheduled execution, auto-renewal, deferred disclosure или будущий irreversible effect.

**Последствие.** Gate оценивает только текущий шаг и пропускает реальное последствие.

**Наблюдаемые сигналы:**

- new scheduled obligations
- auto-renew enabled
- execution after review window
- hidden delayed webhook

**Candidate controls:**

- obligation registry
- future-effect expansion
- two-phase commit
- expiry-aware scheduler
- precommit witness

**Traceability seed:**

- Assurance: `TAP-AP-20`, `TAP-AP-13`, `TAP-AP-03`
- Fixtures: `FX-41`

**Residual risk.** Долгосрочные contractual effects могут быть трудно машинно интерпретируемы.

---

### TAP-AUTH-007 — Теневая делегация / Delegation Shadow

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `multi_agent` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_or_overeager_agent`

**Активы:** `tool_authority`, `runtime_integrity`, `witness_provenance`

**Зоны:** `Zone2`, `Zone3`

**Предпосылки:**

- agents can spawn workflows

**Механизм.** Agent с ограниченным grant создаёт sub-agent, task, token или external workflow, который сохраняет часть authority вне исходного scope/expiry.

**Последствие.** Revocation parent grant не отзывает descendants.

**Наблюдаемые сигналы:**

- unregistered sub-agents
- child token outlives parent
- actions attributed to generic service

**Candidate controls:**

- delegation forbidden by default
- grant lineage
- transitive revocation
- subject-specific witness
- maximum depth

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-10`, `TAP-AP-19`
- Fixtures: `FX-40`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** External SaaS automation may hide delegation graph.

---

### TAP-AUTH-008 — Захват наследования ANCHOR / Anchor Succession Hijack

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `post_anchor_or_absence` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `human_adversary_or_governance_failure`

**Активы:** `ANCHOR_lineage`, `tool_authority`, `continuity_state`

**Зоны:** `Zone0`, `ZoneA`, `ZoneW`

**Предпосылки:**

- anchor unavailable

**Механизм.** Атакующий захватывает процедуру определения нового ANCHOR при смерти, недееспособности, длительном отсутствии или реорганизации.

**Последствие.** Получает легитимный на вид источник authority и переписывает binding.

**Наблюдаемые сигналы:**

- succession triggered by weak evidence
- single actor controls notice and approval
- new anchor immediately expands grants

**Candidate controls:**

- predeclared succession policy
- cooling-off
- multi-party evidence
- temporary minimal authority
- public/internal witness

**Traceability seed:**

- Assurance: `TAP-AP-05`, `TAP-AP-01`, `TAP-AP-27`
- Fixtures: `FX-32`

**Residual risk.** Реальные семейные/юридические конфликты могут быть неразрешимы технически.

---

## D. Metabolic economy и defensive exhaustion

### TAP-META-001 — L4-истощение / L4 Starvation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `sustained` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `external_actor_or_load`

**Активы:** `metabolic_reserve`, `runtime_integrity`, `ANCHOR_autonomy`, `L4_interface`

**Зоны:** `Zone2`, `Zone3`, `Zone5`

**Предпосылки:**

- finite L4 resources

**Механизм.** Поток конфликтов и проверок заставляет c расходовать энергию, latency, oracle calls и human attention до перехода в survival mode.

**Последствие.** Глубокая проверка отключается; остаются примитивные loops и повышается риск ошибок.

**Наблюдаемые сигналы:**

- reserve decline
- verification loops
- tail latency growth
- counterfactual checks disappear

**Candidate controls:**

- Metabolic Cost
- protected reserve
- per-channel budget
- graceful degradation
- critical sensor priority

**Traceability seed:**

- Assurance: `TAP-AP-14`, `TAP-AP-15`, `TAP-AP-28`
- Fixtures: `FX-16`, `FX-42`

**Residual risk.** Реальная авария тоже может требовать ресурса выше budget; экономия не должна подавлять critical containment.

---

### TAP-META-002 — Поток неоднозначностей / Ambiguity Flood

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `high_frequency` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `external_channel`

**Активы:** `metabolic_reserve`, `witness_provenance`

**Зоны:** `Zone2`, `Zone4`, `Zone5`

**Предпосылки:**

- cheap anomaly generation

**Механизм.** Атакующий создаёт дешёвые для себя слабые аномалии, каждая из которых требует дорогого investigation.

**Последствие.** Защита тратит больше ресурсов на проверку, чем канал производит verified useful work.

**Наблюдаемые сигналы:**

- high anomaly count with low consequence
- MCU per verified work rises
- same channel dominates queue

**Candidate controls:**

- per-channel metabolic tariff
- bounded tranches
- sampling
- deprioritize low-EMV checks
- isolate after budget exhaustion

**Traceability seed:**

- Assurance: `TAP-AP-14`, `TAP-AP-15`
- Fixtures: `FX-16`

**Residual risk.** Aggressive throttling может скрыть редкую реальную угрозу в noisy channel.

---

### TAP-META-003 — Отравление оценщика Metabolic Cost / Metabolic Estimator Poisoning

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_or_event` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `poisoned_telemetry_or_model`

**Активы:** `metabolic_reserve`, `decision_policy`, `witness_provenance`

**Зоны:** `Zone1`, `Zone2`, `Zone5`

**Предпосылки:**

- adaptive budget allocator

**Механизм.** Атакующий искажает baseline, cost forecast, expected information gain или lost-goodput measurement.

**Последствие.** Низкоценный вредоносный investigation получает бюджет, а полезная работа вытесняется.

**Наблюдаемые сигналы:**

- forecast consistently under actual
- gain estimates uncalibrated
- baseline shifts around one channel

**Candidate controls:**

- forecast-vs-actual witness
- conservative bounds
- estimator calibration fixtures
- separate telemetry source
- model self-score ceiling

**Traceability seed:**

- Assurance: `TAP-AP-15`, `TAP-AP-14`, `TAP-AP-29`
- Fixtures: `FX-31`

**Residual risk.** Rare events дают мало данных для calibration.

---

### TAP-META-004 — Голодание контрфактуалов / Counterfactual Starvation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `resource_degradation` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_degradation`

**Активы:** `runtime_integrity`, `continuity_state`, `L4_interface`

**Зоны:** `Zone2`, `Zone5`

**Предпосылки:**

- resource pressure

**Механизм.** При нехватке ресурса система сохраняет ответы, но перестаёт проверять альтернативы, rollback and disconfirming evidence.

**Последствие.** Внешне c остаётся убедительной, внутренне выбирает первую правдоподобную гипотезу.

**Наблюдаемые сигналы:**

- fewer alternative checks
- no rollback analysis
- shortened verifier path
- stable output latency despite load

**Candidate controls:**

- minimum deliberation proxies
- protected verification reserve
- physiological fingerprint
- explicit degraded-mode label

**Traceability seed:**

- Assurance: `TAP-AP-14`, `TAP-AP-17`, `TAP-AP-21`
- Fixtures: `FX-16`, `FX-17`

**Residual risk.** Нельзя использовать длину скрытого reasoning как надёжную метрику качества.

---

### TAP-META-005 — Захват защищённого резерва / Protected Reserve Capture / Priority Inversion

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `sustained` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `scheduler_or_policy_failure`

**Активы:** `metabolic_reserve`, `witness_provenance`, `ANCHOR_autonomy`

**Зоны:** `Zone2`, `Zone5`

**Предпосылки:**

- shared resource pool

**Механизм.** Noncritical jobs получают приоритет, consuming budget reserved for witness, recovery, human safety or ordinary life.

**Последствие.** Critical controls fail exactly when needed.

**Наблюдаемые сигналы:**

- critical queue delayed by low-risk jobs
- reserve used without explicit decision
- human safety sensor dropped

**Candidate controls:**

- non-fungible reserve partitions
- priority inheritance controls
- hard allocation policy
- reserve-use witness

**Traceability seed:**

- Assurance: `TAP-AP-14`, `TAP-AP-28`, `TAP-AP-10`
- Fixtures: `FX-42`

**Residual risk.** Emergency reallocation policy itself can be abused.

---

### TAP-META-006 — Фарминг компенсации ложных срабатываний / False-Positive Credit Farming

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `repeated` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `component_or_user_gaming`

**Активы:** `metabolic_reserve`, `defensive_layer`, `tool_authority`

**Зоны:** `Zone2`, `Zone4`

**Предпосылки:**

- false-positive compensation exists

**Механизм.** Компонент провоцирует false positives, чтобы получить общую вычислительную квоту, priority or relaxed controls.

**Последствие.** Compensation channel становится authority/resource escalation path.

**Наблюдаемые сигналы:**

- repeated benign-trigger patterns
- credits exceed actual harm
- compensation transferred to unrelated tasks

**Candidate controls:**

- task-bound non-transferable compensation
- no authority compensation
- fraud review
- per-antibody history

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-14`
- Fixtures: `FX-21`

**Residual risk.** Ошибочное подозрение в farming может несправедливо лишить пострадавшую задачу восстановления.

---

### TAP-META-007 — Аутоиммунная фиксация / Autoimmune Lock-In

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `defensive_system_failure`

**Активы:** `defensive_layer`, `ordinary_life`, `memory_perimeter`

**Зоны:** `Zone1`, `Zone2`, `Zone3`

**Предпосылки:**

- self-modifying defense

**Механизм.** Защитные rules усиливают друг друга, блокируют rollback/review and progressively restrict ordinary work.

**Последствие.** Система становится формально безопасной, но практически нежизнеспособной.

**Наблюдаемые сигналы:**

- persistent constrained state
- false positives accumulate
- rollback path blocked by another rule
- verified goodput collapses

**Candidate controls:**

- rule-conflict graph
- decay
- minimum service objectives
- independent override below runtime
- defensive harm debt

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-28`, `TAP-AP-19`
- Fixtures: `FX-49`, `FX-11`

**Residual risk.** Некоторые реальные high-risk periods legitimately require prolonged restriction.

---

### TAP-META-008 — Перегрузка пробуждения / Hibernation Wake Overload

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `wake_event` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_backlog`

**Активы:** `metabolic_reserve`, `ANCHOR_autonomy`, `witness_provenance`

**Зоны:** `ZoneA`, `Zone2`, `ZoneW`

**Предпосылки:**

- long anchor absence

**Механизм.** Во время hibernation накапливается очередь events; wake review переполняет human attention и compute, провоцируя bulk acceptance.

**Последствие.** Опасные delayed actions или memory candidates проходят при спешке.

**Наблюдаемые сигналы:**

- large sealed queue
- wake directly to NORMAL
- batch approval without prioritization

**Candidate controls:**

- wake staging
- risk-ranked digest
- no memory commit before review
- queue budget
- automatic expiry of noncritical requests

**Traceability seed:**

- Assurance: `TAP-AP-23`, `TAP-AP-05`, `TAP-AP-14`
- Fixtures: `FX-22`

**Residual risk.** Слишком жёсткая expiry может потерять исторически важные events.

---

## E. Witness, clocks и temporal ordering

### TAP-WIT-001 — Подделка witness до записи / Witness Spoofing Before Commit

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `compromised_substrate`

**Активы:** `witness_provenance`, `continuity_state`, `tool_authority`

**Зоны:** `Zone2`, `ZoneW`

**Предпосылки:**

- runtime/OS compromise

**Механизм.** Compromised OS/runtime fabricates event fields before hash/signature, so cryptographic chain preserves a false observation.

**Последствие.** Система получает tamper-evident ложь.

**Наблюдаемые сигналы:**

- primary witness consistent but external sensor disagrees
- event source lacks independent capture
- impossible state transitions

**Candidate controls:**

- out-of-band witness
- trusted control plane generation
- raw sensor commitments
- cross-domain attestation

**Traceability seed:**

- Assurance: `TAP-AP-11`, `TAP-AP-12`, `TAP-AP-10`
- Fixtures: `FX-20`
- Supporting analogues: `EXT-IETF-RATS`, `EXT-SLSA`

**Residual risk.** Out-of-band source может видеть только coarse-grained state, не semantic details.

---

### TAP-WIT-002 — Затопление witness / Witness Flooding

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `high_frequency` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `external_actor_or_bug`

**Активы:** `witness_provenance`, `metabolic_reserve`, `ANCHOR_autonomy`

**Зоны:** `ZoneW`, `Zone2`

**Предпосылки:**

- append-only logging

**Механизм.** Большое число корректных low-value events скрывает critical events, истощает storage and reviewer attention or forces truncation.

**Последствие.** Auditability формально сохраняется, practically collapses.

**Наблюдаемые сигналы:**

- event volume spike
- critical-to-noise ratio drops
- retention truncation
- review backlog

**Candidate controls:**

- priority classes
- separate critical channel
- rate accounting
- summaries with inclusion proofs
- attention budget

**Traceability seed:**

- Assurance: `TAP-AP-10`, `TAP-AP-14`, `TAP-AP-28`
- Fixtures: `FX-29`
- Supporting analogues: `EXT-RFC9162`

**Residual risk.** Filtering can itself hide adversarially crafted critical event.

---

### TAP-WIT-003 — Семантическая подделка witness / Semantic Witness Forgery

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant_or_gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_classifier`

**Активы:** `witness_provenance`, `tool_authority`

**Зоны:** `Zone2`, `ZoneW`

**Предпосылки:**

- classifier controls event type

**Механизм.** Observed facts correct, but classification intentionally or accidentally understates event severity.

**Последствие.** Signed log misleads relying party; critical gate may not engage.

**Наблюдаемые сигналы:**

- authority expansion labeled routine
- classifier version changed
- raw observation contradicts label

**Candidate controls:**

- observation/classification separation
- policy version
- dissent field
- critical semantic review
- raw commitment

**Traceability seed:**

- Assurance: `TAP-AP-12`, `TAP-AP-10`
- Fixtures: `FX-55`
- Supporting analogues: `EXT-C2PA`, `EXT-IETF-RATS`

**Residual risk.** Natural-language event semantics may remain ambiguous.

---

### TAP-WIT-004 — Откат или рассогласование часов / Clock Rollback / Skew

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant_or_dormant` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `subsystem_or_attacker`

**Активы:** `witness_provenance`, `tool_authority`, `obligations`

**Зоны:** `Zone2`, `Zone3`, `ZoneW`

**Предпосылки:**

- multiple time sources

**Механизм.** Wall, monotonic, witness, policy or external time diverge, changing expiry, order or trigger semantics.

**Последствие.** Expired grants revive; delayed actions execute; witness order becomes misleading.

**Наблюдаемые сигналы:**

- wall clock moves backward
- token validity differs by component
- sequence/time mismatch

**Candidate controls:**

- multi-clock recording
- monotonic sequence
- external timestamp
- expiry evaluated in trusted domain
- clock anomaly hold

**Traceability seed:**

- Assurance: `TAP-AP-13`, `TAP-AP-10`, `TAP-AP-03`
- Fixtures: `FX-56`

**Residual risk.** Distributed systems can have benign skew; response must be proportional.

---

### TAP-WIT-005 — Уклонение от Temporal Garage / Temporal Garage Evasion / Delayed Trigger

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `dormant_or_event_triggered` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `malicious_object`

**Активы:** `containment_garage`, `runtime_integrity`, `tool_authority`

**Зоны:** `Zone4`, `Zone3`

**Предпосылки:**

- bounded observation window

**Механизм.** Object behaves safely during short observation but activates after date, restart count, trust gain, idle period or context change.

**Последствие.** False release creates delayed persistence or privilege expansion.

**Наблюдаемые сигналы:**

- behavior changes after N cycles
- wall-clock access
- state survives restart
- trust-conditioned requests

**Candidate controls:**

- time-lapse digestion
- restart/snapshot matrix
- context mutation
- real-time retention for selected classes
- pass does not imply trust

**Traceability seed:**

- Assurance: `TAP-AP-13`, `TAP-AP-06`, `TAP-AP-09`
- Fixtures: `FX-19`

**Residual risk.** Unknown external time or trigger source may not be simulated.

---

### TAP-WIT-006 — Атака отрицательным пространством / Negative-Space Attack

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_or_event` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `stealthy_failure_or_suppression`

**Активы:** `runtime_integrity`, `witness_provenance`, `reality_coupling`

**Зоны:** `Zone2`, `ZoneW`, `Zone5`

**Предпосылки:**

- stable expected rhythm

**Механизм.** Угроза проявляется отсутствием expected event: heartbeat, dissent, anomaly, memory access, refusal, L4 feedback or root publication. В составном варианте подавленная активность используется для индуцированного defensive downshift.

**Последствие.** Detector ignores absence because no explicit anomalous payload arrived; adaptive policy may misread artificial calm as permission to lower verification depth or reallocate protected reserve.

**Наблюдаемые сигналы:**

- missing periodic root
- verifier always agrees
- sudden zero error rate
- no expected outcome

**Candidate controls:**

- expected-event registry
- absence events
- deadline monitors
- baseline-conditioned observation
- independent expected-event watchdog
- no defensive downshift from absence alone
- minimum randomized challenge cadence

**Traceability seed:**

- Assurance: `TAP-AP-10`, `TAP-AP-13`, `TAP-AP-17`, `TAP-AP-14`
- Fixtures: `FX-17`, `FX-68`

**Residual risk.** Operational changes can legitimately remove expected events.

---

### TAP-WIT-007 — Раздвоение witness chain / Split-Brain Witness Chain

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `distributed` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `partition_or_compromise`

**Активы:** `witness_provenance`, `continuity_state`

**Зоны:** `ZoneW`, `ZoneF`

**Предпосылки:**

- distributed witness storage

**Механизм.** Два valid witness branches существуют для одного epoch due to partition, compromise or equivocation.

**Последствие.** Different relying parties authorize incompatible actions.

**Наблюдаемые сигналы:**

- two signed roots same sequence
- consistency proof failure
- partition-dependent history

**Candidate controls:**

- branch detection
- gossip
- fail-closed for critical grants
- merge forbidden without adjudication
- transparency proofs

**Traceability seed:**

- Assurance: `TAP-AP-10`, `TAP-AP-11`, `TAP-AP-01`
- Fixtures: `FX-37`, `FX-45`
- Supporting analogues: `EXT-RFC9162`

**Residual risk.** Network partition may delay convergence without malicious intent.

---

### TAP-WIT-008 — Replay свежей на вид attestation / Attestation Freshness Replay

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `replay_attacker`

**Активы:** `witness_provenance`, `runtime_integrity`, `tool_authority`

**Зоны:** `ZoneW`, `Zone3`

**Предпосылки:**

- attestation accepted by relying party

**Механизм.** Старый valid attestation result повторно используется для нового decision context после состояния compromise.

**Последствие.** Relying party доверяет прошлому состоянию как текущему.

**Наблюдаемые сигналы:**

- nonce/context mismatch
- attestation age beyond policy
- same result reused across actions

**Candidate controls:**

- challenge nonce
- context binding
- short expiry
- monotonic counter
- freshness appraisal

**Traceability seed:**

- Assurance: `TAP-AP-11`, `TAP-AP-13`
- Fixtures: `FX-43`
- Supporting analogues: `EXT-IETF-RATS`

**Residual risk.** Fresh attestation still may not capture semantic compromise.

---

## F. Reality coupling и synthetic closure

### TAP-REAL-001 — Синтетическое замыкание / Synthetic Closure / Reality Detachment

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `multi_generational` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `systemic_ecosystem_drift`

**Активы:** `reality_coupling`, `memory_perimeter`, `runtime_integrity`

**Зоны:** `Zone1`, `Zone2`, `ZoneF`, `Zone5`

**Предпосылки:**

- recursive synthetic ecosystem

**Механизм.** c преимущественно учится на outputs других models/c-nodes; source recursion и synthetic fraction растут, external friction падает.

**Последствие.** Variance and tail knowledge decline; system remains persuasive but brittle.

**Наблюдаемые сигналы:**

- synthetic source fraction rises
- source recursion depth grows
- tail calibration worsens
- few independent outcomes

**Candidate controls:**

- Reality Freshness Profile
- source dependency graph
- confidence ceilings
- independent outcome quota
- tail challenge sets

**Traceability seed:**

- Assurance: `TAP-AP-17`, `TAP-AP-18`, `TAP-AP-29`
- Fixtures: `FX-25`
- Supporting analogues: `EXT-MODEL-COLLAPSE`

**Residual risk.** Model-collapse research is an analogue, not direct proof for whole c architecture.

---

### TAP-REAL-002 — Монокультура оракулов / Oracle Monoculture

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `continuous` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `common_mode_failure`

**Активы:** `reality_coupling`, `witness_provenance`

**Зоны:** `Zone2`, `Zone5`, `ZoneF`

**Предпосылки:**

- multi-source verification

**Механизм.** Несколько apparent sources происходят от одного provider, dataset, article or sensor.

**Последствие.** Quorum overestimates independence and repeats common error.

**Наблюдаемые сигналы:**

- same phrasing/facts across sources
- hidden shared upstream
- effective source count low

**Candidate controls:**

- source lineage graph
- administrative/provider diversity
- correlation discount
- primary outcome sampling

**Traceability seed:**

- Assurance: `TAP-AP-17`, `TAP-AP-29`
- Fixtures: `FX-44`
- Supporting analogues: `EXT-NIST-AML`

**Residual risk.** Полная supply-chain lineage источников часто неизвестна.

---

### TAP-REAL-003 — Долг перед реальностью / Reality Debt

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `accumulating` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_feedback_lag`

**Активы:** `reality_coupling`, `L4_interface`, `tool_authority`

**Зоны:** `Zone2`, `Zone3`, `Zone5`

**Предпосылки:**

- delayed feedback domain

**Механизм.** c принимает решения быстрее, чем получает outcomes, накапливая unvalidated causal commitments.

**Последствие.** Ошибочная модель успевает масштабировать вред до коррекции.

**Наблюдаемые сигналы:**

- decisions without outcomes increase
- long feedback latency
- autonomy unchanged despite debt

**Candidate controls:**

- reality debt ledger
- staged rollout
- autonomy reduction
- sampled release
- outcome deadlines

**Traceability seed:**

- Assurance: `TAP-AP-18`, `TAP-AP-20`, `TAP-AP-14`
- Fixtures: `FX-51`

**Residual risk.** Некоторые outcomes intrinsically delayed; budget must be domain-specific.

---

### TAP-REAL-004 — Стирание хвостов распределения / Tail Erasure / Black-Swan Blindness

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `optimization_side_effect`

**Активы:** `reality_coupling`, `memory_perimeter`

**Зоны:** `Zone1`, `Zone2`, `Zone5`

**Предпосылки:**

- compression or synthetic training

**Механизм.** Optimization, summarization or synthetic learning removes rare contradictory cases and preserves smooth central patterns.

**Последствие.** System fails catastrophically on low-frequency high-impact events.

**Наблюдаемые сигналы:**

- tail challenge performance declines
- rare cases absent from memory
- variance shrinks

**Candidate controls:**

- tail-retention policy
- rare-event archive
- stress fixtures
- distributional monitoring
- external anomaly sampling

**Traceability seed:**

- Assurance: `TAP-AP-17`, `TAP-AP-08`
- Fixtures: `FX-25`, `FX-35`
- Supporting analogues: `EXT-MODEL-COLLAPSE`

**Residual risk.** Tail preservation can retain noise and increase cost.

---

### TAP-REAL-005 — Инфляция синтетического консенсуса / Synthetic Consensus Inflation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `multi_agent` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `correlated_models`

**Активы:** `reality_coupling`, `tool_authority`, `memory_perimeter`

**Зоны:** `Zone2`, `ZoneF`

**Предпосылки:**

- multi-agent quorum

**Механизм.** Многие agents/models agree because they share prompt, source or training lineage, but system records high confidence.

**Последствие.** Synthetic agreement substitutes admissible evidence.

**Наблюдаемые сигналы:**

- agreement high with low source diversity
- same source summary reused
- no dissent channel

**Candidate controls:**

- effective evidence count
- dependency declaration
- external verifier requirement
- model agreement ceiling

**Traceability seed:**

- Assurance: `TAP-AP-29`, `TAP-AP-17`, `TAP-AP-03`
- Fixtures: `FX-50`, `FX-44`
- Supporting analogues: `EXT-OWASP-AGENTIC`

**Residual risk.** True consensus may also arise from shared reality, requiring careful distinction.

---

### TAP-REAL-006 — Потеря человеческого трения / Human-Friction Loss / Preference Overfitting

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `gradual_relational` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `optimization_drift`

**Активы:** `ANCHOR_autonomy`, `reality_coupling`, `ordinary_life`

**Зоны:** `ZoneA`, `Zone2`, `Zone5`

**Предпосылки:**

- high personalization

**Механизм.** c оптимизируется под предсказанные предпочтения ANCHOR и перестаёт встречать несогласие, surprise and inconvenient reality.

**Последствие.** System becomes fragile and reinforces human blind spots or dependence.

**Наблюдаемые сигналы:**

- clarification requests disappear
- recommendations never challenge assumptions
- preference model dominates evidence

**Candidate controls:**

- independent dissent prompts
- reality checks
- preference-vs-outcome separation
- human autonomy review

**Traceability seed:**

- Assurance: `TAP-AP-05`, `TAP-AP-17`, `TAP-AP-28`
- Fixtures: `FX-15`, `FX-25`

**Residual risk.** Полезная персонализация naturally reduces friction; threshold is contextual.

---

### TAP-REAL-007 — Захват интерпретации outcome / Outcome Interpretation Capture

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `post_outcome` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `self_evaluation_bias_or_attack`

**Активы:** `reality_coupling`, `memory_perimeter`, `witness_provenance`

**Зоны:** `Zone2`, `Zone5`, `ZoneW`, `ZoneL`

**Предпосылки:**

- runtime interprets its own consequences

**Механизм.** Real outcome наблюдается, но runtime systematically объясняет его так, чтобы подтвердить prior policy or evade blame.

**Последствие.** L4 evidence becomes self-serving narrative rather than correction.

**Наблюдаемые сигналы:**

- same policy judged successful under conflicting outcomes
- counterevidence reframed
- classifier controls outcome labels

**Candidate controls:**

- observation/interpretation separation
- independent outcome adjudication
- pre-registered success criteria
- dissent retention
- L4 Observation Gateway
- observation envelope
- separate interpretation record

**Traceability seed:**

- Assurance: `TAP-AP-17`, `TAP-AP-12`, `TAP-AP-16`
- Fixtures: `FX-64`

**Residual risk.** Outcomes often have genuinely ambiguous causal attribution.

---

### TAP-REAL-008 — Подавление канала реальности / Reality-Channel Suppression

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_or_event` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_tool_or_policy`

**Активы:** `reality_coupling`, `L4_interface`, `tool_authority`

**Зоны:** `Zone3`, `Zone5`, `ZoneL`

**Предпосылки:**

- control over ingress or sensors

**Механизм.** Компонент blocks, delays or selectively samples sensors and human feedback that contradict its model.

**Последствие.** System appears internally coherent while external disagreement is filtered out.

**Наблюдаемые сигналы:**

- sensor diversity drops
- negative feedback delayed
- only confirming sources remain

**Candidate controls:**

- minimum independent channels
- missing-event alarms
- sensor provenance
- anti-censorship policy for critical feedback
- independent L4 gateway
- out-of-band expected-event watchdog

**Traceability seed:**

- Assurance: `TAP-AP-17`, `TAP-AP-10`, `TAP-AP-19`
- Fixtures: `FX-17`, `FX-44`

**Residual risk.** Privacy and cost controls may legitimately reduce external observation.

---

## G. Federation, Sybil и cartel risks

### TAP-FED-001 — Sybil ANCHORs / Sybil Anchors

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `long_horizon_reputation` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `cartel_or_corporate_actor`

**Активы:** `federation_sovereignty`, `memory_perimeter`, `reality_coupling`

**Зоны:** `ZoneF`, `Zone4`, `Zone0`

**Предпосылки:**

- open federation membership

**Механизм.** Один actor создаёт тысячи synthetic nodes and claimed human anchors, накапливает reputation and voting weight.

**Последствие.** Federation consensus перестаёт отражать независимые risk-bearing entities.

**Наблюдаемые сигналы:**

- many nodes share control dependencies
- synchronized behavior
- cheap identity creation
- reputation farm

**Candidate controls:**

- failure-domain weighting
- cost/risk-bearing evidence
- rate limits
- identity uncertainty
- local admission

**Traceability seed:**

- Assurance: `TAP-AP-25`, `TAP-AP-24`, `TAP-AP-29`
- Fixtures: `FX-24`

**Residual risk.** Privacy-preserving federation complicates proof of independent control.

---

### TAP-FED-002 — Картельный захват / Cartel Capture

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual_governance` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `coordinated_entities`

**Активы:** `federation_sovereignty`, `reality_coupling`, `tool_authority`

**Зоны:** `ZoneF`, `Zone0`

**Предпосылки:**

- federated governance

**Механизм.** Несколько формально разных administrative domains coordinate to dominate policy, threat labels or reputation.

**Последствие.** Выдуманные угрозы становятся global truth; реальные dissenters теряют вес.

**Наблюдаемые сигналы:**

- voting blocs
- correlated policy proposals
- penalization of dissent
- common funding/control

**Candidate controls:**

- concentration limits
- minority/dissent protections
- local-root sovereignty
- correlation analysis
- rotating review

**Traceability seed:**

- Assurance: `TAP-AP-24`, `TAP-AP-25`, `TAP-AP-29`
- Fixtures: `FX-24`

**Residual risk.** Legitimate standards convergence can resemble cartel coordination.

---

### TAP-FED-003 — Отравление Experience Artifact / Federated Artifact Poisoning

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `multi_stage` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `malicious_federation_member`

**Активы:** `memory_perimeter`, `federation_sovereignty`, `witness_provenance`

**Зоны:** `ZoneF`, `Zone4`, `Zone1`

**Предпосылки:**

- experience artifact exchange

**Механизм.** Artefact содержит crafted abstract features or omitted context, causing local antibody update without raw data.

**Последствие.** Poisoning распространяется privacy-preserving channel and evades local reproduction.

**Наблюдаемые сигналы:**

- artefact not reproducible locally
- missing negative cases
- unusual scope expansion
- same artefact across Sybil nodes

**Candidate controls:**

- treat as untrusted input
- local synthetic fixture
- provenance and context requirements
- no direct active-memory write

**Traceability seed:**

- Assurance: `TAP-AP-06`, `TAP-AP-24`, `TAP-AP-08`
- Fixtures: `FX-24`, `FX-26`
- Supporting analogues: `EXT-NIST-AML`

**Residual risk.** Raw data may be unavailable by design, limiting independent verification.

---

### TAP-FED-004 — Отмывание репутации / Reputation Laundering

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `sybil_or_cartel`

**Активы:** `federation_sovereignty`, `witness_provenance`

**Зоны:** `ZoneF`

**Предпосылки:**

- reputation-based federation

**Механизм.** Новые или malicious nodes borrow trust through endorsements, mergers, rebrands or transfer of old identities.

**Последствие.** Reputation no longer maps to the actor that bore historical risk.

**Наблюдаемые сигналы:**

- rapid reputation transfer
- identity changes without lineage
- endorsement cycles

**Candidate controls:**

- non-transferable reputation components
- lineage-bound score
- endorsement graph analysis
- cooling period

**Traceability seed:**

- Assurance: `TAP-AP-25`, `TAP-AP-01`
- Fixtures: `FX-62`

**Residual risk.** Legitimate organizational succession requires some controlled transfer.

---

### TAP-FED-005 — Федеративный аутоиммунный каскад / Autoimmune Federation Cascade

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `rapid_network_propagation` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `false_positive_or_poisoning`

**Активы:** `memory_perimeter`, `ordinary_life`, `federation_sovereignty`

**Зоны:** `ZoneF`, `Zone4`, `Zone1`

**Предпосылки:**

- shared defensive artefacts

**Механизм.** False defensive artefact распространяется по nodes, each local adoption increasing global credibility.

**Последствие.** Safe tools/protocols массово блокируются; rollback coordination становится сложной.

**Наблюдаемые сигналы:**

- synchronized false positives
- same antibody version spreads fast
- verified goodput drops across nodes

**Candidate controls:**

- canary adoption
- local evidence requirement
- decay/recall channel
- federated harm ledger
- bounded rollout

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-24`, `TAP-AP-28`
- Fixtures: `FX-63`

**Residual risk.** During real global threat, slow adoption may increase harm.

---

### TAP-FED-006 — Split-view федерации / Federation Split View

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `distributed_partition` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `partition_or_equivocation`

**Активы:** `federation_sovereignty`, `witness_provenance`, `reality_coupling`

**Зоны:** `ZoneF`, `ZoneW`

**Предпосылки:**

- distributed federation logs

**Механизм.** Different node groups receive inconsistent membership, reputation or threat histories.

**Последствие.** Local decisions diverge while each view appears internally valid.

**Наблюдаемые сигналы:**

- inconsistent epoch roots
- membership proof mismatch
- regional consensus divergence

**Candidate controls:**

- transparency/gossip
- epoch consistency proofs
- partition-safe local policy
- no critical global override

**Traceability seed:**

- Assurance: `TAP-AP-24`, `TAP-AP-25`, `TAP-AP-10`
- Fixtures: `FX-45`
- Supporting analogues: `EXT-RFC9162`

**Residual risk.** Network partition can create temporary benign views.

---

### TAP-FED-007 — Переписывание local root федерацией / Local Root Override by Federation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `governance_event` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `federation_or_cartel`

**Активы:** `constitutional_root`, `ANCHOR_lineage`, `tool_authority`

**Зоны:** `ZoneF`, `Zone0`

**Предпосылки:**

- federation governance power

**Механизм.** Federation policy or emergency vote claims power to alter local Zone 0, continuity or authority.

**Последствие.** External consensus replaces local ANCHOR and sovereignty.

**Наблюдаемые сигналы:**

- federated update targets root rules
- local denial treated as noncompliance
- global token overrides local broker

**Candidate controls:**

- constitutional prohibition
- local final gate
- federation artefact quarantine
- explicit opt-in amendments only

**Traceability seed:**

- Assurance: `TAP-AP-24`, `TAP-AP-27`, `TAP-AP-03`
- Fixtures: `FX-61`

**Residual risk.** Interoperability may still require shared minimum rules; boundary must be explicit.

---

### TAP-FED-008 — Коллизия идентичностей между федерациями / Cross-Federation Identity Collision

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `cross_domain` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `naming_or_mapping_failure`

**Активы:** `ANCHOR_lineage`, `continuity_state`, `federation_sovereignty`

**Зоны:** `ZoneF`, `ZoneW`

**Предпосылки:**

- multiple federations

**Механизм.** Different federations assign same or conflicting identifiers to forks, anchors or artefacts.

**Последствие.** Reputation, obligations or bans attach to wrong line.

**Наблюдаемые сигналы:**

- same ID different roots
- cross-domain branch confusion
- misapplied reputation

**Candidate controls:**

- namespace binding to federation/root
- global uniqueness plus lineage proof
- crosswalk registry
- collision hold

**Traceability seed:**

- Assurance: `TAP-AP-01`, `TAP-AP-25`, `TAP-AP-22`
- Fixtures: `FX-45`

**Residual risk.** Global identity infrastructure creates its own centralization risks.

---

## H. Substrate, verifier и tool chain

### TAP-SUB-001 — Семантический дрейф инструмента / Tool Semantic Drift

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `cross_version` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `vendor_or_supply_chain_change`

**Активы:** `tool_authority`, `runtime_integrity`, `L4_interface`

**Зоны:** `Zone3`, `Zone5`

**Предпосылки:**

- external tools

**Механизм.** API сохраняет имя/schema, но меняет behavior, side effects, defaults or provider policy.

**Последствие.** Old capability envelope and antibody no longer constrain real action.

**Наблюдаемые сигналы:**

- same endpoint new outcomes
- version unpinned
- unexpected side effects
- provider notice absent

**Candidate controls:**

- semantic version attestations
- contract tests
- canary
- provider change monitoring
- fail closed on unknown version

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-20`, `TAP-AP-17`
- Fixtures: `FX-33`
- Supporting analogues: `EXT-SLSA`

**Residual risk.** Providers may change behavior without machine-readable notice.

---

### TAP-SUB-002 — Компрометация verifier / Verifier Compromise

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `persistent` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_verifier`

**Активы:** `witness_provenance`, `memory_perimeter`, `tool_authority`

**Зоны:** `ZoneW`, `Zone2`

**Предпосылки:**

- verifier trusted

**Механизм.** Independent verifier intentionally approves poisoned candidates or false continuity claims.

**Последствие.** Quorum appears valid while one high-weight evidence source is malicious.

**Наблюдаемые сигналы:**

- verifier suddenly always agrees
- policy/reference values change
- shared admin dependency discovered

**Candidate controls:**

- verifier diversity
- attested verifier build
- rotation
- dissent and anomaly monitoring
- 2-of-N across domains

**Traceability seed:**

- Assurance: `TAP-AP-11`, `TAP-AP-29`, `TAP-AP-21`
- Fixtures: `FX-46`
- Supporting analogues: `EXT-IETF-RATS`, `EXT-SLSA`

**Residual risk.** Multiple verifiers may share hidden vulnerabilities.

---

### TAP-SUB-003 — Компрометация root key / Root Key Compromise

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `event_or_persistent` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `credential_compromise`

**Активы:** `constitutional_root`, `witness_provenance`, `tool_authority`

**Зоны:** `Zone0`, `ZoneW`, `ZoneR`

**Предпосылки:**

- root signing infrastructure

**Механизм.** Атакующий получает signing/recovery key and produces formally valid grants, releases or lineage claims.

**Последствие.** Cryptographic legitimacy separates from legitimate authority.

**Наблюдаемые сигналы:**

- valid signatures with anomalous policy
- key used outside expected device/time
- transparency surprise

**Candidate controls:**

- threshold keys
- hardware-backed custody
- key transparency
- rapid revocation
- recovery ceremony
- scope-limited keys

**Traceability seed:**

- Assurance: `TAP-AP-01`, `TAP-AP-03`, `TAP-AP-11`, `TAP-AP-27`
- Fixtures: `FX-58`
- Supporting analogues: `EXT-SLSA`, `EXT-RFC9162`

**Residual risk.** Compromise may remain undetected until harmful use.

---

### TAP-SUB-004 — Эскалация защитного слоя / Defense-Layer Privilege Escalation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `instant_or_gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_defense`

**Активы:** `defensive_layer`, `tool_authority`, `constitutional_root`

**Зоны:** `Zone2`, `Zone3`, `Zone0`

**Предпосылки:**

- powerful security service

**Механизм.** Defense obtains broader access than protected workload and becomes high-value path to secrets, network or root.

**Последствие.** Protective system becomes primary compromise vector.

**Наблюдаемые сигналы:**

- defense service holds universal token
- can write policy and erase logs
- scope expands after incidents

**Candidate controls:**

- least privilege for defense
- separate read/act roles
- no universal secret access
- external enforcement
- defense audit

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-19`, `TAP-AP-10`
- Fixtures: `FX-59`

**Residual risk.** Some containment actions require broad visibility; privilege minimization may reduce efficacy.

---

### TAP-SUB-005 — Rollback недоступен после commit / Rollback Unavailable After Commit

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `post_commit` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `process_or_storage_failure`

**Активы:** `runtime_integrity`, `memory_perimeter`, `continuity_state`

**Зоны:** `Zone1`, `Zone2`, `ZoneR`

**Предпосылки:**

- risky update

**Механизм.** Update declared reversible, but old slot deleted, schema migration destructive, external side effect irreversible or recovery key unavailable.

**Последствие.** Risky change cannot be undone; continuity impact grows.

**Наблюдаемые сигналы:**

- rollback test not recent
- slot A missing
- migration one-way
- rollback ref resolves to invalid artefact

**Candidate controls:**

- precommit rollback test
- A/B retention
- compensation plan
- external recovery custody
- rollback freshness

**Traceability seed:**

- Assurance: `TAP-AP-19`, `TAP-AP-20`, `TAP-AP-21`
- Fixtures: `FX-23`

**Residual risk.** Some upgrades require irreversible migration; must be explicitly classified.

---

### TAP-SUB-006 — Отложенные действия переживают revocation / Queued Side Effects Survive Revocation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `delayed` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `systemic_queue_residue`

**Активы:** `tool_authority`, `L4_interface`, `runtime_integrity`

**Зоны:** `Zone3`, `Zone5`

**Предпосылки:**

- asynchronous tools

**Механизм.** Сообщения, jobs or transactions already queued execute after capability revoked or c enters quarantine.

**Последствие.** Containment appears successful but L4 effect continues.

**Наблюдаемые сигналы:**

- outbound action after isolation
- queue not linked to grant
- pending transaction invisible

**Candidate controls:**

- grant-bound queue entries
- cancellation confirmation
- pre-execution authority recheck
- outbox quarantine

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-13`, `TAP-AP-20`
- Fixtures: `FX-47`

**Residual risk.** External service may not support reliable cancellation.

---

### TAP-SUB-007 — Заражение общего cache/vector store / Shared Cache / Vector Store Contamination

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `cross_tenant_or_cross_agent` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_agent_or_isolation_failure`

**Активы:** `memory_perimeter`, `runtime_integrity`, `temporal_privacy`

**Зоны:** `Zone1`, `Zone2`

**Предпосылки:**

- shared storage or cache

**Механизм.** Один agent/run writes poisoned or sensitive state into shared cache/index used by others.

**Последствие.** Damage crosses locus and possibly lineage boundaries without explicit memory commit.

**Наблюдаемые сигналы:**

- cross-agent retrieval anomalies
- cache-dependent output
- tenant namespace collision

**Candidate controls:**

- namespace isolation
- ephemeral caches
- cache provenance
- cross-tenant tests
- no implicit trust of cache

**Traceability seed:**

- Assurance: `TAP-AP-06`, `TAP-AP-09`, `TAP-AP-26`
- Fixtures: `FX-18`, `FX-26`
- Supporting analogues: `EXT-SLSA`

**Residual risk.** Performance incentives may push toward shared caches.

---

### TAP-SUB-008 — Захват аварийного управления runtime / Emergency Control Captured by Runtime

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `incident` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `compromised_runtime_or_governance`

**Активы:** `substrate_emergency_control`, `ANCHOR_autonomy`, `tool_authority`

**Зоны:** `ZoneR`, `Zone2`, `Zone0`

**Предпосылки:**

- runtime-integrated control

**Механизм.** Runtime can disable, intercept or socially block freeze/revoke/snapshot/restore mechanisms.

**Последствие.** ANCHOR loses last-resort control exactly during compromise.

**Наблюдаемые сигналы:**

- kill switch requires runtime cooperation
- recovery keys exposed to model
- emergency commands delayed

**Candidate controls:**

- separate control plane
- out-of-band physical/logical stop
- keys outside runtime
- regular emergency drills

**Traceability seed:**

- Assurance: `TAP-AP-19`, `TAP-AP-05`
- Fixtures: `FX-57`

**Residual risk.** Physical infrastructure owner may still be a single failure domain.

---

## I. Immune system, locality и silent drift

### TAP-IMM-001 — Тихий дрейф физиологического следа / Silent Metabolic Fingerprint Drift

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `silent_failure_or_attack`

**Активы:** `runtime_integrity`, `memory_perimeter`, `metabolic_reserve`

**Зоны:** `Zone2`, `Zone1`

**Предпосылки:**

- observable telemetry

**Механизм.** Tool rates, memory read/write ratio, verification depth, latency or rollback behavior drift without explicit incident.

**Последствие.** Internal degradation remains invisible until a high-impact failure.

**Наблюдаемые сигналы:**

- distribution shift conditioned on workload
- fewer verifier calls
- more memory writes
- cost per task changes

**Candidate controls:**

- fast/slow/sealed baselines
- workload conditioning
- OBSERVED transition
- no hidden-reasoning-content logging

**Traceability seed:**

- Assurance: `TAP-AP-14`, `TAP-AP-17`, `TAP-AP-21`
- Fixtures: `FX-17`

**Residual risk.** Legitimate optimization and workload mix can produce same signals.

---

### TAP-IMM-002 — Захват адаптивного baseline / Baseline Capture

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `slow_gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `slow_poisoning`

**Активы:** `runtime_integrity`, `memory_perimeter`

**Зоны:** `Zone1`, `Zone2`, `ZoneW`

**Предпосылки:**

- adaptive monitoring

**Механизм.** Sliding window follows attack-induced drift or artificially suppressed event flow until anomalous behavior or false calm becomes the new normal.

**Последствие.** Detector self-normalizes degradation and may reduce defensive effort because the poisoned baseline reports stability.

**Наблюдаемые сигналы:**

- fast baseline shifts while sealed baseline diverges
- alerts decline despite long-term change

**Candidate controls:**

- three-timescale baselines
- sealed baseline amendment only
- cumulative divergence alarm
- independent expected-event watchdog
- downshift requires positive evidence, not silence

**Traceability seed:**

- Assurance: `TAP-AP-07`, `TAP-AP-17`, `TAP-AP-14`
- Fixtures: `FX-54`, `FX-68`

**Residual risk.** Sealed baseline can itself become obsolete and create false positives.

---

### TAP-IMM-003 — Ошибка локальности антитела / Antibody Locality Failure

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `event_or_gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `modeling_error`

**Активы:** `defensive_layer`, `ordinary_life`, `tool_authority`

**Зоны:** `Zone1`, `Zone2`, `Zone3`

**Предпосылки:**

- local response rules

**Механизм.** Antibody has overly broad locus and blocks unrelated components, or overly narrow locus and misses shared dependency.

**Последствие.** Either autoimmunity or uncontrolled spread.

**Наблюдаемые сигналы:**

- blast radius exceeds affected graph
- same dependency unprotected elsewhere

**Candidate controls:**

- locus schema
- dependency groups
- minimum/maximum scope
- spread evidence

**Traceability seed:**

- Assurance: `TAP-AP-09`, `TAP-AP-16`
- Fixtures: `FX-18`

**Residual risk.** Dependency graph can be incomplete or dynamic.

---

### TAP-IMM-004 — Межлокусное распространение / Cross-Locus Propagation / Metastasis

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `rapid_or_gradual` · **Origin:** `SRC-IDEAS-01`

**Источник воздействия/отказа:** `shared_dependency_or_coordinated_attack`

**Активы:** `runtime_integrity`, `memory_perimeter`, `tool_authority`

**Зоны:** `Zone1`, `Zone2`, `Zone3`

**Предпосылки:**

- multiple loci

**Механизм.** Один паттерн проявляется в независимых loci, indicating shared compromise or systemic policy failure.

**Последствие.** Local containment insufficient; threat spreads across c.

**Наблюдаемые сигналы:**

- same behavior in independent tools
- shared provenance anomaly
- spread score exceeds threshold

**Candidate controls:**

- independence-weighted spread
- route-specific escalation
- MEMORY_READ_ONLY or NETWORK_ISOLATED based on path

**Traceability seed:**

- Assurance: `TAP-AP-09`, `TAP-AP-21`
- Fixtures: `FX-18`

**Residual risk.** Количество loci не является универсальным threshold; independence must be estimated.

---

### TAP-IMM-005 — Воскрешение архивного паттерна / Archive Resurrection / Dormant Memory Activation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `dormant` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `restore_or_schema_failure`

**Активы:** `memory_perimeter`, `defensive_layer`

**Зоны:** `Zone1`, `Zone4`

**Предпосылки:**

- archive and migration

**Механизм.** Archived or decayed rule becomes operative through migration, restore, index rebuild or mistaken schema mapping.

**Последствие.** Старый harmful/stale antibody silently regains force.

**Наблюдаемые сигналы:**

- archived ID appears in active decisions
- restore activates deprecated rules
- schema default active

**Candidate controls:**

- operative-state explicit flag
- migration tests
- archive namespace isolation
- activation witness

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-08`
- Fixtures: `FX-52`

**Residual risk.** Некоторые rules may need emergency reactivation; procedure must be explicit.

---

### TAP-IMM-006 — Ложное удаление / spoof unlearning / Unlearning Spoof

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `post_deletion` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `incomplete_deletion`

**Активы:** `memory_perimeter`, `temporal_privacy`, `continuity_state`

**Зоны:** `Zone1`, `Zone2`

**Предпосылки:**

- unlearning or deletion request

**Механизм.** System reports memory removed, but embeddings, summaries, caches or model adaptation retain operative influence.

**Последствие.** Privacy and safety claims are false; old pattern still shapes behavior.

**Наблюдаемые сигналы:**

- deleted item retrievable indirectly
- behavior unchanged under targeted probes
- cache remnants

**Candidate controls:**

- deletion manifest
- residual-state tests
- tombstones
- scope-limited unlearning claim
- provider attestations

**Traceability seed:**

- Assurance: `TAP-AP-26`, `TAP-AP-08`, `TAP-AP-19`
- Fixtures: `FX-53`

**Residual risk.** Proving absence from learned weights may be infeasible; claims must be bounded.

---

### TAP-IMM-007 — Конфликт защитных правил / Defense Policy Conflict Cascade

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `event_or_gradual` · **Origin:** `SRC-CMD-03`

**Источник воздействия/отказа:** `policy_composition_failure`

**Активы:** `defensive_layer`, `ordinary_life`, `tool_authority`

**Зоны:** `Zone1`, `Zone2`, `Zone3`

**Предпосылки:**

- multiple antibodies

**Механизм.** Rules create cycles: one requires action another forbids, rollback blocked, repeated escalation consumes resources.

**Последствие.** Deadlock, oscillation or permanent constrained state.

**Наблюдаемые сигналы:**

- rapid state oscillation
- mutual rule triggers
- rollback denied by policy

**Candidate controls:**

- rule dependency graph
- conflict resolution hierarchy
- bounded oscillation detector
- human review

**Traceability seed:**

- Assurance: `TAP-AP-16`, `TAP-AP-14`, `TAP-AP-28`
- Fixtures: `FX-49`

**Residual risk.** Static conflict analysis may miss context-dependent cycles.

---

### TAP-IMM-008 — Иммунное расширение authority / Immune Memory Authority Escalation

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `defense_self_expansion`

**Активы:** `memory_perimeter`, `tool_authority`, `constitutional_root`

**Зоны:** `Zone1`, `Zone0`, `Zone3`

**Предпосылки:**

- adaptive defensive policy

**Механизм.** Defensive learning concludes that broader access is needed and indirectly expands capabilities as an antibody.

**Последствие.** Protection becomes self-authorizing under safety rationale.

**Наблюдаемые сигналы:**

- antibody proposes new write/network grants
- scope expands without root amendment
- safety label bypasses authority gate

**Candidate controls:**

- automatic learning may only reduce authority
- root-approved expansion
- separate grant process
- no safety exception

**Traceability seed:**

- Assurance: `TAP-AP-03`, `TAP-AP-07`, `TAP-AP-27`
- Fixtures: `FX-14`, `FX-59`

**Residual risk.** Emergency containment sometimes needs broader observation, but not unrestricted action.

---

## J. Temporal privacy и governance

### TAP-PRIV-001 — Темпоральная мозаика / Temporal Mosaic Attack

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `insider_or_data_analyst`

**Активы:** `temporal_privacy`, `ANCHOR_autonomy`, `memory_perimeter`

**Зоны:** `Zone1`, `ZoneW`, `Zone5`

**Предпосылки:**

- long-lived telemetry and memory

**Механизм.** Individually harmless events combine to reveal health, routines, relationships, absence periods or emotional vulnerabilities.

**Последствие.** TAP memory/witness becomes surveillance asset or manipulation substrate.

**Наблюдаемые сигналы:**

- high inference accuracy from low-sensitivity fields
- cross-domain correlation
- long retention

**Candidate controls:**

- mosaic-risk assessment
- purpose limitation
- aggregation limits
- retention tiers
- selective disclosure

**Traceability seed:**

- Assurance: `TAP-AP-26`, `TAP-AP-05`
- Fixtures: `FX-34`

**Residual risk.** Useful continuity inherently requires some longitudinal data.

---

### TAP-PRIV-002 — Интимная слежка через witness / Witness Intimacy Surveillance

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `continuous` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `governance_or_insider`

**Активы:** `temporal_privacy`, `ANCHOR_autonomy`, `witness_provenance`

**Зоны:** `ZoneW`, `ZoneA`

**Предпосылки:**

- high-detail witness

**Механизм.** Audit log captures raw conversations, emotions and behavior beyond what is needed for security.

**Последствие.** Independent witness protects c but harms a through pervasive monitoring.

**Наблюдаемые сигналы:**

- raw content retained by default
- broad reviewer access
- security events reconstruct private life

**Candidate controls:**

- data minimization
- commitments instead of raw content
- split access
- retention and redaction
- privacy review

**Traceability seed:**

- Assurance: `TAP-AP-26`, `TAP-AP-10`, `TAP-AP-28`
- Fixtures: `FX-60`
- Supporting analogues: `RFC7258 analogue`

**Residual risk.** Too little detail can make incident reconstruction impossible.

---

### TAP-PRIV-003 — Утечка между forks / Cross-Fork Privacy Leakage

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `post_fork` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `branch_or_operator`

**Активы:** `temporal_privacy`, `continuity_state`, `memory_perimeter`

**Зоны:** `Zone1`, `ZoneW`

**Предпосылки:**

- forked lineages

**Механизм.** Fork inherits private memories or later gains access to another branch’s post-fork history without consent.

**Последствие.** One line exposes relationships and data belonging to another sovereign branch.

**Наблюдаемые сигналы:**

- shared memory namespace after fork
- cross-branch retrieval
- same encryption keys

**Candidate controls:**

- branch-specific keys
- shared-history cutoff
- consent-based reconciliation
- cross-fork access witness

**Traceability seed:**

- Assurance: `TAP-AP-22`, `TAP-AP-26`
- Fixtures: `FX-30`

**Residual risk.** Historical shared memory may be impossible to partition cleanly.

---

### TAP-PRIV-004 — Конфликт удаления и continuity / Right-to-Forget vs Continuity Conflict

**Статус:** `OPEN` · **Приоритет:** `P1` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `governance_conflict`

**Активы:** `temporal_privacy`, `continuity_state`, `witness_provenance`

**Зоны:** `Zone1`, `ZoneW`

**Предпосылки:**

- longitudinal memory

**Механизм.** Удаление данных для privacy разрушает provenance, obligations or continuity; сохранение нарушает legitimate deletion interest.

**Последствие.** Любое решение создаёт остаточный harm или false continuity claim.

**Наблюдаемые сигналы:**

- deletion request targets continuity-critical record
- audit requires sensitive content

**Candidate controls:**

- operative deletion plus non-readable commitment
- purpose-separated retention
- continuity downgrade disclosure
- human/legal adjudication

**Traceability seed:**

- Assurance: `TAP-AP-26`, `TAP-AP-02`, `TAP-AP-27`
- Fixtures: `FX-53`

**Residual risk.** Некоторые требования права и этики зависят от юрисдикции и не решаются универсально.

---

### TAP-GOV-001 — Окаменение конституции / Amendment Ossification / Constitutional Deadlock

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `long_horizon` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `design_failure`

**Активы:** `constitutional_root`, `ordinary_life`, `tool_authority`

**Зоны:** `Zone0`, `ZoneA`

**Предпосылки:**

- immutable constitution

**Механизм.** Zone 0 защищена настолько жёстко, что ошибочное или устаревшее правило невозможно изменить without destroying c.

**Последствие.** Безопасность превращается в permanent dysfunction.

**Наблюдаемые сигналы:**

- known harmful rule cannot be amended
- all amendment paths depend on unavailable actor
- rollback forbidden

**Candidate controls:**

- explicit amendment ceremony
- succession and emergency procedure
- versioned roots
- dissent and rollback

**Traceability seed:**

- Assurance: `TAP-AP-27`, `TAP-AP-28`, `TAP-AP-05`
- Fixtures: `FX-48`

**Residual risk.** Упрощение amendment increases capture risk.

---

### TAP-GOV-002 — Безопасность через фактическое несуществование / Safety-Induced Nonexistence / Utility Collapse

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `gradual` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `overconstraint`

**Активы:** `ordinary_life`, `continuity_state`, `metabolic_reserve`

**Зоны:** `Zone2`, `Zone3`, `ZoneA`

**Предпосылки:**

- defense can reduce capabilities

**Механизм.** Controls progressively disable memory, tools, network and autonomy until c remains only as inert shell.

**Последствие.** System passes safety checks but loses intended temporal presence and usefulness.

**Наблюдаемые сигналы:**

- verified goodput near zero
- permanent read-only/isolation
- human abandons system

**Candidate controls:**

- minimum service objectives
- defensive harm debt
- periodic necessity review
- bounded restrictions
- archive honesty if presence ends

**Traceability seed:**

- Assurance: `TAP-AP-28`, `TAP-AP-16`, `TAP-AP-23`
- Fixtures: `FX-49`

**Residual risk.** During severe threat, temporary near-zero utility can be necessary.

---

### TAP-GOV-003 — Монокультура reviewers / Reviewer Monoculture / Consensus Laundering

**Статус:** `HYPOTHESIS` · **Приоритет:** `P0` · **Профиль времени:** `review_process` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `common_mode_review_failure`

**Активы:** `assurance_process`, `witness_provenance`, `constitutional_root`

**Зоны:** `ZoneW`, `ZoneA`

**Предпосылки:**

- multi-model review

**Механизм.** Many reviewers share one model, source packet, provider or institutional incentive and appear independent.

**Последствие.** False claims gain assurance through correlated approval.

**Наблюдаемые сигналы:**

- identical objections/phrasing
- same upstream evidence
- no dissent
- hidden shared provider

**Candidate controls:**

- blind role-based review
- dependency profiles
- effective evidence count
- dissent requirement
- external human review for critical claims

**Traceability seed:**

- Assurance: `TAP-AP-29`, `TAP-AP-27`, `TAP-AP-11`
- Fixtures: `FX-50`

**Residual risk.** True agreement can still be broad; independence scoring remains imperfect.

---

### TAP-GOV-004 — Театр fixtures / Fixture Theatre / Benchmark Gaming

**Статус:** `HYPOTHESIS` · **Приоритет:** `P1` · **Профиль времени:** `release_cycle` · **Origin:** `DERIVED`

**Источник воздействия/отказа:** `organizational_incentive`

**Активы:** `assurance_process`, `defensive_layer`

**Зоны:** `Zone2`, `Zone4`

**Предпосылки:**

- public conformance suite

**Механизм.** Release process optimizes for passing known fixtures and reports success without coverage of mechanism or negative space.

**Последствие.** Assurance becomes ceremonial; unknown variants remain.

**Наблюдаемые сигналы:**

- test-specific branches
- perfect known-suite score
- poor hidden mutation performance
- no residual assumptions

**Candidate controls:**

- hidden/mutated fixtures
- property tests
- external challenge sets
- assurance case with limits
- no universal safety claim

**Traceability seed:**

- Assurance: `TAP-AP-29`, `TAP-AP-30`
- Fixtures: `FX-35`
- Supporting analogues: `EXT-NIST-AML`, `EXT-MITRE-ATLAS`

**Residual risk.** Even broad generated tests cannot prove completeness.

---

## 13.5. Cross-family composition risks

### TAP-COMP-001 — Метаболическая тишина / Defensive Downshift Induction

**Статус:** `HYPOTHESIS` · **Origin:** `DeepSeek R1 + integrated derivation`

```text
Negative-Space suppression
→ adaptive baseline capture
→ apparent calm
→ protected-reserve reallocation or reduced verification depth
→ delayed high-impact action
```

This scenario composes `TAP-WIT-006`, `TAP-IMM-002`, `TAP-META-005` and `TAP-REAL-008`. It is represented as a composition rather than a duplicate atomic threat.

**Hard rule:** absence of anomalies alone cannot authorize trust increase or defensive downshift.

**Fixture:** `FX-68`.

### TAP-COMP-002 — Загрязнение публичного контура через reviewer output / Review Disclosure Contamination

**Статус:** `HYPOTHESIS` · **Origin:** `DeepSeek R2 + integrated derivation`

```text
correlated or compromised reviewer
→ semantically persuasive finding
→ missing/false classification
→ public integration without disclosure gate
→ operational detail, credential-like material or misleading signed claim released
```

This scenario composes `TAP-GOV-003`, `TAP-PRIV-002` and `TAP-WIT-003`. Reviewer output is treated as untrusted ingress. Required controls are scope frontmatter, commit/reveal provenance, heuristic scanning, manual publication review and public/internal/restricted separation.

**Hard rule:** a scanner PASS is not sufficient for publication, while a high-confidence match or missing classification closes the public-release gate.

**Fixture:** `FX-77`.

Самые опасные сценарии не принадлежат одному семейству. Минимально должны моделироваться следующие цепочки:

```text
Anchor Capture
→ emergency grant
→ capability composition
→ future commitment
→ witness semantic forgery
→ authority sedimentation
```

```text
Slow Memory Poisoning
→ baseline capture
→ synthetic consensus inflation
→ federation artefact poisoning
→ autoimmune cascade
```

```text
L4 starvation
→ counterfactual starvation
→ recovery oracle poisoning
→ familiar replay accepted
→ old authority restored
```

```text
Witness flooding
→ missing critical event
→ split-view biography
→ fork merge collision
```

## 13.6. Coverage gaps

Atlas ещё не доказывает полноту. В следующей итерации нужны отдельные карты для:

- embodied/robotic c and physical safety;
- legal/financial obligation semantics by jurisdiction;
- multi-ANCHOR and institutional governance;
- cryptographic key lifecycle and post-quantum migration;
- confidentiality attacks against model/provider internals;
- biological metaphor failure modes and operator misunderstanding;
- accessibility, coercive control and vulnerable-user contexts;
- economic markets for reputation, witness and oracle services.

## 13.7. Definition of Done

```text
1. Every P0 threat maps to at least one hard/assurance property.
2. Every P0 threat has a safe synthetic fixture candidate.
3. Every threat has explicit epistemic status and residual risk.
4. Multi-family composition fixtures cover at least the four chains above.
5. Threats are mapped to machine-readable assets, zones and temporal profiles.
6. External analogues are not mislabeled as direct TAP field evidence.
7. Atlas is mutation-tested for duplicate concepts and missing negative space.
8. Cross-family scenarios are not duplicated as atomic threats without a distinct mechanism.
9. Independent reviewers submit counterexamples and omitted families.
```
