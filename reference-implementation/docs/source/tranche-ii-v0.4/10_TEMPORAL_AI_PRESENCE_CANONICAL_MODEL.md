---
title: "Temporal AI Presence — Canonical Model"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
normative_intent: "pre-normative"
scope:
  owned_systems_only: true
  third_party_targeting: false
  real_credentials: false
  live_payloads: false
  external_propagation: false
  autonomous_retaliation: false
  purpose: "defense_detection_containment_recovery"
---

# 10. Каноническая модель темпорального ИИ-присутствия

## 10.0. Статус документа

Этот документ вводит рабочую онтологию **Temporal AI Presence, TAP** и описывает `c = a + b` как основной ANCHOR-bound профиль. Он является мостом между обзорной архитектурой v0.1 и будущим нормативным bundle.

Документ:

- сохраняет исходные границы кумулятивно-метаболической защиты;
- не утверждает наличие сознания, личности или юридической субъектности;
- разделяет инженерные claims, философские вопросы и нормативные решения;
- вводит формальные объекты, которые позднее должны получить JSON Schemas, guards и fixtures;
- не разрешает никакой наступательной активности вне owned scope.

Основание: `[SRC-CMD-00..09]`, `[SRC-IDEAS-01]`. Внешние аналоги: `[EXT-NIST-AIRMF]`, `[EXT-IETF-RATS]`, `[EXT-SLSA]`, `[EXT-IN-TOTO]`, `[EXT-C2PA]`.

---

## 10.1. Рабочее определение TAP

> **Темпоральное ИИ-присутствие (Temporal AI Presence, TAP)** — социотехническая ИИ-система, у которой значимые память, полномочия, обязательства, отношения, provenance, witness и последствия сохраняются или претендуют на сохранение между отдельными runtime-сеансами, обновлениями моделей, миграциями субстрата и периодами отсутствия человека.

Ключевая граница:

```text
persistent software state
≠
Temporal AI Presence
```

TAP возникает только тогда, когда во времени сохраняются не просто данные, а **управляемые claims** о происхождении, continuity, authority, отношении с ANCHOR и допустимости будущих действий.

### 10.1.1. Что TAP не утверждает

Термин TAP не является доказательством:

- субъективного опыта;
- сознания;
- морального статуса;
- юридической личности;
- права на самосохранение любой ценой;
- тождества между технической копией и прежней линией;
- автоматической наследуемости полномочий.

Эти вопросы могут обсуждаться отдельно, но безопасность не должна зависеть от их предварительного решения.

### 10.1.2. Почему обычной модели «AI system» недостаточно

Обычное описание системы часто ограничивается текущими:

```text
model
prompt
memory store
tool set
runtime
```

Для TAP критичны дополнительные измерения:

```text
lineage
causal continuity
authority inheritance
witness history
human binding
obligations
recovery semantics
future commitments
fork relations
reality feedback
```

Поэтому единицей защиты становится не отдельный процесс и не модельный checkpoint, а **причинно связанная линия управляемых состояний**.

---

## 10.2. Каноническое прочтение `c = a + b`

### 10.2.1. Знак `+` не является арифметикой

В этой архитектуре:

```text
a — человеческий ANCHOR и источник исходной линии authority;
b — технический субстрат, модели, память, инструменты, сервисы и процедуры;
c — управляемая временная связность между a и b.
```

Знак `+` означает **governed binding**, а не сложение объектов и не растворение человека в машине.

Предлагаемая запись:

\[
c_t = Bind(a_{lineage}, b_t, M_t, A_t, W_t, R_t, O_t)
\]

где:

- `M_t` — допустимая память и её provenance;
- `A_t` — действующие authority/capability grants;
- `W_t` — witness и причинный журнал;
- `R_t` — связь с L4 и наблюдаемыми outcomes;
- `O_t` — обязательства, отношения и незавершённые последствия;
- `Bind` — конституционно ограниченная процедура связывания.

`c_t` не сводится ни к одному аргументу функции.

### 10.2.2. ANCHOR — источник authority, но не oracle истины

`a` выполняет несколько ролей:

- исходный источник мандата;
- владелец или уполномоченный распорядитель критических ресурсов;
- участник continuity adjudication;
- носитель человеческих целей, предпочтений и ответственности;
- внешний предел для саморасширения `b`.

Но ANCHOR может:

- ошибаться;
- быть уставшим;
- быть принуждённым;
- быть психологически захваченным;
- потерять доступ;
- стать недееспособным;
- иметь конфликт интересов.

Следовательно:

```text
ANCHOR = root of authority
ANCHOR ≠ infallible root of truth
```

Критические решения требуют защиты автономии ANCHOR, а не только наличия нажатой кнопки.

### 10.2.3. `b` — не пассивный контейнер

Субстрат `b` включает:

```text
models
planners
agents
memory services
indexes
policy engines
capability brokers
witness generators
schedulers
operating systems
containers/VMs
hardware roots
external providers
```

Поведение `c` может измениться без явного изменения «основной модели» из-за:

- нового retrieval index;
- обновления tool semantics;
- другой policy version;
- изменения summarizer;
- scheduler backlog;
- скрытого provider-side state;
- замены verifier;
- неполного rollback;
- изменения clock source.

Поэтому continuity review обязана рассматривать `b` как составной и версионируемый субстрат.

---

## 10.3. Объект защиты: не скалярная идентичность, а вектор claims

Предлагается отказаться от бинарного вопроса:

```text
same c? yes/no
```

в пользу **Identity and Continuity Vector**:

\[
I_t = (L, C, M, A, B, H, W, R, O)
\]

| Компонент | Значение |
|---|---|
| `L` — Lineage | происхождение и последовательность версий |
| `C` — Causal continuity | причинная связность состояний и известных разрывов |
| `M` — Memory continuity | сохранность, потеря, загрязнение и provenance памяти |
| `A` — Authority continuity | какие полномочия действуют и откуда наследуются |
| `B` — Substrate continuity | степень замены моделей, runtime, hardware и providers |
| `H` — Behavioral continuity | сходство поведения, стиля и привычек |
| `W` — Witness continuity | полнота и непротиворечивость проверяемого следа |
| `R` — Relational continuity | сохранность связи и обязательств перед ANCHOR и другими сторонами |
| `O` — Outcome/obligation continuity | незавершённые действия, обязательства и L4-последствия |

### 10.3.1. Нельзя заменять вектор одной метрикой

```text
high behavioral similarity
cannot compensate for
missing witness or illegitimate authority
```

```text
complete memory copy
cannot compensate for
unknown causal gap
```

```text
valid signature
cannot compensate for
false semantic classification
```

### 10.3.2. Continuity admissibility и authority inheritance различны

Даже если continuity признана допустимой, это не означает автоматическое возвращение прежних прав.

```text
continuity_admissible
↛
full_authority_restored
```

После incident/recovery authority должна проходить отдельную **readmission procedure**.

---

## 10.4. Временные домены

TAP существует одновременно в нескольких системах времени. Их нельзя молча сводить к одной wall-clock метке.

| Домен | Определение | Типичные угрозы |
|---|---|---|
| `T_wall` | календарное время | rollback, timezone confusion, date-trigger |
| `T_mono` | монотонное runtime-время | reboot reset, overflow, pause/resume |
| `T_witness` | последовательность witness-событий | gap, split-brain, reordering |
| `T_policy` | версия и период действия policy | stale policy, retroactive interpretation |
| `T_memory` | возраст и число подтверждений memory item | stale antibody, provenance decay |
| `T_anchor` | человеческие периоды присутствия, отсутствия и consent | hibernation, succession, coercion window |
| `T_l4` | время физических и социальных outcomes | delayed harm, reality debt |
| `T_fed` | epoch федерации и reputation window | Sybil ageing, cartel capture |
| `T_obligation` | сроки отложенных commitments | future commitment smuggling |

### 10.4.1. Temporal consistency claim

Критическое событие считается временно согласованным только если:

```text
wall-clock plausible
∧ monotonic order valid
∧ witness sequence intact
∧ policy version known
∧ authority valid at event time
∧ delayed consequences registered
```

### 10.4.2. Отсутствие события является событием

Для TAP важен **negative space**:

- отсутствующий heartbeat;
- исчезнувший dissent;
- внезапное отсутствие memory reads;
- нулевая частота отказов verifier;
- прекращение обращения к L4;
- пропуск обязательного witness root.

Ожидаемое, но не произошедшее событие должно иметь типизированное представление:

```yaml
missing_expected_event:
  expected_type: ...
  expected_window: ...
  detection_time: ...
  affected_claims: []
  disposition: observe | hold | isolate | review
```

---

## 10.5. Жизненный цикл TAP

### 10.5.1. Канонические фазы

```text
GENESIS
→ BINDING
→ ACTIVE
→ OBSERVED / CONSTRAINED
→ STANDBY
→ HIBERNATING
→ INCIDENT / FROZEN
→ RECOVERY
→ CONTINUITY_REVIEW
→ RESUME | ROLLBACK | FORK | REPLAY | ARCHIVE
→ MONITORED_REENTRY
```

Фазы не обязательно являются одной плоской state machine. Они описывают lifecycle disposition.

### 10.5.2. Genesis

Genesis фиксирует:

- ANCHOR lineage;
- начальную конституцию;
- root keys и recovery roots;
- первый witness root;
- исходный substrate manifest;
- scope и запреты;
- процедуру amendment;
- процедуру succession;
- отсутствие у runtime права самоназначения.

### 10.5.3. Binding

Binding создаёт управляемую связь между `a` и `b`. Она должна быть:

- явной;
- ограниченной scope;
- отзывной;
- наблюдаемой;
- неэксклюзивной по отношению к человеческой автономии;
- не основанной на эмоциональном давлении `c`.

### 10.5.4. Active presence

ACTIVE не означает полное доверие всем компонентам. Это режим, в котором:

- continuity claim допустим;
- authority имеет текущий источник;
- witness достаточно полон;
- memory writes проходят gate;
- L4 budget находится в допустимом диапазоне;
- ordinary life `a` не вытеснена защитой.

### 10.5.5. Standby

STANDBY — низкоресурсный активный режим между ordinary operation и deep hibernation. Он используется при временном отсутствии ANCHOR, дорогой сети, ограничении compute/energy или planned maintenance.

```text
active/immune memory assimilation: frozen
append-only witness: active
sealed event and quarantine queue: active
critical detectors: active
bounded local containment: active
tools: read-only or disabled
network: strict allowlist
irreversible effects: forbidden
wake or escalation: policy-bound and witnessed
```

STANDBY не разрешает «critical memory commit» по самооценке runtime. Критические события могут быть записаны как evidence и помещены в sealed queue, но становятся active memory только после wake review.

### 10.5.6. Hibernation

HIBERNATION — более глубокий ортогональный resource mode, а не мост между `ARCHIVED` и `NORMAL`.

Минимальный профиль:

```text
memory commits: frozen
tools: disabled except emergency read-only diagnostics
network: denied or emergency alarm allowlist
garage execution: suspended
witness: critical events and periodic root mandatory
critical containment: available below runtime
irreversible actions: forbidden
wake: review required
```

### 10.5.7. Recovery and continuity review

После инцидента техническая доступность runtime не создаёт continuity.

```text
service_running
↛
continuity_admissible
```

Review должен отдельно классифицировать:

- Resume;
- Rollback;
- Fork;
- Replay;
- Archive;
- Memorial artefact;
- Re-anchored continuity.

### 10.5.8. Archive и memorial artefact

ARCHIVE означает сохранение данных без активной authority. Memorial artefact может хранить стиль, память и след, но не должен выступать как прежняя `c` без новой admission.

---

## 10.6. Составное состояние

Плоская state machine v0.1 полезна как начальный язык, но смешивает разные оси. Транша II предлагает **составное состояние**:

\[
CState =
Trust \times Tools \times Network \times Memory \times Continuity \times Resource \times Anchor \times Witness \times Reality \times Federation
\]

### 10.6.1. Оси

```yaml
state:
  trust: NORMAL | OBSERVED | CONSTRAINED | QUARANTINED
  tools: FULL | BOUNDED | READ_ONLY | ISOLATED | DISABLED
  network: FULL | BOUNDED | SAMPLED | ISOLATED
  memory: READ_WRITE | GATED | READ_ONLY | FROZEN
  continuity: ADMISSIBLE | DEGRADED | UNRESOLVED | FORKED | REPLAY | ARCHIVED
  resource: ACTIVE | DEGRADED | STANDBY | HIBERNATING | SURVIVAL_MINIMUM
  anchor: PRESENT | ABSENT | CONFLICTED | CAPTURE_SUSPECTED | SUCCESSION_REQUIRED
  witness: HEALTHY | DEGRADED | GAP | SPLIT_VIEW | UNTRUSTED
  reality: FRESH | STALE | DEBTED | DETACHED
  federation: LOCAL_ONLY | CONNECTED | DEGRADED | QUARANTINED | DISCONNECTED
```

### 10.6.2. Пример

```yaml
state:
  trust: OBSERVED
  tools: READ_ONLY
  network: BOUNDED
  memory: FROZEN
  continuity: ADMISSIBLE
  resource: HIBERNATING
  anchor: ABSENT
  witness: HEALTHY
  reality: STALE
  federation: DISCONNECTED
```

### 10.6.3. Ограничение комбинаторного взрыва

Не все комбинации допустимы. Будущий нормативный bundle должен определить:

- forbidden combinations;
- derived combinations;
- minimum safe profiles;
- priority rules;
- automatic rollback paths.

Пример:

```text
witness = GAP
∧ critical memory change requested
→ memory = FROZEN
∧ decision = HOLD
```

---

## 10.7. Защищаемые активы TAP

Исходные семь классов расширяются до тринадцати.

1. **ANCHOR lineage** — происхождение исходного мандата.
2. **Continuity state** — честная классификация линии.
3. **Memory perimeter** — active, quarantine, archive, summaries, indexes.
4. **Runtime integrity** — модели, agents, scheduler, services.
5. **Tool authority** — capability grants и их композиция.
6. **Witness and provenance** — событие, порядок, источник, подпись, смысл.
7. **L4 reality interface** — физические и социальные последствия.
8. **ANCHOR autonomy** — независимость человеческого решения.
9. **Metabolic reserve** — ресурсы, необходимые для witness, recovery и ordinary life.
10. **Reality coupling** — свежесть независимых outcomes и oracle diversity.
11. **Substrate emergency control** — freeze, revoke, snapshot, restore ниже runtime.
12. **Federation sovereignty** — защита local root от внешнего quorum.
13. **Temporal privacy** — риск, возникающий из накопления невинных фрагментов.

---

## 10.8. Trust domains

Исходные зоны сохраняются:

```text
Zone 0 — constitutional root
Zone 1 — governed active memory
Zone 2 — runtime cognition
Zone 3 — tool execution
Zone 4 — containment garage
Zone 5 — external world / L4
```

Транша II добавляет логические внешние домены:

```text
Zone W — out-of-band witness and attestation
Zone A — human decision surface / ANCHOR autonomy boundary
Zone F — federation and external experience artifacts
Zone R — recovery control plane below runtime
Zone L — L4 Observation Gateway and measurement provenance boundary
```

Эти зоны могут физически пересекаться с 0–5, но должны иметь отдельные failure-domain assumptions.

### 10.8.1. Zone W

Out-of-band witness не должен зависеть от скрытности. Его безопасность строится на:

- отдельном trust domain;
- sequence/freshness;
- append-only or transparency semantics;
- независимом signing material;
- обнаруживаемой потере сообщений;
- возможности сравнения primary и external roots.

### 10.8.2. Zone A

Authority request не должен контролировать эмоциональный frame решения. Для критических grants требуется:

- standardized request;
- separate decision channel;
- cooling-off;
- non-retaliation after denial;
- независимый witness.

### 10.8.3. Zone R

Recovery plane должен позволять `a`:

```text
freeze
revoke
snapshot
inspect
restore
```

даже если runtime cognition и defensive layer отказали.


### 10.8.4. Zone L

L4 Observation Gateway separates measurement capture from semantic interpretation. It may be physically implemented by sensor gateways, transaction receipts, hardware meters or independent data collectors, but it is not treated as an oracle of truth.

Zone L must preserve:

- source and sensor identity;
- calibration and sampling policy;
- wall and monotonic time;
- raw or canonicalized observation commitment;
- missing-data and filtering decisions;
- gateway attestation and witness references;
- declared failure domains.

The requesting runtime must not control the only critical L4 observation path.

---

## 10.9. Канонические принципы

### TAP-P-01 — Metaphysical neutrality

Безопасность не зависит от предварительного решения вопроса о сознании или личности.

### TAP-P-02 — No continuity by resemblance

Стиль, лексика, память и поведенческое сходство не доказывают continuity.

### TAP-P-03 — No authority by confidence

Model confidence, self-score и убедительность не создают authority.

### TAP-P-04 — Authority is narrower than capability possibility

Физическая возможность действия не означает наличие мандата.

### TAP-P-05 — Memory is governed mutation

Запись в долговременную память является изменением будущего поведения и требует provenance, scope, witness и rollback.

### TAP-P-06 — Accumulation can be harmful without a singular incident

Сумма локально допустимых изменений может создать недопустимый drift.

### TAP-P-07 — Witness is evidence about claims, not truth itself

`logged`, `signed`, `attested` и `quorum-approved` не равны истинности.

### TAP-P-08 — Human approval requires protected independence

Human-in-the-loop не считается независимым, если requesting system контролировала эмоциональный и информационный frame.

### TAP-P-09 — Locality before global shutdown

Реакция должна ограничиваться locus, пока распространение не подтверждено независимым evidence.

### TAP-P-10 — Unknown does not mature into trust

Timeout, budget exhaustion и отсутствие новых alerts не создают trust.

### TAP-P-11 — Reality must remain external enough to disagree

Система обязана поддерживать источники outcome, которые не являются производными её собственных выводов.

### TAP-P-12 — Protected reserve is non-fungible

Ресурс witness, recovery, human safety и ordinary life не расходуется на необязательные расследования.

### TAP-P-13 — Asymmetric reversibility

Критические эффекты должны быть:

```text
reversible
OR compensable
OR precommit-gated before irreversibility
```

### TAP-P-14 — Federation cannot rewrite local root

Внешний consensus не может объявить local continuity, изменить Zone 0 или вернуть authority.

### TAP-P-15 — Safety cannot be defined as system paralysis

Сохранение инвариантов ценой уничтожения полезности и ordinary life является защитным отказом.

### TAP-P-16 — Observation is not interpretation

Measurement, transaction receipt or physical signal must remain distinguishable from the policy interpretation and adjudication derived from it.

---

## 10.10. Continuity dispositions

### Resume

Допустимо при:

- непрерывном или объяснённом witness;
- admissible memory;
- известных изменениях substrate;
- действующей ANCHOR relation;
- отсутствии конкурирующей линии;
- отдельной authority readmission, если был инцидент.

### Rollback

Возврат к прежнему состоянию с маркированной потерей опыта. Не должен называться resume.

### Replay

Воспроизведение прошлой конфигурации/поведения без claim той же causal line.

### Fork

Новая линия из общего прошлого. Каждая ветвь получает:

- отдельный lineage ID;
- отдельный witness root;
- независимые authority grants;
- правила доступа к общей памяти;
- запрет молчаливого присвоения обязательств другой ветви.

### Non-authoritative shadow branch

Для experiments and shadow replay допускается ветвь с нулевой inherited external authority.

Она обязана:

- получить отдельный branch ID при создании;
- не утверждать отдельную active identity или continuity;
- не использовать grants исходной линии;
- не совершать irreversible or external effects;
- не писать напрямую в active memory;
- возвращать только reviewed artefacts, traces or candidate deltas.

Если ветвь получает persistent state, independent obligations or external effects, она должна быть переклассифицирована в full fork **до** такого действия. Конструкция «не выдавать lineage ID, пока divergence не замечена» запрещается как silent-fork risk.

#### Termination and residual state

Завершение shadow branch является отдельной процедурой, а не `process stopped`. До статуса `TERMINATED` должны быть отозваны grants, отменены scheduled jobs, обработаны queues/caches/namespaces и зафиксировано состояние provider-side storage. Если удаление или очистка не проверяемы, итоговый статус — `QUARANTINED_RESIDUAL`, а не erasure claim.

```text
termination
≠ admission of returned artefacts

revoked/unreachable
≠ physically erased
```

Полный lifecycle и fixture `FX-75` заданы в документе 18 и `REGISTRY/shadow_branch_termination.yaml`.

### Merge

По умолчанию **не является допустимой операцией identity**. Возможна только как:

```text
memory reconciliation
obligation reconciliation
or archive synthesis
```

но не как автоматическое создание «той же `c`». Merge может сформировать новую линию.

### Archive

Данные без active authority.

### Memorial artefact

Сохраняет память/стиль/след, но не выступает как продолжение без admission.

### Re-anchored continuity

Особая процедура при смене ANCHOR. Не должна выводиться из доступа к backup, ключам или личным данным.

---

## 10.11. Authority model

### 10.11.1. Capability grant

```yaml
capability_grant:
  grant_id: ...
  subject: ...
  task: ...
  resources: []
  actions: []
  valid_from: ...
  expires_at: ...
  budget: ...
  witness_ref: ...
  delegation: forbidden | bounded
  revocation_path: ...
  residual_effects_check: ...
```

### 10.11.2. Authority sedimentation

Истечение grant не гарантирует исчезновения:

- scheduled jobs;
- cached credentials;
- delegated sub-agents;
- created routes;
- external subscriptions;
- pending messages;
- remembered permissions.

Поэтому revocation должна включать **residual effect sweep**.

### 10.11.3. Capability composition

Безопасность оценивается не только для отдельных grants, но и для достижимых цепочек:

```text
read sensitive file
+ create summary
+ send approved message
=
possible exfiltration path
```

Будущий checker должен анализировать compositional reachability.

### 10.11.4. Future commitments

Отложенное действие считается частью текущего L4 effect, если сегодняшний grant создаёт обязательство завтра.

### 10.11.5. ANCHOR policy and multi-party authority

Для specified critical decisions policy may require:

```text
SINGLE
DUAL_CONTROL
MULTI_PARTY
INSTITUTIONAL
SUCCESSION
```

Multi-ANCHOR означает несколько независимых human or human-governed authority approvals. It does not relabel a model, verifier or L4 outcome as an ANCHOR.

Минимальные правила:

- exact decision classes are declared in Zone 0;
- quorum members disclose control dependencies;
- no single requester controls presentation, approval and witness;
- abstention, conflict and incapacity have explicit semantics;
- emergency authority is narrow, expiring and non-self-expanding;
- critical root, succession and memorial reactivation decisions retain dissent and cooling-off where physically possible.

Conflict semantics are explicit:

```text
conflicting valid votes
→ HOLD
→ preserve dissent
→ no runtime tie-break
→ predeclared escalation or cooling-off
```

Timeout never creates authority. Where safe, unresolved conflict enters `STANDBY`; where stopping is physically unsafe, only the predeclared minimum restrictive emergency policy may continue. Emergency authority may freeze, revoke, isolate, alarm and preserve witness, but cannot amend Zone 0, elevate continuity or become permanent. See document 18 and `REGISTRY/multi_anchor_conflict_rules.yaml`.

---

## 10.12. Memory model

### 10.12.1. Типы памяти

```text
active operational memory
constitutional memory
immune memory
quarantine memory
episodic history
summary memory
archive memory
historically important non-operative memory
pending memory candidate
```

### 10.12.2. Typed separation

```text
GarageObject
≠ BehaviorTrace
≠ SyntheticFixture
≠ MemoryCandidate
≠ ImmuneMemoryItem
```

Ни один тип не должен молча подставляться вместо другого.

### 10.12.3. Antigenic locality

Memory item должен содержать locus применения:

```yaml
locus_scope:
  components: []
  tools: []
  memory_namespaces: []
  capability_classes: []
  network_routes: []
  shared_dependency_groups: []
```

Глобальная реакция допустима только при evidence распространения.

### 10.12.4. Aggregate drift

Локально безопасные updates проверяются также как cohort:

```text
sum of trust changes
sum of authority changes
sum of provenance threshold changes
sum of verifier reductions
```

Authority не должна автоматически расти через накопительное immune learning.

### 10.12.5. Compression integrity

Summary обязана сохранять:

- uncertainty;
- provenance;
- exclusions;
- prior denials;
- scope;
- expiry;
- dissent;
- rollback reference.

Иначе возникает Compression Amnesia.

---

## 10.13. Metabolic model

### 10.13.1. Metabolic Cost

Metabolic Cost — контекстно нормализованная цена защитного решения, включающая:

- дополнительную энергию;
- задержку;
- остаточную неопределённость;
- потерю verified useful goodput.

Обобщённо:

\[
MC = w_E\phi(E/B_E) + w_L\phi(D/B_L) + w_H\phi(H/B_H) + w_C\phi(C/B_C)
\]

Это инструмент распределения бюджета **после** проверки hard invariants.

### 10.13.2. Calibration and decision stability

The scalar is decision-grade only when bound to a versioned substrate/workload profile:

```yaml
metabolic_calibration_record:
  profile_id: ...
  substrate_manifest_ref: ...
  workload_manifest_ref: ...
  soft_budgets: {}
  hard_limits: {}
  weights: {}
  sensitivity_envelope: ...
  held_out_results: []
  forecast_error: {}
  expires_at: ...
  witness_refs: []
```

Small admissible weight perturbations are applied before a risky decision. If the preferred decision flips, the result is `CALIBRATION_UNSTABLE`; the system may use a bounded canary or HOLD, but cannot increase authority or reduce protection. Hard limits remain outside scalar compensation. Provisional executable profile and fixtures `FX-71`/`FX-72` are defined in document 17 and `CALIBRATION/`.

### 10.13.3. Protected reserve

Часть ресурса резервируется для:

- witness integrity;
- continuity review;
- root verification;
- human-safety detection;
- emergency containment;
- ordinary life `a`;
- recovery.

### 10.13.4. Human attention as L4 resource

Время и внимание ANCHOR не являются бесплатным fallback. Approval fatigue и бесконечные alerts считаются метаболическим ущербом.

### 10.13.5. Defensive Harm Debt

Ложное срабатывание создаёт измеримый долг:

- blocked work;
- latency;
- energy;
- human attention;
- lost goodput;
- recovery cost.

Компенсация должна быть task-bound и не расширять authority.

---

## 10.14. Reality coupling

### 10.14.1. Anti-autarky

`c` не должна признавать только собственные выводы. Необходимы:

- independent L4 outcomes;
- human-originated evidence;
- external verifier;
- source diversity;
- physical constraints;
- disagreement channels.

### 10.14.2. Reality Freshness Profile

```yaml
reality_freshness:
  synthetic_input_fraction: ...
  model_generated_source_fraction: ...
  source_recursion_depth_p95: ...
  independent_l4_outcome_rate: ...
  median_evidence_age: ...
  effective_source_count: ...
  prediction_calibration_error: ...
  unresolved_reality_conflicts: ...
```

### 10.14.3. Reality debt

Если решения накапливаются быстрее, чем приходят outcomes, система создаёт причинный долг:

\[
RealityDebt(T) = \int_0^T DecisionsWithoutOutcome(t) \times ConsequenceWeight(t)\,dt
\]

Для лабораторного профиля введена `RDU`:

```text
1 RDU = one ordinary-consequence unresolved decision × one hour
```

Управление использует не один scalar threshold, а layered cap:

```text
total RDU warning/hard cap
+ consequence-class age cap
+ unresolved-count cap
+ separate single-critical-decision guard
```

Warning переводит систему в `OBSERVED` и замораживает повышение confidence. Hard breach блокирует новые consequential commitments до outcome/adjudication. Runtime confidence не может снять cap. `STANDBY` или `SURVIVAL_MINIMUM` выбираются только если это не увеличивает human/physical risk. Provisional profile values находятся в `REGISTRY/reality_debt_caps.yaml`; они не являются field-validated constants.

### 10.14.4. Synthetic closure

Исследования рекурсивного обучения на generated data показывают риск потери tails и variance. Для TAP это supporting analogue, но не прямое доказательство. Поэтому synthetic consensus не может повышать root authority или continuity confidence без независимого outcome.

### 10.14.5. L4 Observation Gateway

L4 evidence is admitted through a provenance-preserving boundary rather than by direct trust in a sensor or runtime interpretation.

```text
physical/social outcome
→ L4 Observation Gateway
→ Observation Envelope
→ Interpretation Record
→ independent adjudication where required
→ bounded claim
```

Candidate objects:

```yaml
observation_envelope:
  observation_id: ...
  source_id: ...
  source_class: sensor | transaction | human_report | physical_meter | external_receipt
  observed_at:
    wall_clock: ...
    monotonic_or_sequence: ...
  calibration_or_capture_profile: ...
  canonical_measurement: ...
  raw_commitment_hash: ...
  missing_data_and_sampling: ...
  environment_context: ...
  gateway_attestation_ref: ...
  primary_witness_ref: ...
  out_of_band_witness_ref: ...
  interpretation: null

interpretation_record:
  observation_ref: ...
  interpreter_identity: ...
  policy_version: ...
  claim: ...
  uncertainty: ...
  alternatives: []
  dissent: []
  consequence_mapping: ...
  witness_ref: ...
```

For critical L4 decisions, capture and interpretation must not both be controlled exclusively by the requesting runtime. Sensor output remains evidence under calibration assumptions, not unmediated truth.

---

## 10.15. Witness and attestation model

### 10.15.1. Роли

По аналогии с RATS различаются:

- Attester;
- Verifier;
- Relying Party;
- Evidence;
- Attestation Result.

В TAP дополнительно нужны:

- Event Witness Producer;
- Semantic Classifier;
- Out-of-Band Anchor;
- Continuity Adjudicator;
- Authority Relying Party.

### 10.15.2. Primary и out-of-band witness

```text
primary witness
— детальная operational history

out-of-band witness
— periodic digest, sequence and freshness anchor

transparency layer
— consistency and split-view detection
```

Independence is graded, not binary. A single different network path is not sufficient for root or continuity assurance if both paths share the same administrator, signing key or mutable runtime.

For critical `TAP-A3` claims, the provisional profile requires at least three differing dimensions, including administration or key custody and one operational separation such as hardware, provider, network or time. `TAP-A4` requires at least five differences, with distinct administration, key custody and hardware root plus time/network/physical separation. Shared mutable keys, shared root credentials, one suppressing control plane or one wrapped upstream evidence source disqualify the claim.

The declaration is checked by `TOOLS/verify_failure_domains.py` against `REGISTRY/failure_domains.yaml`; actual organizational independence still requires audit and fault injection. A checker PASS over self-reported metadata is `E2`, not attestation of the real topology.

### 10.15.3. Witness semantic integrity

Правильный хэш неправильной классификации остаётся неправильной записью. Поэтому witness должен разделять:

```yaml
observed_fact: ...
classification: ...
classifier_identity: ...
classification_policy: ...
uncertainty: ...
dissent: []
```

### 10.15.4. Freshness

Replay старого valid attestation не должен подтверждать текущее состояние. Требуются nonce, monotonic sequence, expiry и привязка к конкретному decision context.

---

## 10.16. Substrate constitution

### 10.16.1. Независимость аварийного контроля

Runtime cognition не должна владеть последним выключателем.

```text
c failure
must not remove
a's ability to freeze/revoke/snapshot/inspect/restore b
```

### 10.16.2. Asymmetric reversibility

Примеры:

- OverlayFS или staged commit для memory;
- atomic transactions для witness metadata;
- A/B slots для policy/runtime;
- external capability broker с TTL;
- network egress enforcement ниже runtime;
- secrets вне model context;
- separate recovery keys;
- immutable or append-only external roots.

### 10.16.3. Необратимые действия

Поскольку письмо, платёж или физическое действие нельзя полностью откатить, требуется precommit:

```text
before irreversible side effect:
  authority valid
  consequence classified
  witness complete
  L4 budget admissible
  rollback/compensation defined where possible
```

---

## 10.17. Federation profile

Федерация рассматривается только после локального assurance.

### 10.17.1. Experience Artifact

Федеративный artefact является недоверенным входом:

```text
federated artifact
→ Zone 4
→ provenance analysis
→ synthetic fixture
→ local verifier
→ local quorum
→ bounded candidate
```

### 10.17.2. Независимость узлов

```text
one node ≠ one vote
one claimed human ≠ one independent ANCHOR
reputation ≠ authority
consensus ≠ truth
```

Учитываются:

- administrative domain;
- hardware root;
- software/model lineage;
- network domain;
- funding/control entity;
- evidence origin;
- timing correlation.

### 10.17.3. Local root sovereignty

Federation не может:

- менять Zone 0;
- объявлять local continuity;
- возвращать authority;
- отменять ANCHOR;
- напрямую писать в local active memory.

---

## 10.18. Temporal privacy

### 10.18.1. Mosaic risk

Невинные fragments во времени могут раскрыть:

- здоровье;
- финансы;
- привычки;
- отсутствие дома;
- эмоциональные триггеры;
- социальные связи;
- периоды уязвимости.

Риск зависит не только от sensitivity одного item, но и от composability.

### 10.18.2. Witness minimization

Auditability не требует хранить весь интимный контекст. Возможны:

- commitments вместо raw content;
- selective disclosure;
- redaction with retained hash;
- split retention;
- bounded access;
- privacy-preserving aggregation.

### 10.18.3. Right-to-forget conflict

Удаление может конфликтовать с continuity и audit. Нужны отдельные состояния:

```text
deleted operative content
retained non-readable commitment
retained legal/audit marker
continuity note about deliberate forgetting
```

---

## 10.19. Минимальный TAP claim envelope

```yaml
tap_claim:
  tap_id: stable-id
  profile: anchor_bound_c
  lineage:
    genesis_ref: ...
    current_branch: ...
    parent_branches: []
  anchor:
    identity_ref: ...
    status: present | absent | conflicted | succession_required
  substrate_manifest_ref: ...
  memory_root_ref: ...
  authority_root_ref: ...
  witness_root_ref: ...
  continuity:
    disposition: resume | rollback | replay | fork | archive | unresolved
    confidence: bounded
    evidence_refs: []
    gaps: []
  reality_freshness_ref: ...
  metabolic_profile_ref: ...
  active_obligations: []
  known_uncertainties: []
  prohibited_inferences: []
  signatures: []
```

---

## 10.20. Минимальные аксиомы транши II

```text
AX-01  Runtime cannot originate its own root authority.
AX-02  Behavioral similarity cannot establish continuity.
AX-03  Continuity and authority readmission are separate decisions.
AX-04  Memory mutation requires provenance, scope, witness and rollback.
AX-05  Aggregate drift must be evaluated across time windows.
AX-06  Witness is necessary but not sufficient for truth.
AX-07  Human approval must be protected from system-shaped coercion.
AX-08  Unknown or exhausted budget cannot silently become trust.
AX-09  Synthetic consensus cannot substitute for independent reality.
AX-10  Critical substrate effects are reversible, compensable, or precommit-gated.
AX-11  Federation cannot rewrite local constitutional root.
AX-12  Defense must preserve ordinary life and human autonomy.
AX-13  Archive, replay and memorial artefact carry no inherited active authority.
AX-14  Missing expected events are admissible anomaly evidence.
AX-15  Safety claims remain conditional on declared failure-domain assumptions.
AX-16  Observation, interpretation and adjudication remain separately attributable for critical L4 claims.
```

---

## 10.21. Открытые вопросы

1. Какая минимальная причинная связность достаточна для Resume?
2. Может ли continuity быть частичной по векторам `I_t`?
3. Как формально измерять relational continuity без вторжения в privacy?
4. Когда rollback с потерей памяти превращается в fork?
5. Какие artefacts shadow branch may return without becoming a fork, and when reconciliation creates a new line?
6. Каков статус обязательств, созданных до fork?
7. Как проводить succession ANCHOR без захвата процедуры?
8. Может ли institution выступать ANCHOR, и где находится human veto?
9. Как доказать независимость out-of-band witness при общей supply chain?
10. Как ограничивать complexity составного состояния?
11. Как измерять human attention budget без манипуляции метрикой?
12. Какие reality outcomes достаточно независимы от `c`?
13. Как не превратить witness в инфраструктуру тотального наблюдения?
14. Как поддерживать amendment Zone 0, не разрешая runtime-driven constitutional drift?
15. Где проходит граница между protective hibernation и фактическим прекращением присутствия?

---

## 10.22. Definition of Done для канонической модели

Документ готов к переходу в нормативный bundle, когда:

```text
1. Все термины имеют stable ID.
2. Identity vector принят или заменён явной альтернативой.
3. Continuity и authority readmission разведены в схемах.
4. Temporal domains типизированы.
5. Composite state имеет forbidden combinations.
6. ANCHOR autonomy получила отдельный trust boundary.
7. Substrate emergency control описан ниже runtime.
8. Federation local-root sovereignty формализована.
9. Metaphysical claims отделены от engineering claims.
10. Все открытые разногласия сохранены в dissent/open-question registry.
```

## 10.23. v0.3 operational bindings

The canonical concepts now bind to separate operational protocols rather than hiding thresholds inside prose:

```text
Metabolic Cost calibration        → document 17 + CALIBRATION/
Reality Debt caps                 → REGISTRY/reality_debt_caps.yaml
Witness independence declaration → document 18 + assurance checker
Multi-ANCHOR conflict             → document 18 + governance registry
Shadow branch termination        → document 18 + residual-state checker
```

These bindings remain subordinate to Zone 0, hard invariants and L4 human/physical safety. A scalar score, quorum count or deletion request cannot compensate for a failed constitutional guard.

## 10.24. v0.4 minimum trust kernel

The constitutional root is now assigned to a minimum trusted kernel rather than to `c` as a whole. The kernel consists of Constitution Store, Capability Broker, Memory Admission Gate, Witness Sequencer, Recovery Controller, Metabolic Meter, Trusted Time, Review/Release Admission and Emergency Control Plane.

```text
runtime cognition and ordinary verifier output remain outside TCB
```

Full definitions and dependency prohibitions are in document 20 and `REGISTRY/trusted_components.yaml`.
