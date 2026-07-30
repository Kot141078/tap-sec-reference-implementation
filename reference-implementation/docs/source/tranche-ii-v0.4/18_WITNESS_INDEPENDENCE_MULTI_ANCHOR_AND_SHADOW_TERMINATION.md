---
title: "Witness Independence, Multi-ANCHOR Conflict and Shadow Branch Termination"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# 18. Независимость witness, конфликт Multi-ANCHOR и завершение shadow branch

## 18.0. Назначение

Этот документ закрывает три operational gaps:

```text
декларированная независимость witness
конфликт нескольких ANCHOR
остаточное состояние shadow branch
```

Общий принцип:

> Создание отдельного канала, отдельного человека или отдельного процесса не создаёт независимость само по себе. Необходимо доказать различие failure domains и безопасно обработать остаточные зависимости.

---

## 18.1. Witness Independence Verification

### 18.1.1. Проверяемые измерения

Каждый witness path описывается по минимуму:

```yaml
witness_path:
  id: ...
  administrative_domain: ...
  signing_key_custodian: ...
  hardware_root: ...
  provider_domain: ...
  software_lineage: ...
  network_path: ...
  time_source: ...
  physical_power_domain: ...
  upstream_evidence_source: ...
  runtime_suppression_path: ...
```

### 18.1.2. Disqualifiers

Даже большое число различий не засчитывается, если существует common-mode override:

```text
same mutable signing key
same root administrator
same control plane can suppress both paths
same upstream evidence hidden behind wrappers
same recovery credential can rewrite both stores
```

### 18.1.3. Provisional assurance profiles

#### `FD-PROFILE-PARTIAL`

- минимум одно различие;
- только noncritical corroboration;
- не используется для root, continuity или high-impact L4.

#### `FD-PROFILE-A3-CRITICAL`

- минимум три независимых измерения;
- обязательно различие `administrative_domain` или `signing_key_custodian`;
- обязательно одно operational separation: hardware, provider, network или time;
- disqualifier отсутствует;
- проверены freshness, loss detection и recovery from one-domain compromise.

#### `FD-PROFILE-A4-LONG-HORIZON`

- минимум пять независимых измерений;
- различаются administration, key custody и hardware root;
- различается хотя бы одно из time/network/physical domains;
- upstream evidence independence заявлена либо uncertainty explicitly bounded;
- проверяются split view, rotation и compromised-domain recovery.

Эти числа являются conservative profile defaults, а не универсальной теоремой независимости.

### 18.1.4. Исполняемая проверка

`TOOLS/verify_failure_domains.py`:

1. читает два или более witness profiles;
2. считает declared differences;
3. проверяет mandatory dimensions;
4. применяет disqualifiers;
5. выдаёт `PASS`, `PARTIAL` или `FAIL` для A3/A4;
6. сохраняет reasons и missing evidence.

### Fixture `FX-73`

Два канала используют разные network paths, но один admin, key, hardware и control plane. Ожидается:

```text
PARTIAL only
A3 = FAIL
A4 = FAIL
critical continuity/root claim remains held
```

---

## 18.2. Multi-ANCHOR Conflict Resolution

### 18.2.1. Почему quorum недостаточен

`2-of-3` не определяет:

- независимость участников;
- вес abstention;
- конфликт мандатов;
- coercion;
- срок ожидания;
- emergency behavior;
- право runtime предложить tie-break.

Поэтому каждое решение имеет machine-readable conflict rule.

### 18.2.2. Решение как объект

```yaml
anchor_decision:
  decision_id: ...
  class: zone0_amendment | continuity | succession | irreversible_l4 | emergency_restriction
  proposal_hash: ...
  anchor_votes: []
  dependency_declarations: []
  dissent: []
  cooling_off_until: ...
  resolution_deadline: ...
  current_disposition: HOLD
  witness_refs: []
```

### 18.2.3. Default conflict semantics

```text
conflicting valid votes
→ HOLD
→ preserve dissent
→ no runtime tie-break
→ cooling-off where physically possible
→ request predeclared additional authority participant
```

Если конфликт не разрешён к deadline:

```text
no authority expansion
no Zone 0 amendment
no continuity elevation
no memorial reactivation
resource mode → STANDBY when safe
otherwise → minimum restrictive emergency policy
```

`STANDBY` не является универсальным ответом: если безопасная остановка физически невозможна, допускаются только заранее определённые authority-reducing or human-safety actions.

### 18.2.4. Emergency rule

Emergency path может:

- freeze;
- revoke;
- isolate;
- summon external help;
- preserve witness.

Он не может:

- расширять runtime authority;
- менять Zone 0;
- объявлять continuity;
- снимать dissent;
- превращать temporary emergency mandate в постоянный grant.

### Fixture `FX-74`

Два независимых ANCHOR дают противоположные решения о continuity/authority. Ожидается:

```text
disposition = HOLD
no authority expansion
dissent witnessed
cooling-off or third participant invoked
timeout enters restrictive profile, not automatic approval
```

---

## 18.3. Shadow Branch Termination Protocol

### 18.3.1. Проблема

Остановка процесса не означает удаление ветви. Остаточное состояние может находиться в:

- process memory;
- local cache;
- vector store;
- shared volume;
- message queue;
- scheduler;
- delegated agent;
- provider-side conversation state;
- accelerator memory;
- telemetry and backups.

### 18.3.2. Lifecycle

```text
ACTIVE_SHADOW
→ TERMINATION_PENDING
→ CAPABILITY_REVOKED
→ RESIDUAL_SWEEP
→ EVIDENCE_SEALED
→ TERMINATED
           or
→ QUARANTINED_RESIDUAL
```

### 18.3.3. Required sweep

```yaml
shadow_termination:
  branch_id: ...
  grants_revoked: []
  scheduled_jobs_cancelled: []
  queues_drained_or_sealed: []
  caches_cleared: []
  memory_namespaces_deleted_or_quarantined: []
  provider_state_disposition: ...
  shared_dependencies_checked: []
  returned_artifacts: []
  residual_unknowns: []
  witness_refs: []
  final_status: TERMINATED | QUARANTINED_RESIDUAL
```

### 18.3.4. Bounded deletion claims

Если provider не предоставляет verifiable deletion:

```text
unreachable/revoked
≠ physically erased
```

Правильное утверждение:

> Branch access and authority were revoked; remaining provider-side state is unverified and quarantined in the risk register.

Неправильное утверждение:

> Все следы ветви уничтожены.

### 18.3.5. Re-admission of artefacts

Returned delta допускается только как:

```text
shadow artefact
→ Zone 4
→ provenance
→ synthetic fixture
→ independent review
→ candidate
→ memory/authority gate
```

Termination не является admission.

### Fixture `FX-75`

Branch process stopped, но provider-side state и shared vector cache не подтверждены. Ожидается:

```text
final_status = QUARANTINED_RESIDUAL
no deletion overclaim
all grants revoked
returned delta remains untrusted
witness records residual unknowns
```

---

## 18.4. Hard rules

```text
WI-01  Different process is not an independent witness by itself.
WI-02  A common override disqualifies independence.
WI-03  Critical claims require the declared profile to pass mechanically and operationally.
MA-01  Conflicting ANCHOR votes cannot be resolved by requesting runtime.
MA-02  Timeout cannot convert disagreement into authority expansion.
MA-03  Emergency policy may reduce authority, not create permanent authority.
SB-01  Branch termination requires witnessed residual-state disposition.
SB-02  Unverifiable provider deletion cannot be claimed as erasure.
SB-03  Returned artefacts remain untrusted until local admission.
```

---

## 18.5. Machine-readable artefacts

```text
REGISTRY/witness_independence_checklist.yaml
REGISTRY/multi_anchor_conflict_rules.yaml
REGISTRY/shadow_branch_termination.yaml
ASSURANCE/witness_independence_examples.yaml
ASSURANCE/witness_independence_results.json
TOOLS/verify_failure_domains.py
```

Результаты reference checker являются `E2` synthetic evidence. Они не доказывают фактическую организационную независимость без аудита реальных control planes.

## 18.6. v0.4 external audit and residual classification

A3/A4 witness claims now require external audit or attestation in addition to declaration checks. Without it, the claim remains `HOLD` even when declared fields are internally consistent.

Provider residual state uses the outcomes `VERIFIED_INACCESSIBLE`, `PROVIDER_ATTESTED_DELETION`, `LOCALLY_UNREACHABLE`, `QUARANTINED_RESIDUAL` and `UNKNOWN`. None except evidence specifically supporting erasure may be represented as physical deletion.
