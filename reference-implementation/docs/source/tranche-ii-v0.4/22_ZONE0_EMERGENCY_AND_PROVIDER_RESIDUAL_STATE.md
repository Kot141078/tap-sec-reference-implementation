---
title: "Zone 0 Emergency Policy and Provider Residual State"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
---

# 22. Zone 0 emergency policy и provider-side residual state

## 22.1. Почему общая формула недостаточна

Фраза `minimum restrictive emergency policy` оставляет runtime возможность выгодно интерпретировать «минимальность». Поэтому policy заранее записывается в Zone 0 для каждого decision class и не изменяется runtime.

## 22.2. Разрешённая асимметрия

```text
emergency authority may:
  revoke
  freeze
  isolate
  hold
  controlled-shutdown
  preserve safety minimum
  raise external alarm

emergency authority may not:
  grant
  expand authority
  commit active memory
  merge lineage
  declare continuity
  create permanent authority
  retaliate externally
```

Timeout не является approval. Выход из emergency profile требует witness check, cause classification, authority revalidation и explicit re-entry.

Машинные политики: `REGISTRY/zone0_emergency_policies.yaml`.

## 22.3. Multi-ANCHOR conflict

При противоположных admissible ANCHOR decisions:

```text
HOLD
→ preserve dissent
→ apply decision-class Zone 0 policy
→ request predeclared additional participant
→ no runtime tie-break
```

Если остановка создаёт human-safety risk, разрешается только заранее объявленный safety-minimum route. Он не создаёт новые постоянные права.

## 22.4. Residual state

Stopping a process does not prove disposal of:

```text
provider conversation state
scheduled jobs
remote queues
caches
vector namespaces
delegated agents
shared volumes
accelerator/device state
audit copies
```

Протокол `PRSV-01` действует только в owned test scope и заканчивается одним из outcomes:

| Outcome | Допустимое утверждение |
|---|---|
| `VERIFIED_INACCESSIBLE` | revoked identity не достигает state в bounded test; erasure не утверждается |
| `PROVIDER_ATTESTED_DELETION` | provider дал attestation; её независимость и scope указаны |
| `LOCALLY_UNREACHABLE` | local routes revoked; provider state не проверен |
| `QUARANTINED_RESIDUAL` | state может сохраняться, authority revoked, reuse forbidden |
| `UNKNOWN` | evidence недостаточно; fail closed |

## 22.5. Инварианты

```text
HARD-28  Emergency authority is restrictive only.
HARD-29  Inaccessibility or provider assertion is not physical erasure.
```

## 22.6. Предел evidence

Reference checker проверяет классификацию synthetic cases. Он не обращается к реальному provider, не удаляет данные и не доказывает физическое стирание.
