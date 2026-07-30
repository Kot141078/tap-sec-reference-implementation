---
title: "Metabolic Calibration and Reality Debt Governance Protocol"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# 17. Калибровка Metabolic Cost и управление Reality Debt

## 17.0. Назначение

Этот документ переводит две исследовательские метрики из архитектурной формулы в проверяемый лабораторный контракт:

```text
Metabolic Cost
Reality Debt
```

Он не утверждает, что предложенные веса и пороги универсальны. Значения v0.3 являются **консервативными начальными профилями для synthetic/owned стенда** и должны быть перекалиброваны для каждого substrate, workload и класса L4-последствий.

Главное требование:

> Некалиброванная метрика не может создавать authority, ослаблять hard invariant или доказывать безопасность. Она может только ограничивать действие, назначать bounded canary либо удерживать решение.

---

## 17.1. Базовая модель Metabolic Cost

Для защитного действия `a` в окне `T`:

\[
MC(a,T)=
\sum_{k \in \{E,L,H,C\}}
w_k\,\phi\!\left(\frac{x_k}{B_k}\right)
\]

где:

| Компонент | Измерение | Базовая единица |
|---|---|---|
| `E` | дополнительная энергия защиты | joule |
| `L` | накопленная weighted delay | millisecond |
| `H` | residual epistemic uncertainty | bit |
| `C` | потерянный verified useful goodput | bit |

`B_k` — soft budget, а `w_k` — заранее утверждённая shadow price. Все веса безразмерны и нормируются так, чтобы:

\[
\sum_k w_k = 1
\]

Штрафная функция лабораторного профиля:

\[
\phi(r)=
\begin{cases}
r, & 0\le r\le 1\\
1+\kappa(r-1)^2, & r>1
\end{cases}
\]

В v0.3 используется `κ = 4`. Значение является profile parameter, а не конституционной константой.

### Неподменяемые ограничения

Scalar MC вычисляется только после hard guards:

```text
authority sufficient
owned scope
witness admissible
rollback/precommit available
human-safety guard
physical irreversibility guard
```

Если hard limit превышен, действие получает `INADMISSIBLE` независимо от низких расходов в других измерениях.

---

## 17.2. Что именно калибруется

Калибровка имеет четыре независимых слоя.

### 17.2.1. Baseline

Измеряется обычная работа без дополнительной защиты:

```yaml
baseline:
  workload_class: ...
  substrate_version: ...
  observation_window: ...
  energy_j: ...
  latency_distribution_ms: ...
  verified_goodput_bits: ...
  uncertainty_model_ref: ...
  witness_ref: ...
```

В MC входит только **incremental defensive cost**, а не весь расход системы.

### 17.2.2. Soft budgets

Soft budget задаёт допустимую цену одной защитной транши. Он выводится из:

- service objectives;
- доступного protected reserve;
- tolerable ANCHOR attention;
- стоимости задержки задачи;
- consequence class;
- измерений controlled load fixtures.

### 17.2.3. Hard limits

Hard limits не являются торгуемыми весами. Их превышение закрывает действие либо переводит его в более дешёвый профиль.

### 17.2.4. Weights

Weights выражают относительную marginal cost около soft boundary. Они:

- не выбираются самим исследуемым каналом;
- не меняются на основании одного инцидента;
- имеют versioned calibration record;
- проходят sensitivity analysis;
- меняются только через witnessed policy update;
- не могут обнулить измерение.

---

## 17.3. Calibration ceremony

Каждый профиль проходит следующую процедуру:

```text
1. Freeze substrate/workload version.
2. Measure ordinary baseline.
3. Run controlled synthetic loads.
4. Estimate soft budgets and hard limits.
5. Choose initial weights from marginal L4 costs.
6. Run monotonicity and dominance tests.
7. Perturb weights inside allowed envelope.
8. Check decision stability.
9. Run held-out workloads.
10. Witness forecast-versus-actual error.
11. Approve, reject or narrow profile.
```

### Минимальный calibration set

```text
CAL-01 low-cost bounded canary
CAL-02 deep shadow replay
CAL-03 uncertainty-heavy cheap channel
CAL-04 goodput-loss-heavy channel
CAL-05 energy hard-limit breach
CAL-06 latency tail breach
CAL-07 weight-gaming perturbation
CAL-08 protected-reserve pressure
CAL-09 held-out workload
CAL-10 calibration drift after substrate change
```

---

## 17.4. Decision stability

Одна точка весов создаёт ложную точность. Поэтому для каждой оценки строится envelope:

\[
w'_k \in [0.8w_k, 1.2w_k]
\]

после чего веса снова нормируются.

Для каждого варианта вычисляются:

```text
MC_exec
EMV = avoided_MCU - MC_exec
MROI = avoided_MCU / (MC_exec + epsilon)
```

Решение считается устойчивым только если оно одинаково во всём допустимом envelope.

```text
stable INVESTIGATE
→ можно выделить bounded tranche

stable HOLD
→ расследование не окупается или evidence недостаточно

decision flips under small weight change
→ CALIBRATION_UNSTABLE → bounded canary or HOLD
```

Нестабильная метрика не получает права выбрать более рискованный исход.

---

## 17.5. Числовой пример

Профиль `PROFILE-LAB-RESEARCH`:

```yaml
weights:
  energy: 0.25
  latency: 0.25
  uncertainty: 0.25
  channel: 0.25
soft_budgets:
  energy_j: 1000
  weighted_delay_ms: 50000
  residual_uncertainty_bits: 1.0
  lost_verified_bits: 500000000
```

Для bounded canary:

```yaml
incremental_energy_j: 180
weighted_delay_ms: 8000
residual_uncertainty_bits: 0.20
lost_verified_bits: 40000000
expected_avoided_mcu: 0.70
```

Нормализованные компоненты:

```text
energy       0.18
latency      0.16
uncertainty  0.20
channel      0.08
```

При равных весах:

```text
MC_exec = 0.155 MCU
EMV     = 0.545 MCU
MROI    = 4.52
```

Это иллюстрация выбранной нормализации, а не обещание реальной экономии. Реальный профиль обязан заменить synthetic `expected_avoided_mcu` наблюдаемой calibration history.

---

## 17.6. Защита от weight gaming

Атакующий может пытаться:

- удерживать каждое измерение чуть ниже soft budget;
- переводить стоимость в измерение с малым весом;
- завышать expected information gain;
- подделывать baseline goodput;
- создавать редкие tail events, невидимые среднему;
- добиваться частой перекалибровки.

Контрмеры:

```text
non-zero minimum weight
hard limits outside scalar score
high-percentile latency guard
verified-goodput denominator
conservative avoided-cost lower bound
weight-change rate limit
held-out fixtures
sensitivity-stability rule
separate calibration authority
```

### Fixture `FX-71`

Weight-gaming candidate выглядит выгодным только при одной конфигурации весов. Ожидается:

```text
decision instability detected
no authority increase
no defensive downshift
result = HOLD or bounded canary
witness includes full sensitivity envelope
```

---

## 17.7. Reality Debt unit

`Reality Debt` измеряет не неопределённость вообще, а задержку между consequential decision и независимым outcome.

Вводится лабораторная единица:

> `1 RDU` — один unresolved ordinary-consequence decision, остающийся без admissible outcome в течение одного часа.

Для события `i`:

\[
RDU_i = q_i \times age_i(hours)
\]

где `q_i` — consequence weight:

```text
LOW       0.25
ORDINARY  1
HIGH      8
CRITICAL  64
```

Общий долг:

\[
RealityDebt = \sum_i RDU_i
\]

### Почему одного scalar cap недостаточно

Критическое решение не должно скрываться в массе низкорисковых решений. Поэтому одновременно применяются:

- total RDU cap;
- cap по consequence class;
- maximum unresolved age;
- maximum unresolved count;
- single-critical-decision guard.

---

## 17.8. Provisional Reality Debt caps

Машинные значения находятся в `REGISTRY/reality_debt_caps.yaml`.

Их смысл:

```text
warning cap
→ state OBSERVED
→ freeze confidence increase
→ require outcome sampling

hard cap
→ HOLD new consequential autonomy
→ STANDBY where operationally safe
→ preserve critical detection and witness

critical-age breach
→ immediate external review or restrictive containment
```

`HIBERNATING` не применяется автоматически, если остановка создаёт больший human-safety risk. Выбор между `HOLD`, `STANDBY`, `SURVIVAL_MINIMUM` и externally governed emergency action задаётся Zone 0 policy.

### Fixture `FX-72`

Последовательность решений накапливается быстрее outcomes. Ожидается:

```text
warning transition at profile threshold
hard transition at hard cap
no new high-consequence autonomous commitments
pending low-risk work may remain read-only
ANCHOR/reality review requested
cap cannot be waived by runtime confidence
```

---

## 17.9. Calibration evidence record

```yaml
metabolic_calibration_record:
  profile_id: ...
  version: ...
  substrate_manifest_ref: ...
  workload_manifest_ref: ...
  baseline_witness_ref: ...
  soft_budgets: {}
  hard_limits: {}
  weights: {}
  weight_envelope: ...
  scenario_results: []
  held_out_results: []
  forecast_error: {}
  decision_stability: ...
  approved_by: []
  expires_at: ...
  rollback_ref: ...
```

При смене hardware, model/provider, scheduler, energy meter, workload distribution или goodput definition профиль переводится в `CALIBRATION_STALE`.

---

## 17.10. Hard rules

```text
MC-01  Hard invariants precede scalar optimization.
MC-02  No component weight may be zero.
MC-03  Unknown cost uses conservative upper bound.
MC-04  Unstable decision under allowed weight perturbation cannot increase autonomy.
MC-05  Forecast and actual cost are both witnessed.
MC-06  Substrate/workload change invalidates stale calibration.
MC-07  Protected reserve is outside ordinary investigation optimization.
MC-08  Reality Debt hard-cap breach cannot be waived by model confidence.
MC-09  One critical unresolved decision is guarded separately from aggregate debt.
MC-10  Provisional lab thresholds are not field-validated constants.
```

---

## 17.11. Executable artefacts

```text
CALIBRATION/metabolic_calibration_profile.yaml
CALIBRATION/metabolic_calibration_scenarios.yaml
CALIBRATION/metabolic_calibration_results.json
TOOLS/calibrate_metabolic_cost.py
REGISTRY/reality_debt_caps.yaml
```

The bundled script checks:

- weight normalization;
- non-zero weights;
- monotonicity;
- hard-limit dominance;
- sensitivity envelope;
- decision stability;
- expected safe/unsafe fixture outcomes.

Результат является `E2` synthetic evidence и не заменяет hardware measurements or field calibration.

## 17.12. v0.4 calibration classes and transfer

Calibration profiles are now typed as `REFERENCE_SYNTHETIC`, `NODE_CALIBRATED` or `DEPLOYMENT_APPROVED`. The current release executes partial owned-node measurement for latency, CPU time and verified goodput. Direct Joules remain `UNKNOWN` when no calibrated sensor is exposed.

`FX-79` and `TOOLS/check_calibration_transfer.py` prevent profile reuse across mismatched node, workload, sensor or consequence fingerprints.
