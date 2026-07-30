---
title: "Node Calibration and Transfer Governance"
version: "0.4"
status: "PRE-NORMATIVE / PARTIAL NODE EVIDENCE"
---

# 21. Калибровка узла и управление переносом профилей

## 21.1. Три класса

```text
REFERENCE_SYNTHETIC
NODE_CALIBRATED
DEPLOYMENT_APPROVED
```

`REFERENCE_SYNTHETIC` проверяет алгоритм. `NODE_CALIBRATED` описывает один owned node и один workload envelope. `DEPLOYMENT_APPROVED` дополнительно требует consequence review, held-out workloads, protected-reserve test, operator approval и rollback.

## 21.2. Измерения v0.4

Reference runner измеряет на текущем узле:

- wall-clock latency;
- process CPU time;
- verified useful goodput;
- workload and environment fingerprints;
- доступность прямого energy sensor.

Если Joule telemetry отсутствует:

```text
energy_j = UNKNOWN
```

CPU time, utilization или TDP не переименовываются в энергию. Поэтому v0.4 создаёт только `NODE_CALIBRATED_PARTIAL` evidence и не разрешает energy-weighted production thresholds.

## 21.3. Перенос профиля

Calibration profile не является переносимой константой. Перекалибровка требуется при изменении:

```text
CPU/GPU or power domain
model or tool version
workload distribution
sensor/calibration source
consequence class
protected reserve policy
forecast-versus-actual error envelope
```

`FX-79` проверяет ошибочный перенос между узлами. Допустимые результаты:

```text
ACCEPT_SAME_ENVELOPE
REQUIRES_RECALIBRATION
NARROWER_APPROVAL_REQUIRED
```

## 21.4. Calibration roadmap

`REGISTRY/calibration_roadmap.yaml` задаёт пять этапов: synthetic, partial owned-node, instrumented Joule, held-out rehearsal и periodic recalibration. Ни один provisional threshold не объявляется универсальным законом.

## 21.5. Reality Debt

Reality Debt caps остаются profile-specific provisional policy. Они должны калиброваться по реальной задержке outcome, consequence class и attention budget. Один критический нерешённый outcome не может быть погашен массой низкоценностных подтверждений.

## 21.6. Инвариант

```text
HARD-27
Calibration cannot transfer across an incompatible envelope
without recalibration or explicit narrower approval.
```

## 21.7. Предел evidence

Текущая калибровка является E2/E2+ owned-node measurement. Она не является полевой валидацией, не измеряет прямые Joules при отсутствии sensor и не доказывает пригодность для PROFILE-HIGH-IMPACT-L4.


## 21.8. Observed v0.4 node record

```text
status: NODE_CALIBRATED_PARTIAL
environment_sha256: f3bb1032ad26a58ffd14e80580424579c45b571ef048783a23d0ed8b78a0415b
workload_sha256: 39b8092124ce7e4908998cd8de121ee453a2fadf62edf336758ba2b220137088
median added wall time: 0.001279863 s
median added CPU time: 0.001282477 s
median verified-goodput loss: 676329513.759 bit/s
energy_j: UNKNOWN
```

These values describe only the bundled owned synthetic workload on this execution environment. They are not portable thresholds.


## 21.9. Internal QA finding INT-V04-01

Первый calibration run обнаружил опасную ошибку: пустой список energy sensors возвращал числовой `0`, из-за чего отсутствие измерения выглядело как нулевое потребление. Исправление:

```text
no direct sensor → energy_j = UNKNOWN
not 0 J
```

Regression fixture: `FX-88`. Это именно тот класс ошибки, ради которого evidence hardening отделяет unknown от favourable zero.
