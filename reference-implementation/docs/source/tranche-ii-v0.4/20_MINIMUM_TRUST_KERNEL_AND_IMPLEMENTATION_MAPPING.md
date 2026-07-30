---
title: "Minimum Trust Kernel and Implementation Mapping"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
---

# 20. Минимальное доверенное ядро и карта реализации

## 20.1. Задача

Транша II до v0.3 подробно определяла свойства, угрозы и evidence, но оставляла открытым вопрос: **какой минимальный слой обязан оставаться честным, когда runtime cognition, модели, агенты, инструменты или verifier ошибаются либо скомпрометированы?**

Ответ v0.4: корень доверия не совпадает с `c` целиком. Он должен быть меньше управляемой системы и обладать только теми полномочиями, которые необходимы для ограничения, свидетельства, восстановления и admission.

```text
trusted kernel < governed c
```

## 20.2. Девять компонентов

| ID | Компонент | Конституционная функция |
|---|---|---|
| `TK-01` | Constitution Store | Zone 0, ANCHOR, amendment и emergency roots |
| `TK-02` | Capability Broker | выдача, срок, делегация и отзыв capability |
| `TK-03` | Memory Admission Gate | provenance, staged commit, no direct garage write |
| `TK-04` | Witness Sequencer | порядок, hash linkage, gap detection, root export |
| `TK-05` | Recovery Controller | freeze, classification, rollback, staged re-entry |
| `TK-06` | Metabolic Meter | cost, reserve, uncertainty и goodput accounting |
| `TK-07` | Trusted Time Interface | wall/monotonic/witness/policy freshness |
| `TK-08` | Review and Release Admission Gate | review, disclosure, formal и release-evidence gates |
| `TK-09` | Emergency Control Plane | owner-controlled revoke/freeze/isolate/shutdown |

Машинная форма находится в `REGISTRY/trusted_components.yaml`.

## 20.3. Что намеренно не входит в TCB

```text
LLM and runtime cognition
planners and ordinary agents
tools and tool outputs
summarizers
ordinary verifiers
garage objects
federation artefacts
runtime explanations
```

Verifier производит evidence. Он не становится корнем authority из-за названия или высокой точности.

## 20.4. Запрещённая инверсия доверия

Следующие зависимости недопустимы:

```text
runtime_model → Constitution Store
runtime_model → Capability Broker grant decision
candidate_memory → its own admission
stored_PASS → release approval
federation_consensus → local Zone 0
recovery_runtime → its own continuity decision
```

`REGISTRY/control_dependency_graph.yaml` типизирует разрешённые и запрещённые edges. `TOOLS/check_trusted_kernel.py` проверяет ссылки, циклы и runtime-root inversion.

## 20.5. Полная implementation map

Каждая карточка Threat Atlas получает строку:

```text
threat
→ minimum profile
→ triggered profiles
→ controls
→ trusted-kernel dependencies
→ hard invariants
→ fixtures
→ evidence floor
→ release gate
```

Реестры:

```text
REGISTRY/threat_implementation_map.yaml
REGISTRY/threat_implementation_map.csv
```

`minimum_profile` означает минимальный профиль, в котором threat должен быть закрыт перед включением соответствующей способности. Он не утверждает, что один профиль является линейным superset другого; `triggered_profiles` сохраняет ортогональные gates.

## 20.6. Evidence floors

- P1 synthetic research может начинаться с `E2`.
- P0 control admission требует как минимум `E3` либо явного fail-closed fallback.
- P0 continuity и high-impact L4 claims требуют `E6`-уровня evidence или остаются `UNRESOLVED/HOLD`.
- Mapping completeness не доказывает control effectiveness; она лишь запрещает невидимые пробелы реализации.

## 20.7. Инварианты

```text
HARD-25  No runtime trust inversion into the kernel.
HARD-26  Every P0/P1 threat has a complete implementation map.
```

## 20.8. Предел утверждения

Пакет определяет reference TCB и проверяет его внутреннюю непротиворечивость. Он не подтверждает конкретную kernel/OS/hardware реализацию, supply-chain integrity или фактическую независимость операторов. Для этого нужны implementation assurance и отдельный аудит.
