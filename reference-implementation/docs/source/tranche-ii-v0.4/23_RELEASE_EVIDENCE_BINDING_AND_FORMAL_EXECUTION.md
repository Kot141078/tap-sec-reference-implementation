---
title: "Release Evidence Binding and Formal Execution"
version: "0.4"
status: "PRE-NORMATIVE / TLC GATE CONDITIONAL"
---

# 23. Связывание release evidence и формальное исполнение

## 23.1. Stored PASS не является текущим evidence

Release gate принимает не наличие файла, а связь:

```text
this checker source
+ these exact inputs
+ this environment
+ these current results
→ this release evidence record
```

`RELEASE_EVIDENCE.json` содержит hashes checker sources, registries/fixtures, generated results, environment fingerprint и formal-gate status. `ASSURANCE/release_evidence_verification.json` повторно проверяет эти hashes.

Manifest затем связывает все package files, а внешний Release Root связывает manifest и ZIP. Manifest и Release Root остаются недоверенными до подписи или внешнего timestamp/anchor.

## 23.2. Reviewer independence

Каждый reviewer до claim of independence предоставляет dependency declaration по schema:

```text
SCHEMAS/reviewer_dependency_declaration.schema.json
```

Неизвестное поле снижает evidence ceiling. Повторный reviewer/provider lineage не создаёт новый независимый vote.

## 23.3. Formal gate FX-13

Нормативный formal gate требует:

```text
pinned TLC release and checksum
exact TLA+ module hash
exact safe/unsafe config hashes
SANY/TLC execution logs
SAFE configuration: all invariants pass
UNSAFE configuration: expected continuity/readmission counterexample
current execution timestamp and environment
```

Включённый runner использует stable `tla2tools.jar` v1.7.4 и ожидаемый SHA-1, записанный в `FORMAL/tla2tools-v1.7.4.sha1`. Если binary отсутствует или checksum отличается, gate имеет статус `BLOCKED`, а не PASS.

## 23.4. Почему binary не включён

Пакет не распространяет сторонний JAR. Он хранит version pin, checksum, exact commands и expected assertions. В изолированном runtime v0.4 binary отсутствует, поэтому TLC status остаётся `BLOCKED_MISSING_TOOL_BINARY`, если независимый запуск не предоставит допустимый result bundle.

Python bounded explorer остаётся E2 synthetic cross-check и не называется TLC.

## 23.5. Инварианты

```text
HARD-30  Release evidence is hash-bound to exact current execution inputs.
HARD-31  Independent review requires a complete dependency declaration.
HARD-32  A3/A4 witness independence requires external audit/attestation.
HARD-33  TLC claims require current pinned-tool execution.
```

## 23.6. Normative readiness

`REGISTRY/normative_readiness_gates.yaml` задаёт блокирующие gates. Пока TLC, human expert reviews и signed/external release anchor отсутствуют, статус остаётся:

```text
PRE-NORMATIVE
NOT PRODUCTION READY
NORMATIVE CANDIDATE GATE: NOT PASSED
```
