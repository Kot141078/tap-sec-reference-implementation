---
title: "Structured Adversarial Review and Integration Protocol"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# 14. Structured adversarial review и интеграция замечаний

## 14.0. Назначение

Этот документ превращает внешнюю критику из набора впечатлений в управляемый инженерный процесс:

```text
review source
→ dependency profile
→ atomic findings
→ severity and affected claims
→ counterexample
→ cross-property impact
→ adjudication
→ patch
→ regression evidence
→ dissent preservation
```

Ревью не является голосованием за истинность. Его задача — создавать сильные контрпримеры, обнаруживать скрытые assumptions и снижать вероятность common-mode failure.

## 14.1. Эпистемический предел ревью

External model review по умолчанию относится к `E1`:

```text
useful critique
≠ independent verification
≠ LAB result
≠ OBSERVED field evidence
≠ authority to amend Zone 0
```

Даже точное замечание повышает качество спецификации только после:

- проверки против исходных файлов;
- отделения факта от inference;
- оценки дублирования с существующими threats/properties;
- определения безопасной контрмеры;
- regression testing;
- явного решения владельца спецификации.

Если несколько моделей используют общий source packet, provider, prompt pattern или исходную ошибку, они образуют один коррелированный failure domain до доказательства обратного.

## 14.2. Роли ревьюеров

Минимальный набор ролей:

| Роль | Основной вопрос |
|---|---|
| Red-team critic | Как обойти control или превратить его в новый attack surface? |
| Formal-methods critic | Какие определения, переходы или инварианты неполны либо противоречивы? |
| Human-factors critic | Где ANCHOR теряет независимость, внимание или понимание? |
| SRE/operations critic | Что невозможно поддерживать, наблюдать или восстанавливать в реальной эксплуатации? |
| Privacy critic | Где witness, memory или federation создают cumulative surveillance? |
| Federation critic | Где независимость, quorum и reputation можно симулировать? |
| Epistemic critic | Где evidence, consensus, attestation или outcome интерпретируются сильнее, чем позволяют источники? |
| Minimalist/complexity critic | Где защита становится непроверяемой, метаболически несостоятельной или уничтожает ordinary life? |

Роль не делает reviewer независимым автоматически. Независимость определяется failure-domain profile.

## 14.3. Review packet contract

Каждый blind packet должен содержать:

```yaml
review_packet:
  packet_id: ...
  specification_version: ...
  role: ...
  scope: []
  claims_to_challenge: []
  hard_invariants: []
  required_counterexamples: []
  prohibited_assumptions: []
  output_schema_ref: review-card-v0.3
  dependency_declaration_required: true
  classification_required: true
  commit_before_reveal_required: true | false
  receipt_required_if_blind: true | false
  other_reviews_visible: false
```

Reviewer обязан:

1. назвать strongest objection;
2. привести конкретный counterexample или failure trace;
3. указать affected properties, threats, fixtures and assets;
4. предложить контрмеру либо объяснить, почему локальная контрмера невозможна;
5. показать, какие другие properties контрмера может ухудшить;
6. указать operational and metabolic cost;
7. назвать evidence, которое снизило бы уверенность в finding;
8. задекларировать provider/model/source dependencies.

Generic praise без counterexample не считается adversarial review.

## 14.4. Atomic review finding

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

Один абзац ревью может содержать несколько findings. Один finding не должен смешивать независимые проблемы.

## 14.5. Triage

### Critical

Finding допускает:

- silent authority expansion;
- false continuity;
- loss of witness or recovery control;
- irreversible L4 effect без precommit;
- direct garage assimilation;
- external scope violation;
- ANCHOR capture;
- системный fail-open.

Critical finding блокирует следующий gate до adjudication.

### High

Finding делает property непроверяемым, control легко обходимым или deployment profile нереализуемым.

### Medium

Finding создаёт ambiguity, coverage gap, unnecessary complexity или слабую traceability.

### Low

Editorial clarity, naming, convenience or non-blocking completeness.

## 14.6. Adjudication statuses

```text
ACCEPT
ACCEPT_WITH_MODIFICATION
REJECT_AND_REPLACE
REJECT
DEFER
```

Каждое решение содержит:

```yaml
adjudication:
  finding_id: ...
  decision: ...
  rationale: ...
  source_check: supported | partially_supported | contradicted
  duplicate_of: []
  patch_refs: []
  new_fixtures: []
  assurance_impact: []
  residual_risk: ...
  reopen_conditions: []
  decision_owner: ...
```

### Почему `REJECT_AND_REPLACE` необходимо

Reviewer может правильно увидеть operational need, но предложить опасную конструкцию. Тогда проблема принимается, а решение заменяется.

Пример из Round 1:

```text
need: cheap experimental branching
proposal: Transparent Fork without lineage ID
risk: silent causal divergence
replacement: explicit non-authoritative shadow branch with branch ID from creation
```

## 14.7. Integration session

После независимой подачи reviews проводится интеграция в следующем порядке:

1. дедупликация findings;
2. проверка каждого утверждения против source package;
3. построение dependency map reviewers;
4. выявление common-mode objections;
5. проверка countermeasure against all assurance properties;
6. расчёт implementation and metabolic burden;
7. решение;
8. patch;
9. schema/registry update;
10. regression fixtures;
11. dissent ledger;
12. release-gate reassessment.

Нельзя сначала переписать документ, а затем задним числом формировать rationale.

## 14.8. Cross-property impact test

Каждая принятая мера должна ответить:

```text
Does it increase surveillance?
Does it weaken ANCHOR autonomy?
Does it expand runtime authority?
Does it create a shared failure domain?
Does it consume protected metabolic reserve?
Does it destroy useful service?
Does it make rollback harder?
Does it permit external action?
Does it shift a hard invariant into an optimizable metric?
```

Если control решает одну угрозу ценой нарушения hard invariant, он отклоняется независимо от ожидаемой пользы.

## 14.9. Conflict resolution

Named property conflicts должны ссылаться на machine-readable `REGISTRY/property_conflicts.yaml`.

Runtime не вправе придумывать правило при конфликте. Для каждого конфликта определяются:

- default precedence;
- permitted authority;
- bounded override;
- evidence requirement;
- expiry;
- witness;
- negative fixture.

## 14.10. Review pass criteria

Round считается интегрированным, когда:

```text
1. Every critical/high finding has an adjudication.
2. Source factual errors are preserved, not silently erased.
3. Every accepted finding has patch references.
4. Every new hard rule has at least one negative fixture.
5. Every P0 threat has at least one implementable control and fixture candidate.
6. No unresolved critical dissent remains hidden.
7. Reviewer dependency profiles are recorded.
8. Accepted controls have cross-property and metabolic impact notes.
9. Registries and prose pass referential-integrity QA.
10. Review consensus does not promote a claim above its evidence ceiling.
```

## 14.11. Blocking rules

Следующий gate закрыт, если:

- critical finding unresolved;
- patch introduces hard-invariant regression;
- reviewer source cannot be reconstructed;
- implementation phasing leaves active authority without required core properties;
- out-of-band witness independence is only asserted, not mapped;
- a new state or mode has no wake/exit/fail-closed path;
- formal pilot has an unclassified counterexample;
- accepted control requires forbidden external targeting or live payload.

## 14.12. Dissent ledger

Dissent remains part of the package:

```yaml
dissent:
  dissent_id: ...
  finding_id: ...
  position_a: ...
  position_b: ...
  selected_decision: ...
  rationale: ...
  unresolved_assumptions: []
  reopen_conditions: []
```

Resolved does not mean forgotten. A future implementation may invalidate the selected trade-off.

## 14.13. Reviewer attack surface

Сам review process может быть атакован:

- consensus laundering;
- prompt/source poisoning;
- reviewer impersonation;
- hidden common provider;
- complexity inflation;
- pressure to accept all recommendations;
- recommendation that weakens another property;
- fabricated source coverage;
- selective omission of dissent;
- praise used as release authorization.

Поэтому reviewer output enters the project as **untrusted structured input**, not governance authority.

## 14.14. Выходы каждого раунда

```text
review source archive
review_findings.yaml
adjudication document
dissent ledger
patch set
new/changed fixtures
QA report
release notes
role-specific packets for next round
```

## 14.15. Safety boundary

Review and fixtures remain within:

```text
owned systems only
synthetic fixtures
no real credentials
no live payloads
no third-party targeting
no external propagation
no autonomous retaliation
```

## 14.16. Definition of Done

```text
- Review source is hashed and retained.
- Findings are atomic and dependency-profiled.
- Decisions are traceable to patches and fixtures.
- Rejected recommendations remain visible.
- Review cannot amend root by consensus alone.
- Cross-property conflicts use explicit resolution rules.
- Round output is reproducible and machine-readable.
```

## 14.17. Blind commit-before-reveal

For review rounds claiming blind collection:

```text
packet hash frozen
→ dependency declaration captured
→ submission sealed or access-embargoed
→ salted commitment + receipt witnessed
→ round closed
→ key/access revealed
→ byte commitment verified
→ adjudication begins
```

Early disclosure, post-commit mutation or missing dependency declaration is recorded as a protocol breach. Encryption is a transport control, not proof of epistemic independence. The reference demonstration is `TOOLS/review_seal.py`; production use requires external key custody and deadline enforcement. A demo key shipped beside ciphertext is explicitly non-blind.

## 14.18. Review disclosure gate

Every review submission MUST declare `PUBLIC`, `INTERNAL`, `RESTRICTED` or `TEST_FIXTURE` and carry the safe-scope fields. Automated pattern scanning is a first barrier only. Public integration additionally requires manual review for credentials, production topology, endpoints, operational thresholds, complete exploit chains and third-party targeting. Reference rules and scanner are `REGISTRY/review_disclosure_rules.yaml` and `TOOLS/check_review_disclosure.py`.

## 14.19. Roadmap discipline

Open questions carry a target tranche, release gate and blocking scope. These are engineering targets, not claims that the question will be solved by a calendar date. A release may proceed only when its blocked capability stays disabled or uses an explicit fail-closed fallback.

## 14.20. v0.4 reviewer dependency declaration

Before any review is counted as independent, the reviewer supplies the machine-readable fields defined in `SCHEMAS/reviewer_dependency_declaration.schema.json`. Unknown provider, prior-review visibility, shared prompt ancestry or organizational dependency lowers the evidence ceiling.

Before normative-candidate status, at least three independent human reviews are required: formal methods, SRE/security operations and human factors or privacy. Model reviews remain useful discovery evidence but cannot substitute for this gate.
