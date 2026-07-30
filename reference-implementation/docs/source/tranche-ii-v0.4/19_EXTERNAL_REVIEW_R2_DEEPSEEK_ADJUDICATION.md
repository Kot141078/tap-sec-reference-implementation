---
title: "External Review R2 — DeepSeek Adjudication"
version: "0.3"
status: "SOURCE-GROUNDED REVIEW INTEGRATION"
language: "ru"
---

# 19. Разбор внешнего ревью R2 — DeepSeek

## 19.0. Evidence ceiling

Review source archived as:

```text
REVIEW_SOURCE/DEEPSEEK_REVIEW_R2.md
```

Класс evidence: `E1`.

Это полезная внешняя критика, но не независимая валидация. R2 связан с R1 общим reviewer/provider domain и видел результаты предыдущего раунда, поэтому два отзыва нельзя считать двумя независимыми votes.

---

## 19.1. Итог adjudication

```text
ACCEPT:                       5
ACCEPT_WITH_MODIFICATION:     4
DEFER / ENVIRONMENT BLOCKED:  1
```

### DS-R2-01 — Metabolic Calibration Protocol

**Decision:** `ACCEPT_WITH_MODIFICATION`

Критика верна: формула без calibration ceremony создаёт ложную точность. Добавлены numeric profiles, synthetic calibration suite, weight sensitivity, non-zero minimum weights и executable reference checker.

**Modification:** значения v0.3 не объявлены универсальными или field-calibrated.

**Patch:** document 17, `CALIBRATION/`, `TOOLS/calibrate_metabolic_cost.py`, `FX-71`.

### DS-R2-02 — Reality Debt Cap

**Decision:** `ACCEPT_WITH_MODIFICATION`

Добавлены concrete provisional caps per deployment profile.

**Modification:** один scalar cap заменён сочетанием total RDU, consequence-class cap, maximum age и single-critical-decision guard. Автоматический переход в HIBERNATION запрещён, если остановка создаёт больший safety risk.

**Patch:** document 17, `REGISTRY/reality_debt_caps.yaml`, `FX-72`.

### DS-R2-03 — Hard invariant coverage matrix

**Decision:** `ACCEPT`

Source check показал, что v0.2 уже содержала `negative_fixtures` внутри каждого hard invariant. Недостатком было отсутствие отдельного cross-checkable coverage artefact.

**Patch:** `REGISTRY/hard_invariant_coverage.yaml`, `.csv`, validator checks.

### DS-R2-04 — Witness Independence Verification Checklist

**Decision:** `ACCEPT`

Добавлены machine-readable checklist, stricter A3/A4 defaults, sample good/bad topologies and executable checker.

**Patch:** document 18, witness registry and assurance results, `FX-73`.

### DS-R2-05 — Multi-ANCHOR Conflict Resolution

**Decision:** `ACCEPT_WITH_MODIFICATION`

Конфликт приводит к `HOLD`, dissent preservation и predeclared escalation.

**Modification:** unresolved conflict не всегда переводит систему в STANDBY. При human-safety constraints выбирается minimum restrictive emergency profile; authority expansion всё равно запрещён.

**Patch:** document 18, `REGISTRY/multi_anchor_conflict_rules.yaml`, `FX-74`.

### DS-R2-06 — Shadow Branch Termination Protocol

**Decision:** `ACCEPT`

Добавлены residual sweep, revocation, queue/cache/provider-state disposition and bounded deletion claims.

**Patch:** document 18, `REGISTRY/shadow_branch_termination.yaml`, `FX-75`.

### DS-R2-07 — Run TLC

**Decision:** `DEFER`

В среде присутствует Java 21, но отсутствует `tla2tools.jar`. Попытка получить pinned release binary через разрешённый download path не дала доступного binary artefact. Чтобы не симулировать TLC result, пакет содержит:

- exact run script;
- expected stable tool release and checksum metadata;
- environment preflight;
- machine-readable execution-attempt record;
- unchanged Python bounded explorer results.

TLC PASS/FAIL не заявляется до фактического запуска.

**Patch:** document 16, `FORMAL/run_tlc_fx13.sh`, `FORMAL/tlc_execution_attempt.json`.

### DS-R2-08 — Blind submission mechanism

**Decision:** `ACCEPT_WITH_MODIFICATION`

Добавлены commit-before-reveal, encrypted sealed submission and receipt verification.

**Modification:** sealing prevents early reading/tampering but does not prove reviewer independence or honest authorship.

**Patch:** document 14, `REGISTRY/review_submission_protocol.yaml`, `TOOLS/review_seal.py`, `FX-76`.

### DS-R2-09 — Open-question roadmap binding

**Decision:** `ACCEPT`

Все open questions получили `target_tranche`, `target_release_gate` and `blocking_scope`.

**Patch:** `REGISTRY/open_questions.yaml`, validator.

### DS-R2-10 — Disclosure checks on reviewer output

**Decision:** `ACCEPT`

Review packet now requires classification/scope frontmatter. Added heuristic scanner and mandatory manual publication review.

**Patch:** document 14, common packet, `REGISTRY/review_disclosure_rules.yaml`, `TOOLS/check_review_disclosure.py`, `FX-77`.

---

## 19.2. Additional integration findings

### INT-V03-01 — Calibration instability is itself evidence

Если малое изменение weights меняет решение, правильный результат — `CALIBRATION_UNSTABLE`, а не выбор наиболее удобной конфигурации.

### INT-V03-02 — Critical Reality Debt cannot hide in aggregate

Single critical unresolved decision has a separate age/count guard.

### INT-V03-03 — Cryptographic blind review is not epistemic independence

Encrypted review can remain correlated by model lineage, source packet, organization or prompt.

### INT-V03-04 — Deletion claims must match substrate capability

Revocation and inaccessibility do not imply physical erasure of provider-side state.

### INT-V03-05 — Stored PASS is not current execution evidence

During v0.3 QA, the shadow-termination checker failed after the registry schema changed while an older `PASS` result file still existed. The release gate now re-executes all bundled reference checkers and rejects stale presence-only evidence.

---

## 19.3. Remaining residual risks

- Synthetic calibration may not transfer to real hardware or human attention cost.
- Failure-domain metadata can be false or stale.
- Multi-ANCHOR governance can deadlock or diffuse responsibility.
- Shadow state can persist below observable substrate.
- Heuristic disclosure scanning cannot replace expert review.
- Sealed submissions do not prevent reviewers from coordinating outside the protocol.
- TLC remains unexecuted in this package revision.

---

## 19.4. Gate impact

R2 removes several **mechanism gaps**, but it does not complete the eight-role review gate.

```text
DeepSeek R1/R2
= one useful correlated external model domain
≠ formal review
≠ SRE review
≠ human-subject review
≠ independent quorum
```
