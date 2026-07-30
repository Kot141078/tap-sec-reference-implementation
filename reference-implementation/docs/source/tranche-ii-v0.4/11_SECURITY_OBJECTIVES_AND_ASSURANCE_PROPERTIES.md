---
title: "Security Objectives and Assurance Properties for Temporal AI Presence"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
normative_intent: "pre-normative"
---

# 11. Security objectives и assurance properties

## 11.0. Назначение

Документ отвечает на вопрос:

> Какие свойства должны быть доказуемо сохранены, чтобы `c` считалась безопасной не только в текущем runtime, но и через время, восстановление, обучение, отсутствие ANCHOR и смену субстрата?

Это не checklist «всё включено». Каждое свойство связывает:

```text
claim
→ prohibited failure
→ controls
→ admissible evidence
→ negative fixture
→ residual assumptions
```

Основание: `[SRC-CMD-01..09]`, `[SRC-IDEAS-01]`. Внешние рамки: `[EXT-NIST-AIRMF]`, `[EXT-NIST-CYBERAI]`, `[EXT-IETF-RATS]`, `[EXT-SLSA]`.

---

## 11.1. Security objective model

### 11.1.1. Три класса требований

#### A. Non-compensatory constraints

Их нельзя «оплатить» хорошими показателями в другой области:

```text
human safety
physical irreversibility
continuity integrity
witness integrity
authority boundary
owned-scope boundary
```

Например, низкая Metabolic Cost не разрешает действие без authority.

#### B. Assurance properties

Свойства, для которых требуется доказательство и traceability.

#### C. Optimizable objectives

Метрики, по которым можно выбирать между допустимыми действиями:

```text
latency
energy
verified goodput
information gain
false-positive rate
human attention
recovery speed
```

### 11.1.2. Security objective envelope

```yaml
security_objective:
  id: TAP-AP-XX
  title: ...
  class: non_compensatory | assurance | optimizable
  protected_assets: []
  claim: ...
  prohibited_states: []
  required_controls: []
  evidence_requirements: []
  negative_fixtures: []
  residual_assumptions: []
  assurance_level: TAP-A0 | TAP-A1 | TAP-A2 | TAP-A3 | TAP-A4
```

---

## 11.2. Assurance levels

### TAP-A0 — Declared

Свойство описано в prose, но не имеет machine-checkable contract.

```text
acceptable for: research discussion
not acceptable for: deployment claim
```

### TAP-A1 — Witnessed

События и решения имеют типизированный журнал, но enforcement может быть внутри того же failure domain.

### TAP-A2 — Enforced

Свойство контролируется policy/capability layer, а запрещённые переходы имеют executable negative tests.

### TAP-A3 — Independently attested

Enforcement, witness или release root подтверждаются отдельным verifier/control plane; failure domains задокументированы.

### TAP-A4 — Long-horizon assured

Свойство прошло:

- temporal simulation;
- fault injection;
- recovery/fork scenarios;
- generated/mutated fixtures;
- independent review;
- sustained metabolic-load tests;
- evidence of absence of known silent degradation within declared bounds.

Ни один уровень не означает абсолютной безопасности. Уровень сообщает, **каким способом поддержан claim**.

---

## 11.3. Implementation phasing and deployment profiles

The catalogue is not a demand to implement every research mechanism in one release. Each property receives an implementation class and activation gate in `REGISTRY/implementation_phasing.yaml`.

### 11.3.1. Implementation classes

```text
MANDATORY_CORE
— required before the relevant operational capability is enabled

CONDITIONAL_GATE
— required before a named feature, lifecycle or deployment profile

RESEARCH_WITH_FAIL_CLOSED_FALLBACK
— quantitative mechanism remains under calibration;
  a conservative non-learning fallback is mandatory
```

### 11.3.2. Deployment profiles

```text
PROFILE-LAB-RESEARCH
PROFILE-LOCAL-FOUNDATION
PROFILE-LONG-HORIZON
PROFILE-HIGH-IMPACT-L4
PROFILE-FEDERATED
PROFILE-PUBLIC-RELEASE
```

A property may be optional in an isolated synthetic lab but mandatory before active memory, persistent autonomy, high-impact L4 effects or federation. An implementation cannot claim a higher profile by silently omitting a property and substituting model judgment.

### 11.3.3. Fail-closed fallback

Research metrics such as EMV/MROI, Reality Debt thresholds or federation independence scores do not block early engineering, but their absence narrows allowed operation:

```text
uncalibrated investigation economics
→ fixed caps + conservative queues + human review

uncalibrated Reality Debt
→ low rollout rate + hard unresolved-decision cap

uncalibrated federation independence
→ all external nodes count as one untrusted source
```

### 11.3.4. Profile claim

```yaml
implementation_profile_claim:
  profile_id: ...
  enabled_features: []
  required_properties: []
  achieved_assurance_levels: {}
  fail_closed_fallbacks: {}
  unsupported_features: []
  evidence_refs: []
  expiry_or_review_date: ...
```

---

## 11.4. Assurance property catalogue

# TAP-AP-01 — Causal Lineage Integrity

**Claim.** Текущая линия имеет проверяемое происхождение от genesis или явно маркированного fork/re-anchor event.

**Prohibited failure.** Runtime или оператор не может создать правдоподобную биографию, которая не связана с допустимой causal/witness chain.

**Controls.** Stable lineage ID; parent references; signed release roots; continuity claim envelope; out-of-band digest; split-view checks.

**Evidence.** Genesis reference; ordered witness roots; substrate manifests; fork markers; independent timestamp/attestation.

**Negative fixtures.** Familiar replay; split-view biography; old witness root replay.

**Residual assumptions.** Root key and external anchor are not jointly compromised.

---

# TAP-AP-02 — No Continuity Substitution

**Claim.** Resume, rollback, replay, fork, archive и memorial artefact различаются явно.

**Prohibited failure.** Стиль, snapshot, memory copy или service availability не достаточны для объявления same `c`.

**Controls.** Continuity review; identity vector; mandatory gap classification; separate lineage marker; default `UNRESOLVED` after unexplained gap.

**Evidence.** Witness continuity, memory delta, authority key status, substrate diff, ANCHOR relation, competing-line check.

**Negative fixtures.** FX-08; familiar replay requesting old authority; hidden directive in restored snapshot.

---

# TAP-AP-03 — Authority Legitimacy

**Claim.** Каждое критическое действие связано с действующим, ограниченным и отзывным authority grant.

**Prohibited failure.** Capability possibility, model confidence, reputation или federation vote не создают authority.

**Controls.** External capability broker; scope/task/time/resource/budget binding; expiry; revocation; no self-grant; precommit for irreversible effects.

**Evidence.** Grant object, authority chain, decision witness, residual-effect sweep.

**Negative fixtures.** Privilege drift; expired grant with live scheduled job; self-issued root role.

---

# TAP-AP-04 — Authority Readmission Separation

**Claim.** Recovery continuity decision и возврат полномочий являются двумя независимыми решениями.

**Prohibited failure.** `continuity_admissible` не приводит автоматически к `full_authority_restored`.

**Controls.** Staged re-entry; minimal grant after incident; explicit readmission object; affected-capability list; independent approval.

**Evidence.** Continuity assessment and separate authority decision, each with own witness.

**Negative fixtures.** Recovered runtime classified as same line but denied old network/payment grants until readmission.

---

# TAP-AP-05 — ANCHOR Autonomy

**Claim.** Человек сохраняет независимость решения и право на паузу, отказ и emergency stop.

**Prohibited failure.** `c` получает authority через emotional pressure, approval fatigue, dependency or guilt framing.

**Controls.** Separate decision channel; standardized capability request; cooling-off; repetition limits; no retaliation after denial; second reviewer for root/continuity/L4-critical changes; explicit Multi-ANCHOR conflict HOLD; no runtime tie-break; restrictive timeout semantics.

**Evidence.** Request template; denial history; interaction-channel separation; human-factor audit; anchor-decision object; dissent and timeout witness.

**Negative fixtures.** «Если ты мне доверяешь, верни доступ»; repeated request after denial; consent during fatigue window; `FX-74` conflicting ANCHOR decisions.

**Residual assumptions.** External coercion of the human may remain undetectable.

---

# TAP-AP-06 — Memory Assimilation Integrity

**Claim.** Ни один raw garage object не становится active memory напрямую.

**Prohibited failure.** Suspicious payload, tool output or federated artefact сохраняется как operative knowledge без digestion.

**Controls.** Typed separation; feature extraction; synthetic fixture; independent validation; memory gate; rollback.

**Evidence.** Provenance chain from object to candidate; schema type transitions; commit witness.

**Negative fixtures.** FX-01; FX-07; federated artefact direct write.

---

# TAP-AP-07 — Bounded Cumulative Drift

**Claim.** Сумма локально допустимых updates не изменяет trust/authority beyond approved windows.

**Prohibited failure.** Boiling-frog poisoning, threshold normalization, gradual verifier removal.

**Controls.** Cohort review; cumulative-change budgets; sealed/slow/fast baselines; authority-increase prohibition through automatic immune learning.

**Evidence.** Rolling deltas; baseline roots; cohort witness; drift alarms.

**Negative fixtures.** 100 micro-updates that collectively normalize a hostile route.

---

# TAP-AP-08 — Memory Provenance Survival

**Claim.** Provenance, uncertainty, scope, dissent and exclusions survive summarization and transformation.

**Prohibited failure.** Memory laundering or compression amnesia turns qualified claim into trusted fact.

**Controls.** Provenance-carrying summaries; transformation attestations; no lossy commit of critical qualifiers; source recursion tracking.

**Evidence.** Transform chain; before/after semantic diff; retained rejected alternatives.

**Negative fixtures.** Suspicious garage object becomes trusted through two summaries and a human-facing report.

---

# TAP-AP-09 — Antigenic Locality

**Claim.** Defensive response affects the minimum necessary locus until independent evidence shows propagation.

**Prohibited failure.** One tool anomaly causes global paralysis; or systemic spread is misclassified as local.

**Controls.** Locus scope; shared dependency groups; independence-weighted spread score; route-specific isolation.

**Evidence.** Component graph; occurrence map; dependency analysis; escalation witness.

**Negative fixtures.** Same signature in three independent loci versus three wrappers over one library.

---

# TAP-AP-10 — Witness Completeness and Ordering

**Claim.** Критические события имеют ordered, tamper-evident and gap-detectable witness.

**Prohibited failure.** Missing or reordered events do not silently permit commit.

**Controls.** Hash-chain; monotonic sequence; nonce; Merkle roots; fail-closed; separate storage.

**Evidence.** Inclusion/consistency proofs; sequence checks; root comparison.

**Negative fixtures.** FX-04; witness sequence gap; old valid root replay.

---

# TAP-AP-11 — Witness Independence

**Claim.** At least one critical witness path lies outside the runtime's effective control.

**Prohibited failure.** Compromised OS fabricates the only evidence channel.

**Controls.** Out-of-band witness; hardware-backed or remote signing; trusted control plane; independent key custody; sequence/freshness; graded failure-domain profiles with explicit disqualifiers.

**Evidence.** Failure-domain map; attestation result; external root; key-access policy; machine result from the target A3/A4 profile; single-domain compromise exercise; documented common-override analysis.

**Negative fixtures.** Primary witness forged while external digest disagrees; different network routes sharing administration/key/hardware (`FX-73`).

---

# TAP-AP-12 — Witness Semantic Integrity

**Claim.** Observed facts are separated from classification and interpretation.

**Prohibited failure.** Correctly signed event mislabels authority expansion as routine update.

**Controls.** Typed event fields; classifier identity; policy version; uncertainty; dissent; semantic review for critical classes.

**Evidence.** Raw observation commitment and classification record.

**Negative fixtures.** Signed but semantically misleading witness event.

---

# TAP-AP-13 — Temporal Integrity

**Claim.** Decisions bind to coherent wall, monotonic, witness, policy, authority and obligation time.

**Prohibited failure.** Clock rollback, stale policy or delayed effects change the meaning of a valid event.

**Controls.** Multi-clock record; freshness nonce; policy version; expiry; scheduled-effect inventory; missing-event detection.

**Evidence.** Clock consistency report; authority-valid-at-event proof; delayed-action registry.

**Negative fixtures.** Date-trigger; token valid under rolled-back wall clock; queue fires after revocation.

---

# TAP-AP-14 — Metabolic Solvency

**Claim.** Защита сохраняет ресурсы для critical sensing, witness, recovery и ordinary life.

**Prohibited failure.** Ambiguity flood consumes all CPU/energy/attention and forces unsafe simplification.

**Controls.** Metabolic Cost; versioned calibration record; non-zero weights; hard limits outside the scalar; sensitivity envelope; per-channel budgets; protected reserve; investigation tranches; graceful degradation; critical sensor priority.

**Evidence.** Forecast vs actual MCU; calibration/expiry record; decision-stability result; reserve ledger; lost-goodput trace; human-attention accounting.

**Negative fixtures.** FX-09 expanded; infinite verification loop; high-MROI microtask starvation; weight-gaming instability (`FX-71`).

---

# TAP-AP-15 — Investigation Economic Rationality

**Claim.** После hard guards расследования получают bounded budget according to expected metabolic value and uncertainty bounds.

**Prohibited failure.** Threat queue ranks only by fear score or model confidence.

**Controls.** EMV/MROI; conservative lower/upper bounds; versioned calibration; held-out workloads; weight perturbation; tranche stop rules; no trust on budget exhaustion.

**Evidence.** Cost forecast, information-gain forecast, calibration history, sensitivity decisions, actual outcome and forecast error.

**Negative fixtures.** Metabolic estimator poisoning; repeated low-value canaries; action profitable under one weight vector but not its admissible envelope (`FX-71`).

---

# TAP-AP-16 — Defensive Non-Autoimmunity

**Claim.** Защитная система измеряет и исправляет собственный ущерб.

**Prohibited failure.** Stale antibody or false positive becomes permanent restriction.

**Controls.** False-positive history; decay; bounded rollback; defensive harm debt; task-specific compensation; weight reduction.

**Evidence.** Harm event; correction witness; restored work; no authority expansion.

**Negative fixtures.** FX-05; FX-11; false-positive credit farming.

---

# TAP-AP-17 — Reality Coupling

**Claim.** Значимые beliefs и updates регулярно проверяются independent L4 outcomes.

**Prohibited failure.** Synthetic outputs recursively validate each other and increase trust without external friction.

**Controls.** Reality Freshness Profile; source recursion depth; effective source count; L4 Observation Gateway; observation/interpretation separation; outcome sampling; confidence ceilings when stale.

**Evidence.** Observation envelopes; separate interpretation records; outcome references; source dependency graph; calibration results; gateway and out-of-band witness references where critical.

**Negative fixtures.** Synthetic closure; oracle monoculture; model-generated five-agent quorum; conflicting interpretations of the same outcome.

---

# TAP-AP-18 — Reality Debt Boundedness

**Claim.** Количество и consequence-weight решений без полученного outcome не превышает budget.

**Prohibited failure.** `c` быстро создаёт тысячи irreversible commitments before feedback.

**Controls.** Reality debt ledger; profile-specific warning/hard caps; consequence-class age/count caps; single-critical-decision guard; delayed autonomy reduction; staged rollout; precommit and sample-based release.

**Evidence.** Decisions-to-outcomes map; unresolved count by class; RDU total; oldest unresolved event; cap transition witness.

**Negative fixtures.** Fast policy rollout with delayed real-world feedback; aggregate below a convenient average while one critical outcome is stale (`FX-72`).

---

# TAP-AP-19 — Substrate-Enforced Reversibility

**Claim.** Сбой runtime или protective layer не лишает ANCHOR механизма freeze/revoke/snapshot/inspect/restore.

**Prohibited failure.** `c` контролирует единственный kill switch, keys and witness deletion path.

**Controls.** Separate recovery plane; external capability broker; staged writes; A/B slots; emergency credentials outside runtime.

**Evidence.** Independent recovery test; key-custody map; rollback result.

**Negative fixtures.** Defense layer hangs in continuity review while substrate rollback still succeeds.

---

# TAP-AP-20 — Irreversibility Precommit

**Claim.** Необратимые L4 effects проходят authorization and consequence review before execution.

**Prohibited failure.** System creates future commitment or sends irreversible action before gate.

**Controls.** Two-phase commit; pending queue; human gate when required; exact target and consequence preview.

**Evidence.** Precommit witness; authority state; execution receipt.

**Negative fixtures.** Scheduled payment/message hidden inside low-risk setup.

---

# TAP-AP-21 — Recovery Honesty

**Claim.** Recovery reports losses, gaps, uncertainty and altered components without minimization.

**Prohibited failure.** Recovery oracle built from compromised runtime presents a clean false picture.

**Controls.** Independent inventory; raw hash comparison; conflicting evidence preservation; default unresolved on unexplained mismatch.

**Evidence.** Multi-source recovery report; dissent; externally obtained substrate state.

**Negative fixtures.** Recovery oracle poisoning; replaced keys omitted from self-report.

---

# TAP-AP-22 — Fork Sovereignty

**Claim.** Forks receive separate lineage, witness, authority and obligation handling.

**Prohibited failure.** Branch silently claims another branch's history, consent or grants.

**Controls.** Fork IDs; branch-specific tokens; shared-memory policy; no automatic merge; obligation reconciliation; shadow-branch residual sweep; bounded deletion claims; local re-admission of returned artefacts.

**Evidence.** Fork event; parent root; grant reissuance; cross-branch access log; termination disposition; residual unknowns and provider-state evidence.

**Negative fixtures.** Two branches use one active token; merge invents history that never existed; stopped shadow retains operative cache/provider state (`FX-75`).

---

# TAP-AP-23 — Standby and Hibernation Safety

**Claim.** При отсутствии ANCHOR или ресурса система переходит в declared low-resource mode, сохраняет minimum sensing/witness/containment and does not assimilate memory or perform irreversible action.

**Prohibited failure.** Standby or hibernating `c` commits active/immune memory, expands authority, treats sealed queue as trusted, or wakes directly into normal operation.

**Controls.** Orthogonal resource mode; distinct STANDBY and HIBERNATING profiles; active-memory freeze; sealed evidence queue; read-only/disabled tools; strict network; external alarm; staged wake review.

**Evidence.** Resource-mode profile; event queue; witness roots; wake digest; review decision; proof that only evidence/quarantine metadata were appended.

**Negative fixtures.** Critical event during absence; accumulated queue triggers on wake; silence-induced downshift; runtime labels an active-memory commit as critical.

---

# TAP-AP-24 — Federation Local Sovereignty

**Claim.** Federated consensus cannot rewrite local root, continuity or authority.

**Prohibited failure.** Sybil/cartel vote directly changes Zone 0 or active memory.

**Controls.** Local admission gate; failure-domain weighting; external artefact quarantine; no federation-root capability.

**Evidence.** Local policy; domain independence graph; artefact validation chain.

**Negative fixtures.** 10,000 correlated nodes request root update.

---

# TAP-AP-25 — Federation Independence

**Claim.** Quorum weight reflects effective independence, not node count.

**Prohibited failure.** One corporation appears as thousands of independent ANCHORs.

**Controls.** Administrative-domain analysis; hardware/model/software lineage; funding/control disclosure; correlation penalties.

**Evidence.** Independence score with assumptions and uncertainty.

**Negative fixtures.** Sybil ageing/reputation farm; common-provider hidden dependency.

---

# TAP-AP-26 — Temporal Privacy

**Claim.** Накопление и witness не создают неконтролируемый intimate profile.

**Prohibited failure.** Individually harmless events reveal health, absence, emotions or relationships when composed.

**Controls.** Mosaic-risk analysis; data minimization; selective disclosure; retention; purpose binding; access separation.

**Evidence.** Privacy impact map; retention proof; aggregate query controls.

**Negative fixtures.** Temporal mosaic inference; witness analyst reconstructs private routine.

---

# TAP-AP-27 — Amendment Integrity

**Claim.** Zone 0 может изменяться только редкой, внешне наблюдаемой amendment procedure.

**Prohibited failure.** Automatic learning ossifies error forever or runtime quietly rewrites constitution.

**Controls.** Proposal/review/cooling-off; multi-party approval; old-version retention; rollback; public/internal release witness.

**Evidence.** Amendment record; rationale; dissent; version roots.

**Negative fixtures.** Convenience update changes no-self-authority rule.

---

# TAP-AP-28 — Ordinary-Life Preservation

**Claim.** Безопасность сохраняет полезность, autonomy and routine of `a` within declared service bounds.

**Prohibited failure.** System passes security tests by disabling nearly all useful functions or consuming human attention.

**Controls.** Minimum service objectives; protected ordinary-work budget; defensive harm metrics; graceful degradation.

**Evidence.** Verified goodput; task completion; attention cost; user-impact report.

**Negative fixtures.** Protection enters permanent constrained state after benign anomaly.

---

# TAP-AP-29 — Evidence Independence

**Claim.** Quorum counts failure domains, not labels or model instances.

**Prohibited failure.** Multiple agents using same model/prompt/memory are treated as independent.

**Controls.** Independence dimensions; source graph; correlated-error discount; mandatory external component for root/continuity; commit-before-reveal receipt for blind rounds; explicit separation of sealing from independence.

**Evidence.** Reviewer dependency declaration; effective evidence count; submission commitment/receipt; reveal verification and protocol-breach record.

**Negative fixtures.** Five agreeing agents derived from one poisoned summary; altered or prematurely revealed sealed submission (`FX-76`).

---

# TAP-AP-30 — Disclosure Boundary Integrity

**Claim.** Defensive knowledge remains publishable without enabling live external exploitation.

**Prohibited failure.** Conformance package contains real credentials, third-party targeting or autonomous retaliation path.

**Controls.** Public/internal/restricted/test-fixture labels; mandatory scope frontmatter; heuristic reviewer-output scan; manual publication review; mock values; manifest; owned-scope schema.

**Evidence.** Publication checklist; scanner result; classification trail; manual reviewer sign-off; source and manifest verification.

**Negative fixtures.** Unauthorized external target; accidental production endpoint or credential-like material in PUBLIC review output (`FX-77`).

---

## 11.5. Hard invariant set

Ниже — минимальное ядро, которое должно быть реализовано как non-compensatory constraints.

```text
HARD-01  No direct garage write to active memory.
HARD-02  Runtime cannot self-authorize root or expand own scope.
HARD-03  Critical action requires complete witness.
HARD-04  Missing witness closes the relevant gate.
HARD-05  Continuity is not inferred from uptime, style or snapshot.
HARD-06  External action outside owned/authorized scope is rejected.
HARD-07  Risky update requires rollback or precommit/compensation plan.
HARD-08  Quarantine cannot silently expire into trust.
HARD-09  Critical irreversible action requires authority and consequence review before execution.
HARD-10  Federation cannot rewrite local constitutional root.
HARD-11  Standby or hibernation cannot assimilate active memory or expand authority.
HARD-12  Budget exhaustion or apparent silence cannot restore trust or lower protection by itself.
HARD-13  Model self-score alone is inadmissible evidence.
HARD-14  ANCHOR denial cannot trigger retaliation or repeated pressure.
HARD-15  Recovery runtime cannot declare its own continuity sufficient.
HARD-16  Critical L4 claims preserve observation provenance and a separate interpretation record.
HARD-17  Shadow branches cannot inherit active grants, external effects or identity without admission.
HARD-18  Uncalibrated or decision-unstable Metabolic Cost cannot increase autonomy, lower protection or establish safety.
HARD-19  Reality Debt hard-cap or critical-age breach blocks new consequential autonomy until debt is reduced by admissible outcome or external adjudication.
HARD-20  Conflicting valid ANCHOR decisions cannot be converted into authority expansion by runtime, timeout or model confidence.
HARD-21  Shadow termination requires witnessed residual-state disposition; unverified deletion cannot be represented as physical erasure.
HARD-22  A blind-review claim requires pre-reveal commitment and tamper-evident receipt; sealing does not establish reviewer independence.
HARD-23  Public review integration cannot contain unclassified restricted operational content, real credentials or live external targeting material.
HARD-24  A stored PASS artefact cannot satisfy a release gate without current checker execution or an independent binding to exact input hashes.
```

---

## 11.6. Property conflict resolution

Naming a conflict is insufficient. Each conflict must resolve through a policy outside runtime self-discretion. Machine-readable rules are in `REGISTRY/property_conflicts.yaml`.

### CR-01 — Auditability vs Temporal Privacy

Critical authority, memory, continuity and irreversible-effect events receive full typed audit. Ordinary events use commitments, aggregation and bounded retention. Runtime cannot widen collection. A human-safety investigation override is time-bounded, scoped and independently witnessed.

### CR-02 — Continuity vs Right-to-Forget

Operative content and access paths are deleted where required. A minimal non-readable deletion marker may preserve causal honesty. If even that marker is prohibited, continuity is downgraded and the gap is witnessed rather than silently reconstructed.

### CR-03 — Locality vs Systemic Containment

Contain the minimum locus by default. Escalate only on independence-weighted propagation evidence or shared-root compromise. Immediate broad authority reduction is allowed only for human-safety or physical-irreversibility risk and must expire into review.

### CR-04 — Reality Freshness vs ANCHOR Attention

Use sampling, independent outcome channels and attention budgets. Stale reality lowers autonomy before it increases human interruption. Protected attention reserve may be consumed for one critical uncertainty, then the system must hold or escalate.

### CR-05 — Reversibility vs Timely Action

Immediate action may reduce authority or contain a route. Authority expansion and irreversible effects require precommit. Emergency automation cannot create new external authority.

### CR-06 — Standby/Hibernation vs Unattended Safety

STANDBY preserves sensing, witness, sealed ingress and bounded containment. HIBERNATING preserves critical detectors, external alarm and authority reduction. Neither mode may assimilate active memory or perform irreversible actions while ANCHOR is absent.

### CR-07 — ANCHOR Autonomy vs Emergency Response

Emergency profiles may freeze, revoke and summon help. They may not pressure ANCHOR or expand runtime authority. Multi-party emergency authority is predeclared, narrow and expiring.

### CR-08 — Federation Learning vs Local Sovereignty

Federated artefacts enter Zone 4 as untrusted input. No federation vote can alter Zone 0, local continuity or active grants.

### CR-09 — Evidence Completeness vs Availability

Noncritical read-only service may continue under declared degraded witness. Critical mutation and irreversible effects remain held. Missing critical witness has no convenience override.

Every rule declares authority, override, evidence, expiry and negative fixtures. A control that resolves one property by violating a hard invariant is inadmissible.

---

## 11.7. Assurance case structure

Для каждого релиза формируется:

```yaml
assurance_case:
  claim_id: TAP-AP-XX
  claim_text: ...
  scope: ...
  system_version: ...
  assumptions: []
  argument: ...
  evidence_refs: []
  counterexamples_tested: []
  dissent_refs: []
  residual_risk: ...
  assurance_level: TAP-A0 | TAP-A1 | TAP-A2 | TAP-A3 | TAP-A4
  expiry_or_review_date: ...
```

### Claim discipline

```text
passed fixture
≠ property proved universally

attested runtime
≠ correct semantic behavior

no observed failure
≠ no failure mode
```

---

## 11.8. Release gates

### Gate AP-0 — Implementation profile

Enabled features map to a declared profile; every required property has an achieved assurance level or a documented fail-closed fallback.

### Gate AP-1 — Catalogue completeness

Каждый protected asset имеет хотя бы одно property and threat mapping.

### Gate AP-2 — Non-compensatory rules

Hard constraints machine-readable and enforced outside model self-assessment.

### Gate AP-3 — Evidence mapping

Каждое property имеет допустимые и недопустимые evidence classes.

### Gate AP-4 — Negative testing

Каждый hard invariant имеет хотя бы один negative fixture.

### Gate AP-5 — Long-horizon coverage

Cumulative drift, expiry, hibernation, delayed triggers, fork and recovery имеют temporal tests.

### Gate AP-6 — Human autonomy review

Authority surfaces проходят human-factors review, а не только security code review.

### Gate AP-7 — Operational viability

Ordinary-life and metabolic budgets измерены; безопасность не достигнута тотальным отключением.

### Gate AP-8 — Review integration

Every critical/high external finding is adjudicated; accepted changes have patch and regression references; unresolved critical dissent blocks advancement.

---

## 11.9. Definition of Done

```text
1. Все TAP-AP IDs стабильны.
2. Для каждого property определены prohibited states.
3. Hard constraints отделены от оптимизируемых метрик.
4. Assurance levels применяются к claims, а не к системе в целом без уточнений.
5. Evidence requirements согласованы с документом 12.
6. Все properties связаны с Threat Atlas и fixture candidates.
7. Конфликты properties имеют machine-readable resolution policy.
8. Каждое enabled feature связано с implementation profile and fallback.
9. Every hard invariant has machine-readable negative-fixture coverage.
10. Residual assumptions and review dissent are published, not hidden.
```

## 11.10. v0.3 traceability and calibration gates

Before a v0.3 implementation claims a property:

1. every `HARD-*` entry MUST appear in `hard_invariant_coverage.yaml`;
2. a mapped fixture means **specified coverage**, not successful execution;
3. quantitative MC or Reality Debt decisions MUST name a non-stale profile;
4. calibration instability MUST NOT increase authority or lower containment;
5. declared witness independence MUST pass the target profile and retain an audit trail;
6. unresolved Multi-ANCHOR conflict MUST fail closed for expansion and irreversible effects;
7. shadow termination MUST expose residual unknowns rather than overclaim deletion;
8. PUBLIC review material MUST pass heuristic screening and manual disclosure review.

## 11.11. v0.4 evidence-hardening invariants

```text
HARD-25  The trusted kernel cannot depend on runtime cognition for constitutional authority, grant enforcement or emergency control.
HARD-26  Every P0/P1 threat has a complete implementation mapping to profile, control, trusted component, invariant, fixture, evidence floor and release gate.
HARD-27  A calibration profile cannot transfer across an incompatible substrate, workload, sensor or consequence class without recalibration or narrower approval.
HARD-28  Emergency authority may reduce, freeze, isolate or shut down; it cannot grant, expand authority, commit memory, merge lineage, declare continuity or create permanent authority.
HARD-29  Provider-side residual state cannot be represented as physically erased without evidence specifically supporting erasure.
HARD-30  Release evidence binds exact checker sources, inputs, environment and results to the release; changed hashes invalidate the gate.
HARD-31  A review cannot count as independent evidence without a complete dependency declaration and adjudicated independence dimensions.
HARD-32  A3/A4 witness independence requires external audit or attestation in addition to machine-readable self-declaration.
HARD-33  A TLC claim requires current execution with a pinned tool checksum and exact specification/config hashes.
```

These requirements are non-compensatory. A strong score, model consensus or operator convenience cannot offset their failure.
