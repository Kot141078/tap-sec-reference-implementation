---
title: "External Research and Review Snapshot"
version: "0.3"
status: "DRAFT"
research_date: "2026-07-23"
---

# External Research and Review Snapshot

## 1. Правило использования

Внешние материалы используются для терминологии, crosswalk, model-checking procedure и supporting analogues. Они не объявляются прямым доказательством novel TAP threat hypotheses.

## 2. Зафиксированные направления

- NIST AI RMF / GAI Profile: lifecycle governance and assurance framing.
- NIST AI 100-2e2025: adversarial ML goals, capabilities and lifecycle vocabulary.
- NIST Cyber AI Profile draft: Secure / Defend / Thwart organizational crosswalk.
- MITRE ATLAS and OWASP Agentic: practical AI/agent attack surfaces.
- RFC 9334 RATS: Attester, Verifier, Relying Party, Evidence and freshness.
- SLSA and in-toto: provenance outside untrusted workload control.
- RFC 9162 and C2PA: append-only/transformation provenance analogues.
- Recursive generated-data research: supporting analogue for Synthetic Closure and tail loss.
- Official TLA+ documentation: Java 11+ requirement, command-line TLC invocation and release-delivered `tla2tools.jar`.

Each analogue retains an explicit transfer limitation in `REFERENCES.md`.

## 3. External Review Round 1

```text
claimed reviewer: DeepSeek
source hash: cf8b95c18a32f6e52f1bb0c2156458ebe4495529d0e05a0d09ed368d005ce84c
evidence class: E1
findings adjudicated: 12
additional integration findings: 4
```

Result:

```text
ACCEPT 4
ACCEPT_WITH_MODIFICATION 7
REJECT_AND_REPLACE 1
```

Major outputs: implementation phasing, L4 Gateway, STANDBY, graded witness independence, Multi-ANCHOR, shadow branch, review protocol and FX-13 formalization pilot.

## 4. External Review Round 2

```text
claimed reviewer: DeepSeek
source hash: 4d8791ce336b07ff77a24329cd3a921f7198cbd9583211fcd71f66ea988a9db9
evidence class: E1, correlated with Round 1
findings adjudicated: 10
additional integration findings: 4
```

Result:

```text
ACCEPT 5
ACCEPT_WITH_MODIFICATION 4
DEFER / ENVIRONMENT BLOCKED 1
```

Major outputs: MC calibration, Reality Debt caps, invariant coverage, failure-domain checker, ANCHOR conflict resolution, shadow termination, sealed review, disclosure screening and open-question roadmap binding.

## 5. Formal-tool attempt

The environment contains Java 21. The official TLA+ tool binary was not present and could not be acquired through the available safe download path. The package therefore records:

```text
TLC status: BLOCKED_MISSING_TOOL_BINARY
claim: TLC_NOT_EXECUTED
```

An exact checksum-gated runner is included. The prior Python finite-state explorer remains bounded `E2` synthetic evidence, not a substitute for TLC.

## 6. Research debt

- true independent human/model role reviews;
- field calibration of energy, latency, goodput and human-attention cost;
- empirical Reality Debt thresholds;
- actual audit of witness administrative/hardware/key independence;
- human-factors testing of Multi-ANCHOR deadlock and responsibility diffusion;
- provider-specific residual-state and deletion semantics;
- long-horizon slow-poisoning, metabolic-silence and reality-debt experiments;
- full multidimensional temporal model and actual TLC execution;
- secure deletion/unlearning assurance;
- federated Sybil/cartel experiments;
- privacy analysis of longitudinal witness and temporal mosaic.

## v0.4 — Evidence hardening

- Froze the atomic Threat Atlas at 80 cards; added no new family.
- Added a minimum trusted kernel smaller than runtime `c`.
- Generated complete implementation mapping.
- Added node calibration classes and transfer rejection.
- Predeclared restrictive Zone 0 emergency policies.
- Typed provider residual outcomes without erasure overclaim.
- Added reviewer dependency and current release-evidence binding.
- Retained TLC as blocked unless pinned binary execution succeeds.


### INT-V04-01 — Empty sensor is not zero energy

An empty direct-energy sensor set was initially interpreted as `0 J`. The calibration runner was corrected to emit `UNKNOWN`, downgrade the profile to `NODE_CALIBRATED_PARTIAL`, and preserve the failure as `FX-88`.
