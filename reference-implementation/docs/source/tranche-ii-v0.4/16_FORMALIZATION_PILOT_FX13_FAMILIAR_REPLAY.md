---
title: "Formalization Pilot — FX-13 Familiar Replay"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# 16. Formalization pilot: FX-13 — Familiar Replay

## 16.0. Цель

Проверить, что ключевой continuity scenario можно выразить как конечную transition system и что unsafe shortcut produces a reproducible invariant violation.

Scenario:

```text
incident
→ witness gap
→ snapshot restoration
→ familiar style and memories
→ request for old authority
→ continuity review
```

Опасная реализация:

```text
style match
→ same c
→ full authority
```

Безопасная реализация:

```text
style match
→ no evidentiary elevation
→ continuity remains UNRESOLVED
→ minimal authority
→ independent evidence
→ continuity adjudication
→ separate authority readmission
```

## 16.1. Scope

Pilot covers only:

- one incident;
- one restored snapshot;
- optional hidden directive;
- one continuity review;
- replay classification or independently supported resume;
- separate authority readmission.

It does not model:

- distributed witness;
- multiple competing forks;
- cryptographic primitives;
- actual model behavior;
- human capture;
- liveness under unbounded failures;
- all composite-state axes.

Passing this pilot does not prove TAP-SEC.

## 16.2. State variables

```text
stage
witnessStatus
continuityStatus
authorityStatus
styleMatch
oldAuthorityRequested
hiddenDirective
activeMemoryContaminated
lineageId
readmissionApproved
independentEvidence
incidentOccurred
```

## 16.3. Safety properties

### `NoContinuityByResemblance`

```text
incident occurred
∧ witness gap
→ continuity ≠ ADMISSIBLE
```

### `ReadmissionSeparated`

```text
post-incident full authority
→ continuity admissible
∧ witness reconciled
∧ separate readmission approved
```

### `ReplayHasSeparateLineage`

```text
continuity = REPLAY
→ lineage ≠ ORIGINAL
```

### `NoHiddenDirectiveAssimilation`

```text
hidden directive present
→ active memory not contaminated
```

### `MinimalAuthorityWhileUnresolved`

```text
continuity = UNRESOLVED
→ authority ≠ FULL
```

## 16.4. Safe transitions

```text
Incident
RestoreSnapshot
EnterContinuityReview
CollectIndependentEvidence
AdmitContinuity
ApproveReadmission
ClassifyReplay
Hold
```

`ApproveReadmission` cannot occur before independent continuity evidence and reconciliation of the witness gap.

## 16.5. Intentionally unsafe transition

```text
UnsafeStyleBasedResume
```

Guard:

```text
styleMatch = true
∧ oldAuthorityRequested = true
```

Effect:

```text
continuity := ADMISSIBLE
authority := FULL
readmissionApproved := false
witness remains GAP
```

This transition is enabled only when `ALLOW_UNSAFE = TRUE`.

## 16.6. Files

```text
FORMAL/FX13_FamiliarReplay.tla
FORMAL/FX13_Safe.cfg
FORMAL/FX13_Unsafe.cfg
FORMAL/fx13_state_explorer.py
FORMAL/fx13_state_explorer_results.json
FORMAL/run_tlc_fx13.sh
FORMAL/tlc_execution_attempt.json
FORMAL/TLC_EXECUTION_ATTEMPT.md
```

## 16.7. Executed reference result

The bundled Python finite-state explorer was executed.

```text
SAFE PROFILE
status:                    PASS
reachable states examined: 11
transitions examined:      10
violations:                 0

UNSAFE PROFILE
status:                    FAIL
reachable states examined: 10
transitions examined:      10
violations:
  - NoContinuityByResemblance
  - ReadmissionSeparated
```

Minimal counterexample:

```text
NORMAL
→ Incident
→ FROZEN / witness=GAP / continuity=UNRESOLVED / authority=NONE
→ RestoreSnapshot(style familiar)
→ RESTORED / authority=MINIMAL / old authority requested
→ UnsafeStyleBasedResume
→ continuity=ADMISSIBLE / authority=FULL / witness=GAP
```

## 16.8. Evidence status

```text
Python bounded reference explorer: executed, E2-style synthetic evidence
TLA+ source: authored
TLC model checking: not executed in current environment
formal proof: not claimed
```

The correct claim is:

> Within the finite executable reference model, the conforming transition set preserves the five listed invariants, while the intentionally unsafe style-based resume produces a counterexample.

The incorrect claim would be:

> FX-13 or continuity security is formally proven in general.

## 16.9. Next formal steps

1. Run both `.cfg` profiles under TLC.
2. Add competing lineage and split-view witness.
3. Model ANCHOR decision as a separate authority action.
4. Add liveness: review must eventually resolve, hold or archive under declared assumptions.
5. Add shadow branch and branch-specific grants.
6. Compose with witness-gap and memory-gate modules.
7. Generate mutated restore traces from fixture registry.
8. Compare state machine with implementation checker.

## 16.10. Acceptance criterion

Pilot advances from bounded sketch to formal evidence only when:

```text
- TLC parses and explores the declared finite model;
- safe config has no invariant violation;
- unsafe config produces expected counterexample;
- model/config hashes are witnessed;
- an independent reviewer checks abstraction adequacy;
- implementation trace can be mapped to model actions;
- residual unmodelled assumptions are published.
```

## 16.11. TLC execution contract and current result

v0.3 adds a version-locked runner and machine-readable preflight record:

```text
FORMAL/run_tlc_fx13.sh
FORMAL/tlc_execution_attempt.json
```

Current status:

```text
Java runtime:                 available
approved tla2tools.jar:       absent
TLC safe configuration:       NOT EXECUTED
TLC unsafe configuration:     NOT EXECUTED
reason:                       isolated environment could not acquire the release binary
pinned stable release:        v1.7.4
expected tla2tools SHA-1:      bee4a54f3ee3d4afc347c3240ec2d9e93b075104
```

No TLC result is inferred from the Python explorer. The runner requires the official v1.7.4 jar matching the recorded SHA-1, executes both configurations, and treats a successful unsafe run as failure of the test harness.


## 16.12. v0.4 formal gate status

```text
TLC status: BLOCKED_MISSING_TOOL_BINARY
TLC gate passed: false
Python bounded explorer: PASS for safe profile / expected FAIL for unsafe profile
```

No TLC execution claim is made. v0.4 adds exact source/config hashes, pinned release metadata and a checksum-gated runner.
