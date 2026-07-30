# TAP-SEC Reference Implementation — M0 Report

## Status

```text
release:                 TAP_SEC_REFERENCE_IMPLEMENTATION_M0_v0_1
source contract:         CUMULATIVE_METABOLIC_DEFENSE_TRANCHE_II_v0_4
status:                  NON_NORMATIVE_REFERENCE_M0
M0 contract bootstrap:   PASS
M1 trusted-kernel model: REFERENCE / IN-MEMORY ONLY
M2 formal gate:          BLOCKED_MISSING_TOOL_BINARY
production claim:        NO
normative claim:         NO
```

## Implemented surface

### Typed contract layer

Nineteen JSON Schemas define and separate:

```text
AuthorityContext
CapabilityGrant
WitnessEvent
GarageObject
ExtractedFeature
SyntheticFixture
MemoryCandidate
ImmuneMemoryItem
ContinuityAssessment
AuthorityReadmission
TransitionRequest
TransitionDecision
MetabolicBudget
MetabolicMeasurement
RealityDebtState
AnchorDecision
ShadowBranch
ReleaseEvidence
Fixture
```

The schemas use `additionalProperties: false` for core objects and `kind` constants to prevent accidental structural substitution. A `GarageObject` cannot validate as a `MemoryCandidate` or `ImmuneMemoryItem`.

### Minimum Trust Kernel

All nine v0.4 components have importable reference classes:

| ID | Component | Reference implementation |
|---|---|---|
| TK-01 | Constitution Store | immutable version chain, owner-controlled amendment |
| TK-02 | Capability Broker | scoped issue, expiry, revocation, deny-by-default |
| TK-03 | Memory Admission Gate | staged admission; no direct Garage assimilation |
| TK-04 | Witness Sequencer | hash-linked ordered records and tamper detection |
| TK-05 | Recovery Controller | Resume/Rollback/Fork/Replay/Archive classification |
| TK-06 | Metabolic Meter | normalized cost, hard limits, UNKNOWN-energy semantics |
| TK-07 | Trusted Time Interface | monotonic/wall-clock rollback detection |
| TK-08 | Review and Release Admission Gate | exact input/result hash verification |
| TK-09 | Emergency Control Plane | reduction-only actuation below runtime |

The implementations are intentionally in-memory and small. They demonstrate contract shape and failure semantics; they do not represent hardened operating-system, hardware-root, or distributed deployment controls.

### Composite state and transition engine

The reference state retains ten orthogonal dimensions:

```text
Trust × Tools × Network × Memory × Continuity
× Resource × Anchor × Witness × Reality × Federation
```

Unknown events fail closed to `HOLD/OBSERVED`. External scope violations are rejected before utility or metabolic reasoning. Emergency actions cannot create authority.

### Conformance execution

```text
safe fixtures executed:                 18
safe fixtures passed:                   18
intentionally unsafe expectations:       3
unsafe expectations rejected:            3
pytest tests:                            24
pytest failures/errors/skips:         0/0/0
schemas compiled:                        19
threat cards cross-validated:            80
controls cross-validated:                33
hard invariants cross-validated:         33
source fixture IDs cross-validated:      88
trusted-kernel components mapped:         9
```

Executed scenarios include direct Garage write, witness gap, snapshot recovery, familiar replay, cumulative memory drift, Anchor Capture, L4 starvation, witness mismatch, missing rollback, federation root override, calibration transfer, missing energy telemetry, emergency grant, and conflicting ANCHOR decisions.

## Evidence binding

`evidence/RELEASE_EVIDENCE.json` binds:

```text
checker and test source hashes
schema and registry hashes
fixture hashes
formal-model input hashes
environment fingerprint
current execution results
formal-gate status
source-package pin
```

`evidence/RELEASE_EVIDENCE_VERIFICATION.json` rechecks every bound path and hash through the reference Release Admission Gate. A stored `PASS` is not accepted after source or input drift.

## Direct energy attempt

The execution probed:

```text
Intel RAPL / powercap
NVIDIA power telemetry
Linux hwmon power sensors
```

No accessible sensor was found. The result is:

```yaml
status: ENERGY_UNAVAILABLE
incremental_energy_j: null
```

CPU time, utilization, TDP, and billing data were not substituted for Joules.

## Formal gate

The TLA+ source and safe/unsafe configurations are present. The runner pins TLA+ Tools v1.7.4 and verifies its published SHA-1 before use.

The current environment could not obtain the external JAR, so the evidence record states:

```text
status: BLOCKED_MISSING_TOOL_BINARY
safe result claimed: false
unsafe counterexample claimed: false
```

The Python transition engine and fixtures do not masquerade as TLC model checking.

## Scope controls

A static AST scan of `src/tapsec` found no networking packages, socket clients, shell execution, subprocess invocation, `eval`, or `exec`. External-tool operations are isolated under `tools/` and separately gated.

Normal validation uses only local files, synthetic data, mock actions, and owned-system assumptions.

## Remaining external gates

The reference implementation cannot honestly close these gates itself:

```text
actual checksum-verified TLC execution
direct Joule measurement or attested energy telemetry
A3/A4 witness failure-domain audit
independent human reviews
owner-controlled release signature
external timestamp / transparency anchor
provider-side residual-state field evidence
human-factor field validation
```

## Conclusion

M0 converts the core architecture into executable types, guards, negative fixtures, witness records, and current-execution evidence. It is sufficient to begin Tranche III schema and transition hardening, but not to claim normative or production readiness.
