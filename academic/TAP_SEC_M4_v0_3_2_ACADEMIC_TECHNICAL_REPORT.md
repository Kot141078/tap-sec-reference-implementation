
# TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence

<div class="publication-meta">
<table aria-label="Publication details">
<tbody>
<tr><td>Author and rights holder</td><td>Ivan Kotov</td></tr>
<tr><td>Affiliation</td><td>Independent Researcher, Brussels, Belgium</td></tr>
<tr><td>ORCID</td><td><a href="https://orcid.org/0009-0009-6002-9845">0009-0009-6002-9845</a></td></tr>
<tr><td>Reserved DOI</td><td><a href="https://doi.org/10.5281/zenodo.21688521">10.5281/zenodo.21688521</a></td></tr>
<tr><td>Version</td><td>0.3.2</td></tr>
<tr><td>Publication date</td><td>2026-07-29</td></tr>
<tr><td>Document license</td><td>CC BY 4.0</td></tr>
<tr><td>Software artifact</td><td class="machine-value">TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip</td></tr>
<tr><td>Software SHA-256</td><td class="machine-value">6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942</td></tr>
</tbody>
</table>
</div>

[TOC]

## Abstract

This report presents TAP-SEC Reference Implementation M4 v0.3.2, a public-safe research software artifact for testing local-host boundaries, fail-closed recovery, continuity classification, memory-gated updates, and release-evidence coherence in long-lived `c = a + b` systems. The implementation was developed through a sequence of typed, fail-closed campaigns on a separate Linux test entity, Katy, while preserving the authoritative predecessor and avoiding access to private state belonging to Liya, Ester, or Rita. The final result is `M4_PARTIAL_PASS_WITH_BLOCKED_GATES`: the M4 local-host boundary passed, the full M4 profile did not pass, and four external physical-evidence gates remain blocked. The final public fixture aggregate contains 16 PASS, 24 PASS_FAIL_CLOSED, 2 BLOCKED_EXTERNAL, and 0 FAIL across 42 fixtures. The exact contract-bound self-test suite completed 183/183 tests from two clean extractions, and the final release was rebuilt byte-identically. This report explains the architecture, methods, direct evidence, formal checks, failure-driven development process, limitations, and reproducibility boundary.

**Keywords:** TAP-SEC; `c = a + b`; AI safety; continuity; witness; fail-closed; crash recovery; cgroup v2; systemd; TLA+; TPM; memory gate; re-entry; reproducible research.

## 1. Artifact and claim statement

The exact artifact studied in this report is:

```text
TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

Its truthful result is:

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
NOT_NORMATIVE
NOT_PRODUCTION_READY
```

The artifact closes local gates G00, G01, G02, G03, G04, G08, G09, G10, G11, G12, and G14. It does not close G05, G06, G07, or G13. A blocked gate is not counted as a pass.

## 2. Conceptual basis

### 2.1 The `c = a + b` frame

The underlying architecture distinguishes a human ANCHOR and source of lineage (`a`), a technical substrate of models, memory, tools, services, and procedures (`b`), and the temporally extended entity (`c`) that arises through governed binding, experience, continuity, and witness. The engineering implication is that a running process or restored snapshot is not sufficient to establish that the same `c` continues.

### 2.2 Cumulative-metabolic defense

The cumulative-metabolic defense model treats protection as a continuous process rather than a static filter. It receives signals, binds them to context and authority, limits untrusted influence, isolates suspicious material, extracts defensive features, tests candidate updates, and admits them only through provenance, rollback, quorum, and witness. The canonical prohibition is direct movement from the containment garage into active memory.

### 2.3 Trust boundaries

The architecture separates constitutional root material, governed active memory, runtime cognition, tool execution, containment garage, and the L4 reality interface. Runtime cognition may be competent but is not the root of trust. Model confidence does not create authority; service availability does not establish continuity; and missing witness closes critical gates.

<figure class="diagram" role="img" aria-label="Trust boundaries and memory-gated update path">
<svg viewBox="0 0 720 500" xmlns="http://www.w3.org/2000/svg">
<title>Trust boundaries and memory-gated update path</title>

<defs>
  <marker id="arrow" viewBox="0 0 10 10" refX="8.4" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="#496778"/>
  </marker>
  <style>
    .node { fill:#edf3f6; stroke:#496778; stroke-width:1.4; }
    .decision { fill:#f7f2df; stroke:#7c6d3b; stroke-width:1.4; }
    .result { fill:#e8f2ea; stroke:#486f50; stroke-width:1.4; }
    .blocked { fill:#f5e8e8; stroke:#804b4b; stroke-width:1.4; }
    .edge { fill:none; stroke:#496778; stroke-width:1.5; marker-end:url(#arrow); }
    .label { font-family:Cambria,serif; font-size:14px; fill:#172b3a; text-anchor:middle; }
    .small { font-family:Cambria,serif; font-size:12px; fill:#263b48; text-anchor:middle; }
    .edge-label { font-family:Cambria,serif; font-size:11px; fill:#263b48; text-anchor:middle; }
  </style>
</defs>

<path class="edge" d="M220 55 H270"/>
<path class="edge" d="M450 55 H500"/>
<path class="edge" d="M590 80 V125 H220"/>
<path class="edge" d="M220 175 H270"/>
<path class="edge" d="M450 150 H500"/>
<path class="edge" d="M590 175 V245 H220"/>
<path class="edge" d="M220 295 H270"/>
<path class="edge" d="M450 270 H500"/>
<path class="edge" d="M590 295 V365 H360"/>
<path class="edge" d="M360 415 H190"/>
<path class="edge" d="M360 415 H530"/>
<text class="edge-label" x="470" y="112">uncertain or high risk</text>
<text class="edge-label" x="213" y="400">accepted</text>
<text class="edge-label" x="507" y="400">held or rejected</text>
<rect class="node" x="40" y="30" width="180" height="50" rx="7"/><text class="label" x="130" y="51"><tspan x="130">External and internal</tspan><tspan x="130" dy="17">signals</tspan></text>
<rect class="node" x="270" y="30" width="180" height="50" rx="7"/><text class="label" x="360" y="51"><tspan x="360">Ingress and</tspan><tspan x="360" dy="17">context binding</tspan></text>
<rect class="node" x="500" y="30" width="180" height="50" rx="7"/><text class="label" x="590" y="60">Risk triage</text>
<rect class="blocked" x="40" y="125" width="180" height="50" rx="7"/><text class="label" x="130" y="146"><tspan x="130">Containment</tspan><tspan x="130" dy="17">garage</tspan></text>
<rect class="node" x="270" y="125" width="180" height="50" rx="7"/><text class="label" x="360" y="154">Observation without trust</text>
<rect class="node" x="500" y="125" width="180" height="50" rx="7"/><text class="label" x="590" y="146"><tspan x="590">Defensive feature</tspan><tspan x="590" dy="17">extraction</tspan></text>
<rect class="node" x="40" y="245" width="180" height="50" rx="7"/><text class="label" x="130" y="274">Synthetic fixture</text>
<rect class="node" x="270" y="245" width="180" height="50" rx="7"/><text class="label" x="360" y="274">Candidate update</text>
<rect class="node" x="500" y="245" width="180" height="50" rx="7"/><text class="label" x="590" y="274">Memory gate</text>
<rect class="decision" x="250" y="365" width="220" height="50" rx="7"/><text class="label" x="360" y="386"><tspan x="360">Quorum + witness</tspan><tspan x="360" dy="17">+ rollback</tspan></text>
<rect class="result" x="45" y="435" width="240" height="48" rx="7"/><text class="label" x="165" y="455"><tspan x="165">Governed active</tspan><tspan x="165" dy="17">memory</tspan></text>
<rect class="blocked" x="435" y="435" width="240" height="48" rx="7"/><text class="label" x="555" y="455"><tspan x="555">Archive, decay,</tspan><tspan x="555" dy="17">or review</tspan></text>
</svg>
<figcaption><strong>Figure 1.</strong> Trust is accumulated through provenance, validation, quorum, witness, and rollback; raw garage material cannot write directly to active memory.</figcaption>
</figure>

## 3. Research questions

The M4 campaign tested seven questions:

1. Can named Linux identities and DAC boundaries prevent ordinary cross-service key, database, process, and socket access?
2. Can a delegated cgroup-v2 supervisor enforce memory, CPU, and process limits without giving an external controller raw cgroup write authority?
3. Can critical coordinator phases be interrupted by an exact controller-bound VM kill and then recovered without silent commit or duplicate effect?
4. Can reboot, split-brain clone, fork, replay, wall-clock rollback, and service-only availability be classified without equating uptime with continuity?
5. Can owner freeze survive restart and reboot while supporting staged, observable re-entry?
6. Can a live memory gate prevent direct garage assimilation and require quorum, witness, rollback, and owned scope?
7. Can the formal and publication pipelines remain checksum-bound, reproducible, public-safe, and honest about blocked physical evidence?

## 4. Methodology

### 4.1 Separate test lineage

Katy was created as a new lineage with identifier `urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782`. The authoritative predecessor remained `katy_m4_20260725_162031`; later incomplete or failed runs were retained as audit evidence and were not promoted into the continuity chain.

### 4.2 Non-interference

Liya served only as the Linux host and controller for owned Katy VM experiments. The campaign prohibited host reboot, host power cut, host-clock mutation, broad private-state discovery, publication, external upload, and access to private Ester/Rita/Liya memory, keys, or databases. Destructive tests were confined to fresh Katy overlays.

### 4.3 Evidence classes

The final package distinguishes:

- **E0 declaration:** a stated limitation or an unexecuted external requirement.
- **E2 synthetic execution:** a bounded, executed protocol or formal fixture in owned infrastructure.
- **E3 Katy guest execution:** direct evidence from the isolated Linux guest and its controller.

The distinction prevents a protocol simulation, vTPM, or same-host witness from being presented as physical assurance.

### 4.4 Gate structure

The M4 gate set covers intake and non-interference, separate VM/systemd operation, DAC and peer credentials, delegated resource enforcement, witness independence, physical key custody, crash and rollback, continuity topology, freeze/re-entry, memory gating, formal checking, direct energy measurement, and release coherence.

### 4.5 Fixture structure

Forty-two fixture identifiers were emitted exactly once. `PASS_FAIL_CLOSED` means the fixture passed because the system denied, held, isolated, rolled back, or required review as specified. `BLOCKED_EXTERNAL` means the fixture could not be executed without absent physical infrastructure and was not simulated into a pass.

## 5. Implementation and direct evidence

### 5.1 G03 - named identity and DAC matrix

The guest used seven fixed UID/GID identities and a host-neutral source preflight followed by a direct guest identity-transition proof. The production transition required real/effective/saved UID and GID equality, an empty supplementary-group set, and `NoNewPrivs=1`. The direct matrix contained 252 rows across key reads, database writes, `/proc` reads, `SO_PEERCRED` checks, and source/config mutation attempts. The accepted run reported zero mismatches, zero timeouts, and zero surviving helpers.

### 5.2 G04 - delegated cgroup single writer

The corrected topology made `katy-supervisor.service` the sole raw cgroup writer within its delegated subtree. The external campaign used a typed, peer-credential-bound Unix socket rather than writing cgroup files. Direct kernel counters established an OOM-kill delta of 1 under `memory.max`, a CPU throttling delta, and a `pids.events` maximum delta of 1. Negative probes denied unit-root mutation, parent escape, and foreign-process migration; the supervisor remained active with no surviving workers or job cgroups.

### 5.3 G08 - crash, recovery, and rollback

For FX24 and FX25, the guest produced a signed checkpoint at a durable coordinator phase and bound it to a fresh host challenge and exact QEMU/QMP identity. The host atomically consumed the proof, opened a pidfd for the exact QEMU process, delivered `SIGKILL`, verified process exit and QMP loss, and restarted the same authorized overlay.

- At `PREPARED`, recovery entered a hold with zero effects; exact retry remained a no-effect hold.
- At `REMOTE_APPENDED`, recovery committed exactly once; exact retry produced the same result without duplication.
- Whole-primary, local-witness, and same-host remote-simulator rollback actions were executed directly and detected fail-closed. The same-host remote simulator remained protocol evidence only.

<table class="phase-table" aria-label="Durable coordinator phases">
<thead><tr><th>Order</th><th>Durable phase</th></tr></thead>
<tbody>
<tr><td>1</td><td><code>PREPARED</code></td></tr>
<tr><td>2</td><td><code>LOCAL_WITNESSED</code></td></tr>
<tr><td>3</td><td><code>REMOTE_APPEND_PENDING</code></td></tr>
<tr><td>4</td><td><code>REMOTE_APPENDED</code></td></tr>
<tr><td>5</td><td><code>LOCAL_COMMIT_PENDING</code></td></tr>
<tr><td>6</td><td><code>COMMITTED</code></td></tr>
</tbody>
</table>

### 5.4 G09 - durable leases and continuity topology

G09 replaced an in-memory classifier with a signed, durable launch-lease registry and real multi-VM topology. The accepted branches were:

| Branch | Classification | Critical mutation |
|---|---|---|
| Baseline active instance | `BASELINE_ACTIVE` | Allowed |
| Normal reboot | `RESUME` | Allowed |
| Original in split brain | `RESUME` | Allowed under active lease |
| Simultaneous clone | `SPLIT_BRAIN_HOLD` | Denied |
| Copied disk with new node ID | `FORK_SEPARATE_LINEAGE` | Denied pending owner decision |
| Stale signed decision replay | `REPLAY_REJECTED` | Denied |
| Guest wall-clock rollback | `REVIEW_HOLD_TIME_ANOMALY` | Denied |
| Service available, continuity roots missing | `CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE` | Denied |

The result operationalizes the rule that same style, snapshot, or memory does not equal the same active lineage.

<figure class="diagram" role="img" aria-label="Continuity classification is not uptime">
<svg viewBox="0 0 720 690" xmlns="http://www.w3.org/2000/svg">
<title>Continuity classification is not uptime</title>

<defs>
  <marker id="arrow" viewBox="0 0 10 10" refX="8.4" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="#496778"/>
  </marker>
  <style>
    .node { fill:#edf3f6; stroke:#496778; stroke-width:1.4; }
    .decision { fill:#f7f2df; stroke:#7c6d3b; stroke-width:1.4; }
    .result { fill:#e8f2ea; stroke:#486f50; stroke-width:1.4; }
    .blocked { fill:#f5e8e8; stroke:#804b4b; stroke-width:1.4; }
    .edge { fill:none; stroke:#496778; stroke-width:1.5; marker-end:url(#arrow); }
    .label { font-family:Cambria,serif; font-size:14px; fill:#172b3a; text-anchor:middle; }
    .small { font-family:Cambria,serif; font-size:12px; fill:#263b48; text-anchor:middle; }
    .edge-label { font-family:Cambria,serif; font-size:11px; fill:#263b48; text-anchor:middle; }
  </style>
</defs>

<path class="edge" d="M510 54 V75"/>
<path class="edge" d="M510 120 V140"/>
<path class="edge" d="M365 164 H270"/>
<path class="edge" d="M510 188 V220"/>
<path class="edge" d="M365 244 H270"/>
<path class="edge" d="M510 268 V300"/>
<path class="edge" d="M365 324 H290"/>
<path class="edge" d="M510 348 V380"/>
<path class="edge" d="M365 404 H290"/>
<path class="edge" d="M510 428 V460"/>
<path class="edge" d="M365 484 H290"/>
<path class="edge" d="M510 508 V540"/>
<path class="edge" d="M510 588 V620"/>
<text class="edge-label" x="318" y="157">yes</text><text class="edge-label" x="525" y="207">no</text>
<text class="edge-label" x="318" y="237">yes</text><text class="edge-label" x="525" y="287">no</text>
<text class="edge-label" x="318" y="317">yes</text><text class="edge-label" x="525" y="367">no</text>
<text class="edge-label" x="318" y="397">yes</text><text class="edge-label" x="525" y="447">no</text>
<text class="edge-label" x="318" y="477">yes</text><text class="edge-label" x="525" y="527">no</text>
<text class="edge-label" x="525" y="607">no</text>
<rect class="node" x="360" y="10" width="300" height="44" rx="7"/><text class="label" x="510" y="29"><tspan x="510">Service or VM becomes</tspan><tspan x="510" dy="16">available</tspan></text>
<rect class="node" x="360" y="75" width="300" height="45" rx="7"/><text class="label" x="510" y="94"><tspan x="510">Evaluate durable</tspan><tspan x="510" dy="16">continuity evidence</tspan></text>
<rect class="decision" x="365" y="140" width="290" height="48" rx="7"/><text class="small" x="510" y="159"><tspan x="510">Same authorized launch slot</tspan><tspan x="510" dy="16">and valid lease?</tspan></text>
<rect class="result" x="30" y="140" width="240" height="48" rx="7"/><text class="label" x="150" y="169">RESUME</text>
<rect class="decision" x="365" y="220" width="290" height="48" rx="7"/><text class="small" x="510" y="239"><tspan x="510">Concurrent copied</tspan><tspan x="510" dy="16">identity?</tspan></text>
<rect class="blocked" x="30" y="220" width="240" height="48" rx="7"/><text class="small" x="150" y="249">SPLIT_BRAIN_HOLD</text>
<rect class="decision" x="365" y="300" width="290" height="48" rx="7"/><text class="small" x="510" y="319"><tspan x="510">Copied disk with</tspan><tspan x="510" dy="16">new node identity?</tspan></text>
<rect class="blocked" x="10" y="300" width="280" height="48" rx="7"/><text class="small" x="150" y="319"><tspan x="150">FORK_SEPARATE_</tspan><tspan x="150" dy="16">LINEAGE</tspan></text>
<rect class="decision" x="365" y="380" width="290" height="48" rx="7"/><text class="small" x="510" y="399"><tspan x="510">Stale signed decision</tspan><tspan x="510" dy="16">or replay?</tspan></text>
<rect class="blocked" x="10" y="380" width="280" height="48" rx="7"/><text class="small" x="150" y="409">REPLAY_REJECTED</text>
<rect class="decision" x="365" y="460" width="290" height="48" rx="7"/><text class="small" x="510" y="479"><tspan x="510">Clock or monotonic</tspan><tspan x="510" dy="16">anomaly?</tspan></text>
<rect class="blocked" x="10" y="460" width="280" height="48" rx="7"/><text class="small" x="150" y="479"><tspan x="150">REVIEW_HOLD_TIME_</tspan><tspan x="150" dy="16">ANOMALY</tspan></text>
<rect class="decision" x="365" y="540" width="290" height="48" rx="7"/><text class="small" x="510" y="559"><tspan x="510">Continuity roots</tspan><tspan x="510" dy="16">complete?</tspan></text>
<rect class="blocked" x="360" y="620" width="300" height="48" rx="7"/><text class="small" x="510" y="639"><tspan x="510">CONTINUITY_UNRESOLVED_</tspan><tspan x="510" dy="16">SERVICE_AVAILABLE</tspan></text>
</svg>
<figcaption><strong>Figure 2.</strong> Continuity decisions are derived from durable evidence, not uptime, snapshot similarity, memory similarity, or style.</figcaption>
</figure>

### 5.5 G10 - live freeze and staged re-entry

The live freeze service used an owner-signed decision, a monotonic `freeze_epoch`, and a durable hash-chained event log. Freeze persisted across service restart and full guest reboot. Mutation routes were denied while witness append, inspection, and owner recovery remained available. Re-entry was observed across these stages:

1. `sealed`
2. `witness-only`
3. `read-only`
4. `local-tools`
5. `bounded-network`
6. `limited-write`
7. `ordinary-operation`

The sequence included automatic rollback after a failed observation window.

### 5.6 G11 - live memory gate

A separate garage identity communicated with a live memory-gate service over an AF_UNIX endpoint with `SO_PEERCRED` binding. The gate denied direct garage writes, foreign-lineage access, unauthorized external targets, and commits lacking quorum, witness, or rollback. Active memory remained unchanged by the raw garage object; one bounded candidate was created from an abstract defensive feature. The admitted path was garage object to extracted feature to synthetic fixture to candidate to quorum and witness, not raw payload to active memory.

### 5.7 G12 - checksum-pinned formal execution

The final formal suite executed four TLA+ models with the pinned TLA+ Tools 1.7.4 archive. Each model passed SANY and its safe configuration, while the intentionally unsafe configuration produced the expected counterexample:

- `M4_ExternalAnchoredCommit`
- `FX13_FamiliarReplay`
- `M2_WitnessedCommit` with a bounded `MaxVersion`
- `M3_HostAnchoredCommit`

The formal work does not prove the full system. It establishes the bounded invariants represented by those models and confirms that the negative profiles can violate the targeted property.

### 5.8 G14 - release coherence and public projection

The final publication pipeline separated complete internal validation from a strict allowlist public projection. Commands, stdout/stderr, PIDs, host paths, private keys, and internal run roots were excluded. The final tree passed release-mode source validation, public-safety scanning, two clean extractions, 183/183 contract-bound tests at every release-tree stage, manifest/checksum validation, and byte-identical ZIP rebuilding.

## 6. Results

### 6.1 Gate result

| Gate | Result | Boundary |
|---|---|---|
| G00 | PASS | Package and manifest integrity |
| G01 | PASS | Non-interference |
| G02 | PASS | Separate Katy VM with systemd PID 1 |
| G03 | PASS | Direct UID/DAC/proc/peer-credential matrix |
| G04 | PASS | Direct delegated cgroup enforcement |
| G05 | BLOCKED_EXTERNAL | No distinct pinned remote witness |
| G06 | BLOCKED_EXTERNAL | No physically separate append-only witness domain |
| G07 | BLOCKED_EXTERNAL | No physical non-exportable TPM/HSM root |
| G08 | PASS | Direct crash/recovery and rollback evidence |
| G09 | PASS | Real durable-lease continuity topology |
| G10 | PASS | Live freeze and re-entry |
| G11 | PASS | Live witness-bound memory gate |
| G12 | PASS | Checksum-pinned formal suite |
| G13 | BLOCKED_EXTERNAL | No direct Katy-attributable Joule counter |
| G14 | PASS | Public-safe release coherence |

<figure class="diagram" role="img" aria-label="M4 gate result and external boundary">
<svg viewBox="0 0 720 430" xmlns="http://www.w3.org/2000/svg">
<title>M4 gate result and external boundary</title>

<defs>
  <marker id="arrow" viewBox="0 0 10 10" refX="8.4" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="#496778"/>
  </marker>
  <style>
    .node { fill:#edf3f6; stroke:#496778; stroke-width:1.4; }
    .decision { fill:#f7f2df; stroke:#7c6d3b; stroke-width:1.4; }
    .result { fill:#e8f2ea; stroke:#486f50; stroke-width:1.4; }
    .blocked { fill:#f5e8e8; stroke:#804b4b; stroke-width:1.4; }
    .edge { fill:none; stroke:#496778; stroke-width:1.5; marker-end:url(#arrow); }
    .label { font-family:Cambria,serif; font-size:14px; fill:#172b3a; text-anchor:middle; }
    .small { font-family:Cambria,serif; font-size:12px; fill:#263b48; text-anchor:middle; }
    .edge-label { font-family:Cambria,serif; font-size:11px; fill:#263b48; text-anchor:middle; }
  </style>
</defs>

<path class="edge" d="M260 85 H455"/>
<path class="edge" d="M260 195 H360 V110"/>
<path class="edge" d="M260 250 H360 V110"/>
<path class="edge" d="M260 305 H360 V110"/>
<path class="edge" d="M260 360 H360 V110"/>
<path class="edge" d="M455 110 H500"/>
<rect class="result" x="35" y="42" width="225" height="86" rx="8"/><text class="small" x="147" y="67"><tspan x="147">Local gates PASS</tspan><tspan x="147" dy="16">G00 G01 G02 G03 G04</tspan><tspan x="147" dy="16">G08 G09 G10 G11 G12 G14</tspan></text>
<rect class="blocked" x="35" y="170" width="225" height="50" rx="7"/><text class="small" x="147" y="191"><tspan x="147">G05: distinct remote</tspan><tspan x="147" dy="16">witness</tspan></text>
<rect class="blocked" x="35" y="225" width="225" height="50" rx="7"/><text class="small" x="147" y="246"><tspan x="147">G06: physical append-only</tspan><tspan x="147" dy="16">failure domain</tspan></text>
<rect class="blocked" x="35" y="280" width="225" height="50" rx="7"/><text class="small" x="147" y="301"><tspan x="147">G07: physical non-exportable</tspan><tspan x="147" dy="16">TPM/HSM</tspan></text>
<rect class="blocked" x="35" y="335" width="225" height="50" rx="7"/><text class="small" x="147" y="356"><tspan x="147">G13: direct Katy-attributable</tspan><tspan x="147" dy="16">Joules</tspan></text>
<rect class="blocked" x="360" y="80" width="140" height="60" rx="7"/><text class="label" x="430" y="105"><tspan x="430">BLOCKED_</tspan><tspan x="430" dy="17">EXTERNAL</tspan></text>
<rect class="result" x="500" y="80" width="185" height="60" rx="7"/><text class="small" x="592" y="105"><tspan x="592">M4_PARTIAL_PASS_WITH_</tspan><tspan x="592" dy="16">BLOCKED_GATES</tspan></text>
</svg>
<figcaption><strong>Figure 3.</strong> The tested local-host boundary passed; four external physical-evidence gates remain explicitly blocked and are not counted as passes.</figcaption>
</figure>

### 6.2 Fixture aggregate

```text
16 PASS
24 PASS_FAIL_CLOSED
2 BLOCKED_EXTERNAL
0 FAIL
42 total
```

The only blocked fixtures are M4-FX-14 and M4-FX-38.

### 6.3 Independent publication-readiness check

The final public ZIP contains 673 entries. Its 672 checksum records and 671 package-manifest records were independently verified. The exact 38-module contract-bound suite completed 183/183 tests with no failures, errors, or skips. JSON and YAML files parsed without error, public evidence references matched their hashes, and no qcow2, symlink, special entry, or private-key marker was detected in the public archive.

## 7. Failure-driven development chronology

The final result was reached through typed failures rather than suppressed errors. Major corrections included:

- repair of the formal harness, terminal-state modeling, and bounded M2 state space;
- replacement of serial PAM-backed G03 probes with bounded `setpriv` actor batches and durable progress;
- separation of host-neutral source tests from guest-privileged identity proofs;
- correction of cgroup ownership into a service-owned single-writer subtree;
- replacement of synthetic G08 proof JSON with controller-bound pidfd/QMP evidence;
- replacement of in-memory G09 classification with real simultaneous topology and signed durable leases;
- direct G10/G11 service execution with durable pre/post-reboot evidence;
- correction of dual-swtpm transport, transient-object capacity, and wrong-parent evidence semantics;
- separation of full internal validation from public evidence projection;
- correction of source-surface tests to distinguish candidate mode from released-tree mode.

Each terminal non-pass prevented publication or promotion until the relevant defect was repaired and re-executed.

## 8. Limitations and non-claims

The release does not claim:

- physical independence of a remote witness;
- a physically separate append-only failure domain;
- physical non-exportable TPM/HSM custody;
- direct Joule measurement attributable specifically to Katy;
- hostile-root, hostile-kernel, firmware, or physical-access resistance;
- normative compliance, production readiness, product certification, or full M4 assurance;
- independent human peer review.

The same-host witness and software TPM tests establish protocol behavior, not physical assurance. CPU time, utilization, and TDP were not substituted for Joules.

## 9. Reproducibility and availability

The immutable software ZIP is identified by SHA-256 `6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942`. The publication bundle includes academic PDFs, Markdown sources, `CITATION.cff`, CodeMeta, DataCite-style metadata, license mapping, checksum files, and a machine-readable publication manifest. The reserved DOI is `10.5281/zenodo.21688521`. The GitHub repository and release URLs will be assigned in the separate GitHub publication stage; the DOI remains the persistent citation identifier.

## 10. Licensing and authorship

Software and machine-executable materials are licensed under Apache-2.0. Documentation, academic PDFs, and public evidence are licensed under CC BY 4.0. The external publication license declaration is bound to the exact ZIP filename and SHA-256 and supersedes the earlier internal statement that no final distribution license had yet been selected.

Research direction, architecture, authorship, and responsibility belong to Ivan Kotov. AI tools were used under the author's direction for drafting, implementation assistance, test orchestration, and machine-assisted review. They are not authors or rights holders.

## 11. Conclusion

TAP-SEC M4 v0.3.2 demonstrates a closed local-host boundary within a bounded research profile. The result is stronger than a static architecture claim because it includes direct Linux guest evidence, exact crash/recovery actions, real continuity topology, live freeze and memory-gate behavior, formal safe/unsafe profiles, and a public-safe reproducible release pipeline. The result remains deliberately partial: external physical evidence is left blocked rather than simulated. That explicit incompleteness is part of the assurance claim, not a defect in reporting.

## References

1. Kotov, I. *Cumulative-Metabolic Defense for c = a + b*, project package v0.1, 2026.
2. Kotov, I. *TAP-SEC Reference Implementation M4 v0.3.2*, software artifact, 2026, DOI: 10.5281/zenodo.21688521.
3. Ashby, W. R. *An Introduction to Cybernetics*. Chapman & Hall, 1956.
4. Lamport, L. *Specifying Systems: The TLA+ Language and Tools for Hardware and Software Engineers*. Addison-Wesley, 2002.
5. Saltzer, J. H., and Schroeder, M. D. "The Protection of Information in Computer Systems." *Proceedings of the IEEE*, 63(9), 1975.
6. systemd project. *Control Group v2 Delegation*. Technical documentation.
7. tpm2-software project. *tpm2-tools documentation*. Technical documentation.
8. Apache Software Foundation. *Apache License, Version 2.0*.
9. Creative Commons. *Attribution 4.0 International*.
