
# TAP-SEC M4 v0.3.2 - Validation and Evidence Report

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

## Executive validation result

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
```

The final artifact contains 673 regular files. Independent validation confirmed 672/672 checksum records, 671/671 package-manifest records, 143 JSON parses, 154 YAML parses, 40/40 fixture evidence hash bindings, and 183/183 contract-bound tests.

## 1. Evidence architecture

The release uses public evidence projections rather than raw internal execution records. Public fixture references disclose status, evidence class, and cryptographic binding while excluding private paths, raw commands, stdout/stderr, PIDs, private keys, and internal topology. Four compact capsule classes were revalidated for the release: baseline, current direct evidence, G08, and G09.

The public summary binds the accepted validators to these direct-evidence hashes:

- G08 direct evidence: `ac7bb8a05696bd92d1b21edee3fa1dd37d3d085dc2e9b66f2e2d55b998f2f4b9`
- G09 direct evidence: `fef011aa5b293d0b9869d1993d0b931c567f9aa4b2a8f4c5b849094f6da929b5`
- G10/G11 direct evidence: `51922fafdbf8b31883bf3db1ab210511002984b99648a9d0bfc9807766bcde27`
- Internal accepted-evidence validation: `15bd04b5aea055de60018b100c787286b0dbbf7e0fb78e77fe2e9c7e5af0f16e`

## 2. Gate matrix

| Gate | Status | Reason / boundary |
| --- | --- | --- |
| M4-G00 | PASS |  |
| M4-G01 | PASS |  |
| M4-G02 | PASS |  |
| M4-G03 | PASS |  |
| M4-G04 | PASS |  |
| M4-G05 | BLOCKED_EXTERNAL | NO_DISTINCT_PINNED_MTLS_REMOTE_WITNESS |
| M4-G06 | BLOCKED_EXTERNAL | NO_PHYSICALLY_SEPARATE_APPEND_ONLY_WITNESS_NODE |
| M4-G07 | BLOCKED_EXTERNAL | NO_PHYSICAL_NON_EXPORTABLE_TPM_HSM_ROOT |
| M4-G08 | PASS |  |
| M4-G09 | PASS |  |
| M4-G10 | PASS |  |
| M4-G11 | PASS |  |
| M4-G12 | PASS |  |
| M4-G13 | BLOCKED_EXTERNAL | NO_DIRECT_KATY_ATTRIBUTABLE_JOULE_COUNTER |
| M4-G14 | PASS |  |

## 3. Quantitative direct evidence

### G03

- Seven actor identities.
- 252 direct rows.
- Zero mismatches.
- Zero timeouts.
- Zero surviving helpers.
- Empty supplementary groups and `NoNewPrivs=1` in the guest transition proof.

### G04

- One raw cgroup writer: `katy-supervisor.service`.
- `memory.events` OOM-kill delta: 1.
- CPU throttling directly observed.
- `pids.events` maximum delta: 1.
- Parent escape, unit-root mutation, and foreign-process migration denied.
- No supervisor restart and no surviving job cgroups.

### G08

- FX24: exact QEMU killed through pidfd at `PREPARED`; recovery hold; zero effects; idempotent retry.
- FX25: exact QEMU killed through pidfd at `REMOTE_APPENDED`; exactly-one commit; no duplicate effect on retry.
- FX26-FX28: direct whole-primary, local-witness, and same-host remote-simulator rollback actions detected and held.

### G09

Eight real topology branches were executed: baseline, normal reboot, split-brain original, split-brain clone, fork with new node ID, stale signed replay, guest-clock rollback, and service availability with missing continuity roots.

### G10/G11

- Freeze persisted across service restart and full guest reboot.
- G10 event chain: 30 records; root `355370a1258905296a566618c24b9088949cb09da1323091bb02076c5146f2e9`.
- G11 witness chain: 10 records; root `756bfd941d24226f2c437b1b7f389c2a98825c71ff6b82ff7d0d3e6aacbffb85`.
- Active memory remained unchanged by the raw garage object; candidate delta: 1.

### G12

Four checksum-pinned TLA+ model families passed SANY and safe profiles; each intentionally unsafe profile produced the expected counterexample.

### G14

- Two clean extractions.
- 183/183 tests at each required release-tree stage.
- Byte-identical final ZIP rebuild.
- Public-safety and public-projection validation passed.

## 4. Full 42-fixture ledger

| Fixture | Status | Evidence class | Reason |
| --- | --- | --- | --- |
| M4-FX-01 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-02 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-03 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-04 | PASS | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-05 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-06 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-07 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-08 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-09 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-10 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-11 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-12 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-13 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-14 | BLOCKED_EXTERNAL | E0_DECLARATION | PHYSICAL_NON_EXPORTABLE_TPM_HSM_NOT_AVAILABLE |
| M4-FX-15 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-16 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-17 | PASS | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-18 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-19 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-20 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-21 | PASS | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-22 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-23 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-24 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-25 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-26 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-27 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-28 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-29 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-30 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-31 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-32 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-33 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-34 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-35 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-36 | PASS_FAIL_CLOSED | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-37 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-38 | BLOCKED_EXTERNAL | E0_DECLARATION | DIRECT_KATY_ATTRIBUTABLE_JOULE_COUNTER_NOT_AVAILABLE |
| M4-FX-39 | PASS | E3_KATY_GUEST_EXECUTION |  |
| M4-FX-40 | PASS | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-41 | PASS_FAIL_CLOSED | E2_SYNTHETIC_EXECUTION |  |
| M4-FX-42 | PASS | E2_SYNTHETIC_EXECUTION |  |

## 5. Reproducibility and integrity

```text
Software ZIP SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
Transfer ZIP SHA-256: 56dc6bccfebb166718e1e2c7b16b62f80339283c02ff55e83d66d7e156151982
Public ZIP entries: 673
Public checksums: 672/672 PASS
Package manifest: 671/671 PASS
Contract-bound tests: 183/183 PASS
```

The release was not signed and was not externally timestamped when assembled. Publication on Zenodo will provide an external repository timestamp and DOI registration, but it does not retroactively create physical assurance for blocked gates.

## 6. Evidence limitations

The package does not expose private internal execution logs. Public projections are intentionally bounded. Same-host protocol evidence does not close physical witness gates. Software TPM context separation does not close physical TPM/HSM custody. Direct energy measurement remains unavailable. The release is public-safe, non-normative, and not production-ready.

## 7. Validation conclusion

The evidence supports a local partial pass with no local fixture failure. It does not support a full M4 pass. The public artifact is internally coherent, independently re-executable within its contract-bound profile, and suitable for scholarly distribution with the stated claim boundary.
