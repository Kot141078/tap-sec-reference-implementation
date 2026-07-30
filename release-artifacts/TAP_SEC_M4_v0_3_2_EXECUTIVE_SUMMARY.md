
# TAP-SEC M4 v0.3.2 - Executive Summary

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

## Result in one sentence

TAP-SEC M4 v0.3.2 closes the local Linux-host assurance boundary for the tested research profile, while explicitly leaving four physical/external evidence gates blocked.

## Formal status

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
NOT_NORMATIVE
NOT_PRODUCTION_READY
```

## What passed

- Isolated Katy VM operation and non-interference with Liya, Ester, and Rita private state.
- Seven Linux actor identities and a 252-row direct access-control matrix.
- Delegated cgroup-v2 memory, CPU, and process enforcement through a single service-owned writer.
- Controller-bound QEMU crash/recovery with pidfd, exact-once behavior, and direct rollback tests.
- Real continuity topology covering reboot, split brain, fork, replay, time rollback, and service-only uncertainty.
- Live owner freeze, persistence across reboot, and staged re-entry.
- Live memory gate preventing raw garage assimilation and requiring quorum, witness, rollback, and scope.
- Four checksum-pinned TLA+ safe/unsafe profiles.
- Public evidence projection, clean-extraction tests, manifest truth, and byte-identical final ZIP rebuild.

## What remains blocked

- G05: a distinct pinned remote witness outside the same host.
- G06: a physically separate append-only witness failure domain.
- G07: physical non-exportable TPM/HSM custody.
- G13: direct Katy-attributable Joule telemetry.

## Fixture result

```text
16 PASS
24 PASS_FAIL_CLOSED
2 BLOCKED_EXTERNAL
0 FAIL
42 total
```

## Reproducibility

The exact software ZIP is fixed by SHA-256 `6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942`. Its final public tree passed 183/183 contract-bound tests, 672/672 checksum records, 671/671 package-manifest records, two clean extractions, and independent publication-readiness review.

## Use and licensing

Code and executable materials are Apache-2.0. Documentation, academic reports, and public evidence are CC BY 4.0. The artifact is suitable for research, criticism, replication, and derivative implementation within those terms. It is not a product certificate or deployment authorization.

## Citation

Kotov, Ivan. 2026. *TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence*. Version 0.3.2. Zenodo. DOI: 10.5281/zenodo.21688521.
