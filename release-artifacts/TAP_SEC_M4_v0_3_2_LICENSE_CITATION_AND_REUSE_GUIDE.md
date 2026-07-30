
# TAP-SEC M4 v0.3.2 - License, Citation, and Reuse Guide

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

## 1. Exact licensed artifact

```text
TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

The publication declaration is bound to this exact filename and checksum. Modified archives must be identified as derivatives and must not reuse the original checksum.

## 2. Dual-license model

### Apache License 2.0

Applies to software source, formal specifications, tests, validators, deployment templates, schemas, registries, and other machine-executable materials listed in `LICENSE_MAPPING.json`.

Apache-2.0 permits use, modification, and redistribution subject to its terms, including preservation of required notices. It also contains an express patent license from contributors for applicable patent claims.

### Creative Commons Attribution 4.0 International

Applies to documentation, academic PDFs, public evidence projections, diagrams, and publication metadata listed in `LICENSE_MAPPING.json`.

CC BY 4.0 permits sharing and adaptation, including commercial use, provided appropriate attribution is given, the license is linked, and modifications are indicated.

### Third-party materials

Third-party materials remain under their original licenses. The software artifact does not redistribute the TLA+ Tools binary. External tools and standards are referenced, not relicensed.

## 3. Required attribution

A reasonable attribution is:

```text
Ivan Kotov, TAP-SEC Reference Implementation M4 v0.3.2,
Zenodo, DOI: 10.5281/zenodo.21688521.
```

For modified versions, add a clear statement such as:

```text
Modified from Ivan Kotov, TAP-SEC M4 v0.3.2. Changes were made.
```

Do not imply endorsement by Ivan Kotov.

## 4. Citation formats

### Plain text

Kotov, Ivan. 2026. *TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence*. Version 0.3.2. Zenodo. https://doi.org/10.5281/zenodo.21688521.

### BibTeX

```bibtex
@software{kotov_tapsec_m4_2026,
  author       = {Kotov, Ivan},
  title        = {TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence},
  year         = {2026},
  version      = {0.3.2},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.21688521},
  url          = {https://doi.org/10.5281/zenodo.21688521},
  note         = {M4_PARTIAL_PASS_WITH_BLOCKED_GATES; M4_LOCAL_HOST_BOUNDARY_PASS=true; M4_FULL_PASS=false}
}
```

### Software checksum

```text
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

## 5. Claim boundary for reuse

Reuse must not convert the publication's partial result into a full assurance claim. The following remain false:

- `M4_FULL_PASS`
- physical remote-witness independence
- physical non-exportable TPM/HSM custody
- direct Katy-attributable Joule measurement
- production readiness
- normative compliance

## 6. Warranty and safety

The software and documentation are provided under their respective licenses without warranties. This publication is a research reference implementation, not a safety certificate, legal opinion, or authorization to deploy in a production or safety-critical environment.

## 7. Machine-readable files

- `CITATION.cff`
- `codemeta.json`
- `datacite.json`
- `.zenodo.json`
- `LICENSE_MAPPING.json`
- `RELEASE_CLAIMS.json`
- `PUBLICATION_MANIFEST.json`
- `SHA256SUMS.txt`
