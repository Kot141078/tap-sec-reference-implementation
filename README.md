# TAP-SEC Reference Implementation M4 v0.3.2

**Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence**

**Author:** [Ivan Kotov](https://orcid.org/0009-0009-6002-9845) - Independent Researcher, Brussels, Belgium  
**DOI:** [10.5281/zenodo.21688521](https://doi.org/10.5281/zenodo.21688521)  
**Version:** 0.3.2  
**Publication date:** 29 July 2026

## Status and claim boundary

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
NOT_NORMATIVE
NOT_PRODUCTION_READY
```

Exact public-safe software artifact:

```text
TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

Fixture aggregate:

| Result | Count |
|---|---:|
| PASS | 16 |
| PASS_FAIL_CLOSED | 24 |
| BLOCKED_EXTERNAL | 2 |
| FAIL | 0 |
| Total | 42 |

External gates `M4-G05`, `M4-G06`, `M4-G07`, and `M4-G13` remain blocked. They are not counted as passes.

## Repository layout

- `reference-implementation/` - browsable extraction of the exact tested public software ZIP.
- `release-artifacts/` - the immutable ZIP, checksum, approved PDFs, final Markdown sources, and release metadata.
- `academic/` - five owner-approved academic PDFs and their final Markdown sources.
- `publication/` - bounded publication-readiness evidence and owner approval record.
- `metadata/` - machine-readable citation and archival metadata.

## Academic documents

1. [Academic Technical Report](academic/TAP_SEC_M4_v0_3_2_ACADEMIC_TECHNICAL_REPORT.pdf)
2. [Executive Summary](academic/TAP_SEC_M4_v0_3_2_EXECUTIVE_SUMMARY.pdf)
3. [Validation and Evidence Report](academic/TAP_SEC_M4_v0_3_2_VALIDATION_AND_EVIDENCE_REPORT.pdf)
4. [Publication Readiness and Independent Machine Audit](academic/TAP_SEC_M4_v0_3_2_PUBLICATION_READINESS_REVIEW.pdf)
5. [License, Citation, and Reuse Guide](academic/TAP_SEC_M4_v0_3_2_LICENSE_CITATION_AND_REUSE_GUIDE.pdf)

## Licensing

- Author-owned code and machine-executable material: Apache License 2.0.
- Author-owned documentation, academic reports, diagrams, and public evidence: CC BY 4.0.
- Third-party and excluded materials: their original terms.

See `PUBLICATION_LICENSE_DECLARATION_M4_v0_3_2.md` and `LICENSE_MAPPING.json`.

## Citation

Kotov, Ivan. 2026. *TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence*. Zenodo. DOI: [10.5281/zenodo.21688521](https://doi.org/10.5281/zenodo.21688521).

Machine-readable citation files include `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `ro-crate-metadata.json`, and the `metadata/` directory.
