# TAP-SEC Reference Implementation M4 v0.3.2

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
NOT_NORMATIVE
NOT_PRODUCTION_READY
```

Exact software artifact:

```text
TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

## Result

- 16 PASS
- 24 PASS_FAIL_CLOSED
- 2 BLOCKED_EXTERNAL
- 0 FAIL
- 42 fixtures total

Local gates G00, G01, G02, G03, G04, G08, G09, G10, G11, G12, and G14 passed.

External gates G05, G06, G07, and G13 remain blocked. This release does not claim physical remote-witness independence, a physically separate append-only witness failure domain, physical non-exportable TPM/HSM custody, or direct Katy-attributable Joule measurement.

## Licensing

- Code and machine-executable material: Apache-2.0.
- Documentation, academic reports, and public evidence: CC BY 4.0.
- Third-party and excluded material: original terms.

## Citation

Kotov, Ivan. 2026. *TAP-SEC Reference Implementation M4 v0.3.2: Local-Host Boundary Validation, Fail-Closed Recovery, and Public Evidence*. Zenodo. DOI: 10.5281/zenodo.21688521.
