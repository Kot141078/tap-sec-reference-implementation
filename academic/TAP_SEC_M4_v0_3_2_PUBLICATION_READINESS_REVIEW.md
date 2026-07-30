
# TAP-SEC M4 v0.3.2 - Publication Readiness and Independent Machine Audit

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

## Audit disclosure

The release author is Ivan Kotov. The independent execution and publication-readiness review described here was performed through a separate machine-assisted audit using OpenAI GPT-5.6 Pro under the author's publication workflow. This is not independent human peer review and does not transfer authorship or responsibility to the AI system.

# TAP-SEC M4 v0.3.2 - Final Independent Publication-Readiness Review

## Verdict

```text
PUBLICATION_READY_AS_IMMUTABLE_LOCAL_PARTIAL_RELEASE_ARTIFACT
```

The executed contract result is accepted:

```text
overall: M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS: true
M4_FULL_PASS: false
publication_performed: false
promotion_performed: false
predecessor_changed: false
```

Authoritative predecessor remains:

```text
katy_m4_20260725_162031
```

## Independently verified release

```text
TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2.zip
SHA-256: 6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942
```

- ZIP entries: 673
- Public `SHA256SUMS.txt`: 672/672 PASS
- `PACKAGE_MANIFEST.json`: 671/671 PASS
- JSON parsing: 143 files, 0 errors
- YAML parsing: 154 files, 0 errors
- Fixture evidence references: 40/40 hash matches
- Public projection/internal-validation hash binding: PASS
- Unsafe archive paths or special entries: 0
- qcow2, private-key material, generated caches: not detected

## Independent execution

The exact contract-bound 38-module suite was rerun from the final public tree:

```text
183 passed
0 failed
0 errors
0 skipped
```

The following validators were independently rerun and passed:

- release-mode source-surface validator;
- public-safety scanner;
- public accepted-evidence projection validator;
- final G14 release validator;
- protected runtime surfaces: 62/62;
- protected G14 execution surfaces: 7/7.

## Accepted aggregate

```text
16 PASS
24 PASS_FAIL_CLOSED
2 BLOCKED_EXTERNAL
0 FAIL
42 total
```

The only blocked fixtures are `M4-FX-14` and `M4-FX-38`. The external gates remain `M4-G05`, `M4-G06`, `M4-G07`, and `M4-G13`.

## Claim boundary

The artifact is public-safe and technically ready to distribute as an immutable release asset. It is not normative, not production-ready, not a full M4 pass, unsigned, and not externally timestamped.

Two publication-governance points remain outside the technical G14 verdict:

1. `LICENSE_NOTICE.md` states that a final distribution license has not been selected.
2. The retained GitHub Actions workflow is M2-focused. The safest immediate publication form is the exact tested ZIP plus its SHA-256 sidecar, rather than unpacking this tree into a repository root without a separate CI/metadata review.

Full repository-wide pytest is not part of the release claim; this review independently repeated the exact 183-test contract-bound profile.


## Publication decision

The technical verdict is publication-ready as an immutable local partial release. The selected publication license is now supplied outside the immutable tested ZIP through the publication license declaration and path mapping:

- Apache-2.0 for code and machine-executable materials.
- CC BY 4.0 for documentation, academic reports, and public evidence.

The final publication must retain the exact ZIP SHA-256 `6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942` and the non-claims listed in the review.
