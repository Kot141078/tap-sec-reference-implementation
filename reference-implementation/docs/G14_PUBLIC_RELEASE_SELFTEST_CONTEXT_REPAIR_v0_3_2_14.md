# G14 public-release self-test context repair — v0.3.2.14

## Finding

The v0.3.2.13 source candidate passed the contract-bound 178-test suite before release finalization.  The assembled public tree then changed `QA_REPORT.json`, `RELEASE_ROOT.json`, and `SOURCE_PIN.json` from unexecuted-candidate metadata to truthful local-partial-release metadata.

One retained regression test still invoked `validate_v032_source_surface.py` as if every tree were an unexecuted candidate.  On the final public tree it therefore rejected the truthful release state (`public_release_created=true`, local-boundary PASS, and typed predecessor provenance).  Independent post-finalization execution produced 177 PASS and one failure.

## Repair

`validate_v032_source_surface.py` now has explicit `candidate`, `release`, and `auto` modes.

- Candidate mode preserves the old fail-closed requirements: unexecuted status, no release claim, and predecessor provenance only in candidate status records.
- Release mode requires a truthful local-partial release: exact release ID, local boundary PASS, full pass false, unpublished/unpromoted state, unchanged predecessor, and typed predecessor provenance in `RELEASE_ROOT.json` and `SOURCE_PIN.json`.
- All active runtime, formal, schema, deployment, and forbidden-token checks remain common to both modes.

The final G14 release validator now invokes the source-surface validator in `release` mode.  A public tree cannot pass release coherence if its retained source validation rejects its own final metadata.

## Boundary

This revision changes release validation and tests only.  It does not alter G02/G03/G04/G08/G09/G10/G11/G12 mechanisms, accepted evidence, fixture outcomes, or external gate status.  No VM, TPM, witness, or energy experiment is required.
