# Repository Guidelines

## Purpose and Claim Boundary

This repository preserves the public-safe TAP-SEC M4 v0.3.2 reference implementation and its publication evidence. It is `NOT_NORMATIVE`, `NOT_PRODUCTION_READY`, and currently records `M4_PARTIAL_PASS_WITH_BLOCKED_GATES`; do not turn blocked external gates into passes through wording or metadata changes.

## Repository Structure

`reference-implementation/` is the browsable extraction of the tested software ZIP. `release-artifacts/` contains immutable release files and checksums. `academic/` contains approved reports and sources; `publication/` contains readiness evidence; `metadata/` and root citation files provide machine-readable archival metadata. `scripts/validate_repository.py` is the canonical repository validator.

## Validation

Use Python 3.12, matching CI:

```bash
python scripts/validate_repository.py
```

The validator checks required files, JSON/XML parsing, approved PDF and software hashes, nested package manifests, publication status, private-path policy, private-key markers, and the nested public-safety scanner. A partial manual check is not a substitute.

## Change and Style Rules

Match existing Markdown, JSON, XML, YAML, CSV, and Python style; use UTF-8 and deterministic ordering. Treat release ZIPs, approved PDFs, manifests, checksums, and hash-pinned synthetic placeholders as immutable unless an explicitly authorized release transaction regenerates every dependent artifact. Do not casually normalize or reformat evidence files.

## Security and Evidence Limits

Never add real credentials, private keys, host-specific paths, private topology, active incident data, private run roots, or third-party exploit targets. Synthetic paths are permitted only where the existing policy and hash-pinned artifacts allow them.

Integrity, signatures, manifests, and validator PASS establish bounded package/public-safety claims only. They do not prove production safety, independent remote-witness custody, physical HSM/TPM custody, direct Joule attribution, `c` identity, or continuity.

## Commits and Pull Requests

Use concise imperative subjects. PRs must state the exact correction, affected immutable surfaces, validator result, regenerated hashes if authorized, residual blocked gates, and non-claims. Do not release, mint/update DOI metadata, deploy, or begin a new publication gate automatically.
