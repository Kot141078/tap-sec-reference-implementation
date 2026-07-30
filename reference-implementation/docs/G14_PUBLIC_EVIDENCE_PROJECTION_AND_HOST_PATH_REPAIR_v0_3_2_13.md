# G14 public-evidence projection and host-path disclosure repair — v0.3.2.13

## Status

`UNEXECUTED_G14_PUBLIC_EVIDENCE_PROJECTION_REPAIR_CANDIDATE`

This revision does not claim G14 PASS or create a public release. It repairs the final public-release projection after the v0.3.2.12 owner run completed FX12, static fixtures, same-host protocol fixtures and the preliminary 42-row aggregate, then stopped because the raw internal accepted-evidence validation contained absolute host paths.

## Root cause

The internal validation record intentionally retained exact validator commands, stdout, stderr and temporary paths for audit. The release builder copied that internal record byte-for-byte into `evidence/public/`, which violated the public disclosure boundary.

The defect was not in G02/G03/G04/G08/G09/G10/G11/G12 evidence and not in FX12. It was a release-projection error:

```text
internal validator record
→ contains exact command and host paths
→ blindly copied into public tree
→ public-safety scanner correctly rejects release
```

## Repair

### Two-surface evidence rule

```text
internal validation:
  exact commands
  stdout/stderr
  temporary paths
  full diagnostics
  retained only in internal evidence

public projection:
  accepted gate IDs
  capsule hashes
  validator source hashes
  semantic PASS summaries
  direct-evidence hashes
  claim boundary
  no command, stream, PID or absolute host path
```

`tools/project_g14_accepted_evidence_public_v03213.py` constructs the public projection from an already-PASS internal validation using a strict allow-list. It does not perform generic recursive redaction and does not copy unknown fields.

### Builder rule

`tools/build_g14_public_release_v03210.py` now accepts only `--accepted-public-summary`. It refuses a non-PASS or non-projection record and writes only:

```text
evidence/public/G14_ACCEPTED_EVIDENCE_PUBLIC_SUMMARY.json
```

The raw internal file name is forbidden in the public tree.

### Public-safety rule

Generated public evidence and root release-status surfaces are scanned structurally. The scanner rejects:

- raw internal accepted-validation files;
- `command`, `argv`, `cwd`, `env`, `stdout`, `stderr` and path-bearing keys;
- absolute workspace paths under `/home`, `/root`, `/media`, `/mnt`, `/tmp` and `/var/tmp`;
- `_codex_runs`, `STEAM_2TB`, Windows user/workspace paths and `file://` URIs;
- private-key markers and qcow2 files.

Generic implementation paths such as `/run/katy`, `/proc` and `/sys/fs/cgroup` remain allowed in source and documentation because they are protocol surfaces, not private host topology.

## Evidence carry-forward boundary

The next owner-authorized run may revalidate the v0.3.2.12 G14 evidence as audit input because this revision does not change the FX12, static-fixture, remote-protocol or 42-row aggregate implementation. It must verify the protected G14 execution-surface manifest before using that evidence.

The previous run remains:

```text
audit-only
not predecessor
not continuity checkpoint
not promotion source
```

## Required final sequence

```text
package/source validation
→ protected G14 execution-surface validation
→ accepted evidence revalidation
→ current G14 evidence capsule revalidation
→ internal accepted-validation generation
→ public projection generation
→ preliminary public tree
→ public-safety scan
→ first clean extraction
→ FX42 finalization
→ final deterministic ZIP
→ second clean extraction
→ final release validator
→ owner publication decision
```

No Katy VM boot, qcow2 creation, publication, promotion, physical campaign or predecessor change is authorized by this source revision.
