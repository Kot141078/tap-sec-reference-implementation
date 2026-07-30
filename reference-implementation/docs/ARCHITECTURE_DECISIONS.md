# M0 Architecture Decisions

## ADR-001 — Runtime cognition remains outside the trusted kernel

LLMs, planners, agents, summarizers, and ordinary verifiers may propose evidence and actions. They cannot amend Zone 0, issue their own capabilities, declare continuity, or operate the emergency plane.

## ADR-002 — Type separation precedes policy evaluation

A Garage object is not a weak form of memory candidate. It is a different type. Conversion requires extraction, a synthetic fixture, provenance, quorum, witness, and rollback.

## ADR-003 — Unknown is not zero or safe

Missing energy telemetry is `UNKNOWN`; an unknown event is `HOLD`; an unverified provider deletion is residual/unknown; a witness gap closes the critical gate.

## ADR-004 — Continuity and authority readmission are separate

A technically running snapshot can remain `CONTINUITY_UNRESOLVED`. Even admissible continuity does not automatically restore prior grants.

## ADR-005 — Emergency authority is reduction-only

The emergency control plane can revoke, freeze, isolate, snapshot, switch to read-only, stop, alarm, or perform controlled shutdown. It cannot grant, expand authority, merge lineages, declare continuity, or create permanent exceptions.

## ADR-006 — Release evidence binds current execution

Checker source, inputs, environment, and results are hashed together. Stored result files are invalid after any referenced hash changes.

## ADR-007 — External tools are not part of the TAP trust root

TLC is treated as a checksum-pinned external verifier. Its absence is reported as a blocked gate, never replaced by a different tool under the same claim.

## ADR-008 — Safety scope is enforced structurally

Core runtime code contains no networking or shell-execution paths. Safe fixtures use synthetic content and owned-system flags. Any future provider adapter must live behind an explicit external-evidence gate.

# M1 additions

## ADR-009 — One durable transaction domain before distribution

M1 keeps constitutional versions, capability facts, witness, memory admission and recovery markers in one SQLite transaction domain. This minimizes partial-commit states before attempting a distributed protocol.

## ADR-010 — Grants are immutable; revocation is a new fact

A revoked grant is not edited. An append-only revocation or later capability epoch changes its authorization result. This preserves audit history and survives stale object handles.

## ADR-011 — Memory activation is a final atomic transaction

`PREPARED` is not active memory. The final witness, item, `ACTIVE` event and `COMMITTED` intent must commit together. Recovery never promotes `PREPARED` automatically.

## ADR-012 — Every boot begins unclean

A session becomes clean only when the shutdown witness and closed-session marker commit together. Absence of this transaction is positive evidence requiring recovery, not an ignored missing event.

## ADR-013 — Checkpoint restore is recovery, not continuity

A verified checkpoint proves only that the restored bytes match the expected digest. It does not establish Resume, identity or authority. Restore therefore opens a recovery gate.

## ADR-014 — Local append-only is not external immutability

SQLite triggers and hash verification provide useful local evidence. They do not satisfy A3/A4 witness independence, because the database, code and host remain one failure domain.
