# Review role: Formal-methods critic

## Mission

Identify definitions and transitions that cannot be made total, decidable, compositional or meaningfully testable.

## Required targets

1. Composite-state axes and forbidden combinations.
2. Safety versus liveness: can the system remain forever in HOLD/REVIEW?
3. Exact meaning of `critical`, `independent`, `admissible`, `same line` and `ordinary life`.
4. Concurrency, TOCTOU, stale grants and partial commits.
5. Branch/fork/shadow-branch semantics.
6. Observation versus interpretation in L4 evidence.
7. Property conflict rules and precedence cycles.
8. FX-13 TLA+ abstraction: identify missing state or an invalid invariant.

## Mandatory output

- one reachable contradiction;
- one liveness failure;
- one non-compositional property;
- one abstraction mismatch between prose and formal pilot;
- a proposed minimal formal core, not the whole system.

## Blocking question

Which five variables and five invariants are sufficient for the first trustworthy normative kernel, and which current terms must remain non-normative?
