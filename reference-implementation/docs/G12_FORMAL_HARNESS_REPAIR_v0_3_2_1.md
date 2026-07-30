# G12 formal-harness repair v0.3.2.1

This repair addresses the hard-stop run `katy_m4_runtime_convergence_release_closure_20260726_140000`.

The failed execution did **not** produce a counterexample against the safe M4 model. It exposed four execution-pipeline defects:

1. the active FX13 implementation derivative failed SANY because closing `>>` tokens in six `UNCHANGED` blocks violated TLA+ layout;
2. M2/M3 models left intentional terminal states without explicit hold actions, so TLC correctly reported them as deadlocks;
3. the runner used `-dumpTrace`, which the checksum-pinned v1.7.4 binary rejected;
4. the runner omitted the primary `M4_ExternalAnchoredCommit` model and attempted only FX13/M2/M3 regressions.

The repaired runner therefore:

- verifies both SHA-1 and SHA-256 of the pinned tool;
- executes SANY before TLC;
- runs `M4_ExternalAnchoredCommit` as the primary gate model;
- runs FX13, M2 and M3 as supplemental formal regressions;
- models intentional M2/M3 terminal states with explicit `TerminalHold` actions instead of globally disabling deadlock detection;
- uses deterministic `-workers 1 -fp 0 -seed 1` arguments;
- does not use `-dumpTrace`;
- accepts an unsafe run only on TLC return code 12 plus an allow-listed invariant and unsafe action;
- classifies parse, option, deadlock, timeout and invariant failures separately;
- preserves ordinary TLC stdout/stderr as the counterexample evidence.

The embedded historical Tranche II source copy remains byte-preserved. The repaired active derivative under `formal/` is explicitly implementation-facing and must carry a provenance note in the release.
