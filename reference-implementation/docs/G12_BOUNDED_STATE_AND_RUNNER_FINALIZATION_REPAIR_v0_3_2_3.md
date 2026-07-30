# G12 bounded-state and runner-finalization repair v0.3.2.3

This internal source revision follows the fail-closed run `katy_m4_g12_help_exit_repair_resume_20260726_223903`.

The primary M4 model, FX13 regression, and M3 regression completed their safe and intentionally unsafe profiles. The M2 safe regression did not terminate within 300 seconds because `currentVersion` ranged over `Nat` and `ConcurrentAdvance` could increment it indefinitely while remaining in `PREPARED` or `WITNESSED`. The last captured progress line reported more than 150 million generated states and more than 95 million distinct states with work still queued.

This revision:

- introduces `MaxVersion` in the M2 implementation-facing bounded profile;
- guards `ConcurrentAdvance` with `currentVersion < MaxVersion`;
- bounds `baseVersion` and `currentVersion` to `0..MaxVersion`;
- assigns `MaxVersion = 2` in both safe and intentionally unsafe configurations;
- preserves deadlock checking and the valid-receipt/version-match invariants;
- normalizes timeout stdout/stderr from `bytes` to UTF-8 text;
- atomically checkpoints JSON evidence with file and directory fsync;
- skips an unsafe profile after its safe profile fails;
- stops the remaining model suite after the first failed model;
- records a typed runner exception instead of losing the final evidence record.

The bounded value `2` is an implementation-facing conformance bound, not a claim that production versions are limited to two. It preserves no-advance, one-advance, and repeated-advance conflict paths while making exhaustive TLC exploration finite.

No TLC PASS is claimed by this source revision until the checksum-pinned predecessor-local toolchain executes the repaired suite.
