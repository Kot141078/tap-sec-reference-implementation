# M4 formal model and TLC

Official `tla2tools` v1.7.4 was used after exact SHA-1 verification
`bee4a54f3ee3d4afc347c3240ec2d9e93b075104`.

Safe config: rc=0, 431 generated states, 184 distinct states, depth 11, no
invariant violation in the bounded model.

Intentionally unsafe config: rc=12 and the exact expected counterexample was
observed for invariant `CommitRequiresValidLocalAndRequiredRemoteWitness` via
action `UnsafeCommitWithoutWitness`.

M4-G12 PASS is a real TLC claim, not a Python-explorer substitution.
