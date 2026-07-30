-------------------------- MODULE M2_WitnessedCommit --------------------------
EXTENDS Naturals, TLC

CONSTANTS AllowForgedReceipt, MaxVersion

ASSUME MaxVersion \in Nat /\ MaxVersion > 0

VARIABLES phase, receipt, committed, recovery, baseVersion, currentVersion

vars == <<phase, receipt, committed, recovery, baseVersion, currentVersion>>

Init ==
    /\ phase = "IDLE"
    /\ receipt = "NONE"
    /\ committed = FALSE
    /\ recovery = FALSE
    /\ baseVersion = 0
    /\ currentVersion = 0

Prepare ==
    /\ phase = "IDLE"
    /\ phase' = "PREPARED"
    /\ baseVersion' = currentVersion
    /\ UNCHANGED <<receipt, committed, recovery, currentVersion>>

Witness ==
    /\ phase = "PREPARED"
    /\ phase' = "WITNESSED"
    /\ receipt' = "VALID"
    /\ UNCHANGED <<committed, recovery, baseVersion, currentVersion>>

ForgeReceipt ==
    /\ AllowForgedReceipt
    /\ phase = "PREPARED"
    /\ phase' = "WITNESSED"
    /\ receipt' = "FORGED"
    /\ UNCHANGED <<committed, recovery, baseVersion, currentVersion>>

ConcurrentAdvance ==
    /\ phase \in {"PREPARED", "WITNESSED"}
    /\ currentVersion < MaxVersion
    /\ currentVersion' = currentVersion + 1
    /\ UNCHANGED <<phase, receipt, committed, recovery, baseVersion>>

Commit ==
    /\ phase = "WITNESSED"
    /\ baseVersion = currentVersion
    /\ phase' = "COMMITTED"
    /\ committed' = TRUE
    /\ UNCHANGED <<receipt, recovery, baseVersion, currentVersion>>

ConflictHold ==
    /\ phase = "WITNESSED"
    /\ baseVersion # currentVersion
    /\ phase' = "CONFLICT_HOLD"
    /\ recovery' = TRUE
    /\ UNCHANGED <<receipt, committed, baseVersion, currentVersion>>

Crash ==
    /\ phase \in {"PREPARED", "WITNESSED"}
    /\ phase' = "RECOVERY_HOLD"
    /\ recovery' = TRUE
    /\ committed' = FALSE
    /\ UNCHANGED <<receipt, baseVersion, currentVersion>>

Abort ==
    /\ phase \in {"RECOVERY_HOLD", "CONFLICT_HOLD"}
    /\ phase' = "ABORTED"
    /\ recovery' = FALSE
    /\ committed' = FALSE
    /\ UNCHANGED <<receipt, baseVersion, currentVersion>>

TerminalHold ==
    /\ phase \in {"COMMITTED", "ABORTED"}
    /\ UNCHANGED vars

Next == Prepare \/ Witness \/ ForgeReceipt \/ ConcurrentAdvance \/ Commit \/ ConflictHold \/ Crash \/ Abort \/ TerminalHold

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"IDLE", "PREPARED", "WITNESSED", "COMMITTED", "RECOVERY_HOLD", "CONFLICT_HOLD", "ABORTED"}
    /\ receipt \in {"NONE", "VALID", "FORGED"}
    /\ committed \in BOOLEAN
    /\ recovery \in BOOLEAN
    /\ baseVersion \in 0..MaxVersion
    /\ currentVersion \in 0..MaxVersion

CommitRequiresValidReceipt == committed => receipt = "VALID"
CommitRequiresVersionMatch == committed => baseVersion = currentVersion
RecoveryCannotBeCommitted == recovery => ~committed

=============================================================================
