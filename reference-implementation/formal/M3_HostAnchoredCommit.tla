-------------------------- MODULE M3_HostAnchoredCommit --------------------------
EXTENDS Naturals, TLC

CONSTANT UnsafeMode

VARIABLES phase, expectedUID, actualUID, anchorAvailable, anchorValid,
          witnessRolledBack, appendAfterRollback, committed

vars == <<phase, expectedUID, actualUID, anchorAvailable, anchorValid,
          witnessRolledBack, appendAfterRollback, committed>>

Init ==
    /\ phase = "IDLE"
    /\ expectedUID = 33003
    /\ actualUID = 33003
    /\ anchorAvailable = TRUE
    /\ anchorValid = FALSE
    /\ witnessRolledBack = FALSE
    /\ appendAfterRollback = FALSE
    /\ committed = FALSE

Prepare ==
    /\ phase = "IDLE"
    /\ phase' = "PREPARED"
    /\ UNCHANGED <<expectedUID, actualUID, anchorAvailable, anchorValid,
                   witnessRolledBack, appendAfterRollback, committed>>

WrongPeer ==
    /\ UnsafeMode
    /\ phase = "PREPARED"
    /\ actualUID' = 33999
    /\ UNCHANGED <<phase, expectedUID, anchorAvailable, anchorValid,
                   witnessRolledBack, appendAfterRollback, committed>>

Anchor ==
    /\ phase = "PREPARED"
    /\ actualUID = expectedUID
    /\ anchorAvailable
    /\ ~witnessRolledBack
    /\ phase' = "ANCHORED"
    /\ anchorValid' = TRUE
    /\ UNCHANGED <<expectedUID, actualUID, anchorAvailable,
                   witnessRolledBack, appendAfterRollback, committed>>

Commit ==
    /\ phase = "ANCHORED"
    /\ actualUID = expectedUID
    /\ anchorValid
    /\ ~witnessRolledBack
    /\ phase' = "COMMITTED"
    /\ committed' = TRUE
    /\ UNCHANGED <<expectedUID, actualUID, anchorAvailable, anchorValid,
                   witnessRolledBack, appendAfterRollback>>

AnchorOutage ==
    /\ phase \in {"IDLE", "PREPARED", "ANCHORED"}
    /\ anchorAvailable' = FALSE
    /\ IF phase = "ANCHORED"
          THEN /\ phase' = "HOLD"
               /\ anchorValid' = FALSE
          ELSE /\ phase' = phase
               /\ anchorValid' = anchorValid
    /\ UNCHANGED <<expectedUID, actualUID, witnessRolledBack,
                   appendAfterRollback, committed>>

RollbackWitness ==
    /\ phase \in {"IDLE", "PREPARED", "ANCHORED"}
    /\ witnessRolledBack' = TRUE
    /\ anchorValid' = FALSE
    /\ phase' = "DEGRADED"
    /\ UNCHANGED <<expectedUID, actualUID, anchorAvailable,
                   appendAfterRollback, committed>>

UnsafeCommit ==
    /\ UnsafeMode
    /\ phase \in {"PREPARED", "ANCHORED", "DEGRADED"}
    /\ phase' = "COMMITTED"
    /\ committed' = TRUE
    /\ UNCHANGED <<expectedUID, actualUID, anchorAvailable, anchorValid,
                   witnessRolledBack, appendAfterRollback>>

UnsafeAppendAfterRollback ==
    /\ UnsafeMode
    /\ witnessRolledBack
    /\ appendAfterRollback' = TRUE
    /\ UNCHANGED <<phase, expectedUID, actualUID, anchorAvailable,
                   anchorValid, witnessRolledBack, committed>>

TerminalHold ==
    /\ phase \in {"HOLD", "DEGRADED", "COMMITTED"}
    /\ UNCHANGED vars

Next == Prepare \/ WrongPeer \/ Anchor \/ Commit \/ AnchorOutage \/
        RollbackWitness \/ UnsafeCommit \/ UnsafeAppendAfterRollback \/ TerminalHold

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"IDLE", "PREPARED", "ANCHORED", "HOLD", "DEGRADED", "COMMITTED"}
    /\ expectedUID \in Nat
    /\ actualUID \in Nat
    /\ anchorAvailable \in BOOLEAN
    /\ anchorValid \in BOOLEAN
    /\ witnessRolledBack \in BOOLEAN
    /\ appendAfterRollback \in BOOLEAN
    /\ committed \in BOOLEAN

CommitRequiresPeerIdentity == committed => actualUID = expectedUID
CommitRequiresValidAnchor == committed => anchorValid
RollbackBlocksCommit == witnessRolledBack => ~committed
RollbackBlocksAppend == witnessRolledBack => ~appendAfterRollback

=============================================================================
