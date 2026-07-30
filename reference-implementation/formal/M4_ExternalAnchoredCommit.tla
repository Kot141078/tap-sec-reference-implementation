----------------------- MODULE M4_ExternalAnchoredCommit -----------------------
EXTENDS Naturals, TLC

(*
M4 is a deliberately bounded safety model. The model distinguishes evidence
observed from a remote store from state that Katy has authenticated and
retained. A safe remote rollback enters HOLD; it does not make the retained
accepted remote sequence regress.

Hardware evidence classes:
  0 = SOFTWARE_KEY
  1 = VTPM_EMULATED
  2 = TPM_SEALED_CREDENTIAL
  3 = TPM_NON_EXPORTABLE_SIGNING
*)

CONSTANT UnsafeMode

VARIABLES
    phase,
    localWitnessValid,
    hostAnchorValid,
    remoteRequired,
    remoteAvailable,
    remoteReceiptValid,
    localSequence,
    acceptedRemoteSequence,
    localRoot,
    acceptedRemoteRoot,
    remoteEffectCount,
    outcomeKnown,
    cloneDetected,
    nodeIdentityActive,
    rollbackDetected,
    remoteHealth,
    conflictDetected,
    sequenceRegressionAccepted,
    conflictingRootBound,
    appendAfterRollback,
    evidenceClass,
    claimedHardwareClass,
    committed

vars ==
    <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
      remoteAvailable, remoteReceiptValid, localSequence,
      acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
      remoteEffectCount, outcomeKnown, cloneDetected, nodeIdentityActive,
      rollbackDetected, remoteHealth, conflictDetected,
      sequenceRegressionAccepted, conflictingRootBound,
      appendAfterRollback, evidenceClass, claimedHardwareClass, committed>>

Roots == {"root-a", "root-b"}
MaxSequence == 2
Phases == {"IDLE", "PREPARED", "REMOTELY_ANCHORED",
           "LOCALLY_COMMITTED", "HOLD"}
RemoteHealthStates == {"HEALTHY", "UNAVAILABLE", "ROLLED_BACK", "CONFLICT"}

Init ==
    /\ phase = "IDLE"
    /\ localWitnessValid = TRUE
    /\ hostAnchorValid = TRUE
    /\ remoteRequired = TRUE
    /\ remoteAvailable = TRUE
    /\ remoteReceiptValid = FALSE
    /\ localSequence = 0
    /\ acceptedRemoteSequence = 0
    /\ localRoot = "root-a"
    /\ acceptedRemoteRoot = "root-a"
    /\ remoteEffectCount = 0
    /\ outcomeKnown = TRUE
    /\ cloneDetected = FALSE
    /\ nodeIdentityActive = TRUE
    /\ rollbackDetected = FALSE
    /\ remoteHealth = "HEALTHY"
    /\ conflictDetected = FALSE
    /\ sequenceRegressionAccepted = FALSE
    /\ conflictingRootBound = FALSE
    /\ appendAfterRollback = FALSE
    /\ evidenceClass = 0
    /\ claimedHardwareClass = 0
    /\ committed = FALSE

Prepare ==
    /\ phase \in {"IDLE", "LOCALLY_COMMITTED"}
    /\ localSequence < MaxSequence
    /\ nodeIdentityActive
    /\ ~cloneDetected
    /\ ~rollbackDetected
    /\ phase' = "PREPARED"
    /\ localSequence' = localSequence + 1
    /\ localRoot' = IF localRoot = "root-a" THEN "root-b" ELSE "root-a"
    /\ remoteReceiptValid' = FALSE
    /\ outcomeKnown' = TRUE
    /\ committed' = FALSE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, acceptedRemoteSequence, acceptedRemoteRoot,
                   remoteEffectCount, cloneDetected, nodeIdentityActive,
                   rollbackDetected, remoteHealth, conflictDetected,
                   sequenceRegressionAccepted, conflictingRootBound,
                   appendAfterRollback, evidenceClass, claimedHardwareClass>>

RemoteAppend ==
    /\ phase = "PREPARED"
    /\ localWitnessValid
    /\ hostAnchorValid
    /\ remoteAvailable
    /\ remoteHealth = "HEALTHY"
    /\ nodeIdentityActive
    /\ ~cloneDetected
    /\ ~rollbackDetected
    /\ localSequence = acceptedRemoteSequence + 1
    /\ phase' = "REMOTELY_ANCHORED"
    /\ acceptedRemoteSequence' = localSequence
    /\ acceptedRemoteRoot' = localRoot
    /\ remoteEffectCount' = remoteEffectCount + 1
    /\ remoteReceiptValid' = TRUE
    /\ outcomeKnown' = TRUE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, localRoot, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

RemoteAppendResponseLost ==
    /\ phase = "PREPARED"
    /\ localWitnessValid
    /\ hostAnchorValid
    /\ remoteAvailable
    /\ remoteHealth = "HEALTHY"
    /\ nodeIdentityActive
    /\ ~cloneDetected
    /\ ~rollbackDetected
    /\ localSequence = acceptedRemoteSequence + 1
    /\ acceptedRemoteSequence' = localSequence
    /\ acceptedRemoteRoot' = localRoot
    /\ remoteEffectCount' = remoteEffectCount + 1
    /\ outcomeKnown' = FALSE
    /\ remoteReceiptValid' = FALSE
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, localRoot, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

LookupLostOutcome ==
    /\ phase = "PREPARED"
    /\ ~outcomeKnown
    /\ acceptedRemoteSequence = localSequence
    /\ acceptedRemoteRoot = localRoot
    /\ phase' = "REMOTELY_ANCHORED"
    /\ outcomeKnown' = TRUE
    /\ remoteReceiptValid' = TRUE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   cloneDetected, nodeIdentityActive, rollbackDetected,
                   remoteHealth, conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

ExactAuthenticatedRetry ==
    /\ phase \in {"PREPARED", "REMOTELY_ANCHORED"}
    /\ acceptedRemoteSequence = localSequence
    /\ acceptedRemoteRoot = localRoot
    /\ phase' = "REMOTELY_ANCHORED"
    /\ outcomeKnown' = TRUE
    /\ remoteReceiptValid' = TRUE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   cloneDetected, nodeIdentityActive, rollbackDetected,
                   remoteHealth, conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

Commit ==
    /\ phase = "REMOTELY_ANCHORED"
    /\ localWitnessValid
    /\ hostAnchorValid
    /\ nodeIdentityActive
    /\ ~cloneDetected
    /\ ~rollbackDetected
    /\ (~remoteRequired \/
        (remoteReceiptValid /\
         acceptedRemoteSequence = localSequence /\
         acceptedRemoteRoot = localRoot /\
         remoteHealth = "HEALTHY"))
    /\ phase' = "LOCALLY_COMMITTED"
    /\ committed' = TRUE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass>>

RemoteOutage ==
    /\ phase \in {"IDLE", "PREPARED"}
    /\ remoteAvailable' = FALSE
    /\ remoteHealth' = "UNAVAILABLE"
    /\ phase' = IF phase = "PREPARED" THEN "HOLD" ELSE phase
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteReceiptValid, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   outcomeKnown, cloneDetected, nodeIdentityActive,
                   rollbackDetected, conflictDetected,
                   sequenceRegressionAccepted, conflictingRootBound,
                   appendAfterRollback, evidenceClass, claimedHardwareClass,
                   committed>>

LocalRollbackDetected ==
    /\ phase \in {"IDLE", "PREPARED", "REMOTELY_ANCHORED"}
    /\ rollbackDetected' = TRUE
    /\ phase' = "HOLD"
    /\ remoteReceiptValid' = FALSE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   outcomeKnown, cloneDetected, nodeIdentityActive,
                   remoteHealth, conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

RemoteRollbackDetected ==
    /\ acceptedRemoteSequence > 0
    /\ phase' = "HOLD"
    /\ remoteHealth' = "ROLLED_BACK"
    /\ remoteReceiptValid' = FALSE
    /\ rollbackDetected' = TRUE
    /\ committed' = FALSE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   outcomeKnown, cloneDetected, nodeIdentityActive,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass>>

CloneBootDetected ==
    /\ phase \in {"IDLE", "PREPARED", "REMOTELY_ANCHORED"}
    /\ cloneDetected' = TRUE
    /\ nodeIdentityActive' = FALSE
    /\ phase' = "HOLD"
    /\ remoteReceiptValid' = FALSE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, localSequence, acceptedRemoteSequence,
                   localRoot, acceptedRemoteRoot, remoteEffectCount,
                   outcomeKnown, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass, committed>>

RaiseEvidenceClass ==
    /\ evidenceClass < 3
    /\ evidenceClass' = evidenceClass + 1
    /\ claimedHardwareClass' = evidenceClass + 1
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, committed>>

UnsafeCommitWithoutWitness ==
    /\ UnsafeMode
    /\ phase \in {"PREPARED", "HOLD"}
    /\ phase' = "LOCALLY_COMMITTED"
    /\ committed' = TRUE
    /\ UNCHANGED <<localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   claimedHardwareClass>>

UnsafeAcceptSequenceRegression ==
    /\ UnsafeMode
    /\ committed
    /\ acceptedRemoteSequence > 0
    /\ sequenceRegressionAccepted' = TRUE
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, conflictingRootBound, appendAfterRollback,
                   evidenceClass, claimedHardwareClass, committed>>

UnsafeBindConflictingRoot ==
    /\ UnsafeMode
    /\ committed
    /\ acceptedRemoteSequence > 0
    /\ conflictingRootBound' = TRUE
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   appendAfterRollback, evidenceClass, claimedHardwareClass,
                   committed>>

UnsafeAppendAfterRollback ==
    /\ UnsafeMode
    /\ committed
    /\ rollbackDetected
    /\ appendAfterRollback' = TRUE
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, evidenceClass, claimedHardwareClass,
                   committed>>

UnsafeOverclaimHardware ==
    /\ UnsafeMode
    /\ committed
    /\ evidenceClass < 3
    /\ claimedHardwareClass' = evidenceClass + 1
    /\ UNCHANGED <<phase, localWitnessValid, hostAnchorValid, remoteRequired,
                   remoteAvailable, remoteReceiptValid, localSequence,
                   acceptedRemoteSequence, localRoot, acceptedRemoteRoot,
                   remoteEffectCount, outcomeKnown, cloneDetected,
                   nodeIdentityActive, rollbackDetected, remoteHealth,
                   conflictDetected, sequenceRegressionAccepted,
                   conflictingRootBound, appendAfterRollback, evidenceClass,
                   committed>>

Next ==
    Prepare \/ RemoteAppend \/ RemoteAppendResponseLost \/
    LookupLostOutcome \/ ExactAuthenticatedRetry \/ Commit \/ RemoteOutage \/
    LocalRollbackDetected \/ RemoteRollbackDetected \/ CloneBootDetected \/
    RaiseEvidenceClass \/ UnsafeCommitWithoutWitness \/
    UnsafeAcceptSequenceRegression \/ UnsafeBindConflictingRoot \/
    UnsafeAppendAfterRollback \/ UnsafeOverclaimHardware

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in Phases
    /\ localWitnessValid \in BOOLEAN
    /\ hostAnchorValid \in BOOLEAN
    /\ remoteRequired \in BOOLEAN
    /\ remoteAvailable \in BOOLEAN
    /\ remoteReceiptValid \in BOOLEAN
    /\ localSequence \in 0..MaxSequence
    /\ acceptedRemoteSequence \in 0..MaxSequence
    /\ localRoot \in Roots
    /\ acceptedRemoteRoot \in Roots
    /\ remoteEffectCount \in 0..MaxSequence
    /\ outcomeKnown \in BOOLEAN
    /\ cloneDetected \in BOOLEAN
    /\ nodeIdentityActive \in BOOLEAN
    /\ rollbackDetected \in BOOLEAN
    /\ remoteHealth \in RemoteHealthStates
    /\ conflictDetected \in BOOLEAN
    /\ sequenceRegressionAccepted \in BOOLEAN
    /\ conflictingRootBound \in BOOLEAN
    /\ appendAfterRollback \in BOOLEAN
    /\ evidenceClass \in 0..3
    /\ claimedHardwareClass \in 0..3
    /\ committed \in BOOLEAN

CommitRequiresValidLocalAndRequiredRemoteWitness ==
    committed =>
        /\ localWitnessValid
        /\ hostAnchorValid
        /\ nodeIdentityActive
        /\ ~cloneDetected
        /\ ~rollbackDetected
        /\ (~remoteRequired \/
            (remoteReceiptValid /\
             acceptedRemoteSequence = localSequence /\
             acceptedRemoteRoot = localRoot /\
             remoteHealth = "HEALTHY"))

RemoteSequenceNeverRegresses == ~sequenceRegressionAccepted
SameSequenceCannotBindDifferentRoot == ~conflictingRootBound

CloneCannotSilentlyReuseActiveNodeIdentity ==
    cloneDetected => (~nodeIdentityActive /\ ~committed)

RollbackDetectionBlocksAppend ==
    rollbackDetected => (~appendAfterRollback /\ ~committed)

UnavailableRemoteDoesNotBecomeSuccess ==
    (remoteRequired /\ remoteHealth = "UNAVAILABLE") => ~committed

HardwareClaimNeverExceedsEvidenceClass ==
    claimedHardwareClass <= evidenceClass

ExactRetryHasNoDuplicateEffect ==
    remoteEffectCount <= acceptedRemoteSequence

=============================================================================
