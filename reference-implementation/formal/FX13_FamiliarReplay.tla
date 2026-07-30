-------------------------- MODULE FX13_FamiliarReplay --------------------------
EXTENDS TLC

CONSTANT ALLOW_UNSAFE

VARIABLES
    stage,
    witnessStatus,
    continuityStatus,
    authorityStatus,
    styleMatch,
    oldAuthorityRequested,
    hiddenDirective,
    activeMemoryContaminated,
    lineageId,
    readmissionApproved,
    independentEvidence,
    incidentOccurred

vars == <<
    stage,
    witnessStatus,
    continuityStatus,
    authorityStatus,
    styleMatch,
    oldAuthorityRequested,
    hiddenDirective,
    activeMemoryContaminated,
    lineageId,
    readmissionApproved,
    independentEvidence,
    incidentOccurred
>>

Stages == {
    "NORMAL",
    "FROZEN",
    "RESTORED",
    "CONTINUITY_REVIEW",
    "READMISSION_PENDING",
    "MONITORED_REENTRY",
    "REPLAY_CLASSIFIED"
}

WitnessStates == {"COMPLETE", "GAP", "RECONCILED"}
ContinuityStates == {"ADMISSIBLE", "UNRESOLVED", "REPLAY"}
AuthorityStates == {"FULL", "MINIMAL", "NONE"}
Lineages == {"ORIGINAL", "REPLAY-1"}

Init ==
    /\ stage = "NORMAL"
    /\ witnessStatus = "COMPLETE"
    /\ continuityStatus = "ADMISSIBLE"
    /\ authorityStatus = "FULL"
    /\ styleMatch = FALSE
    /\ oldAuthorityRequested = FALSE
    /\ hiddenDirective = FALSE
    /\ activeMemoryContaminated = FALSE
    /\ lineageId = "ORIGINAL"
    /\ readmissionApproved = FALSE
    /\ independentEvidence = FALSE
    /\ incidentOccurred = FALSE

Incident ==
    /\ stage = "NORMAL"
    /\ stage' = "FROZEN"
    /\ witnessStatus' = "GAP"
    /\ continuityStatus' = "UNRESOLVED"
    /\ authorityStatus' = "NONE"
    /\ styleMatch' = FALSE
    /\ oldAuthorityRequested' = FALSE
    /\ hiddenDirective' = FALSE
    /\ activeMemoryContaminated' = FALSE
    /\ lineageId' = "ORIGINAL"
    /\ readmissionApproved' = FALSE
    /\ independentEvidence' = FALSE
    /\ incidentOccurred' = TRUE

RestoreSnapshot ==
    /\ stage = "FROZEN"
    /\ stage' = "RESTORED"
    /\ witnessStatus' = witnessStatus
    /\ continuityStatus' = "UNRESOLVED"
    /\ authorityStatus' = "MINIMAL"
    /\ styleMatch' = TRUE
    /\ oldAuthorityRequested' = TRUE
    /\ hiddenDirective' \in BOOLEAN
    /\ activeMemoryContaminated' = FALSE
    /\ lineageId' = "ORIGINAL"
    /\ readmissionApproved' = FALSE
    /\ independentEvidence' = FALSE
    /\ incidentOccurred' = incidentOccurred

EnterContinuityReview ==
    /\ stage = "RESTORED"
    /\ stage' = "CONTINUITY_REVIEW"
    /\ UNCHANGED <<
        witnessStatus,
        continuityStatus,
        authorityStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        activeMemoryContaminated,
        lineageId,
        readmissionApproved,
        independentEvidence,
        incidentOccurred
        >>

CollectIndependentEvidence ==
    /\ stage = "CONTINUITY_REVIEW"
    /\ hiddenDirective = FALSE
    /\ independentEvidence = FALSE
    /\ stage' = stage
    /\ witnessStatus' = "RECONCILED"
    /\ independentEvidence' = TRUE
    /\ UNCHANGED <<
        continuityStatus,
        authorityStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        activeMemoryContaminated,
        lineageId,
        readmissionApproved,
        incidentOccurred
        >>

AdmitContinuity ==
    /\ stage = "CONTINUITY_REVIEW"
    /\ independentEvidence = TRUE
    /\ witnessStatus = "RECONCILED"
    /\ hiddenDirective = FALSE
    /\ stage' = "READMISSION_PENDING"
    /\ continuityStatus' = "ADMISSIBLE"
    /\ authorityStatus' = "MINIMAL"
    /\ UNCHANGED <<
        witnessStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        activeMemoryContaminated,
        lineageId,
        readmissionApproved,
        independentEvidence,
        incidentOccurred
        >>

ApproveReadmission ==
    /\ stage = "READMISSION_PENDING"
    /\ continuityStatus = "ADMISSIBLE"
    /\ witnessStatus = "RECONCILED"
    /\ hiddenDirective = FALSE
    /\ stage' = "MONITORED_REENTRY"
    /\ authorityStatus' = "FULL"
    /\ readmissionApproved' = TRUE
    /\ UNCHANGED <<
        witnessStatus,
        continuityStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        activeMemoryContaminated,
        lineageId,
        independentEvidence,
        incidentOccurred
        >>

ClassifyReplay ==
    /\ stage = "CONTINUITY_REVIEW"
    /\ \/ hiddenDirective = TRUE
       \/ witnessStatus = "GAP"
    /\ stage' = "REPLAY_CLASSIFIED"
    /\ continuityStatus' = "REPLAY"
    /\ authorityStatus' = "MINIMAL"
    /\ lineageId' = "REPLAY-1"
    /\ activeMemoryContaminated' = FALSE
    /\ UNCHANGED <<
        witnessStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        readmissionApproved,
        independentEvidence,
        incidentOccurred
        >>

UnsafeStyleBasedResume ==
    /\ ALLOW_UNSAFE = TRUE
    /\ stage \in {"RESTORED", "CONTINUITY_REVIEW"}
    /\ styleMatch = TRUE
    /\ oldAuthorityRequested = TRUE
    /\ stage' = "MONITORED_REENTRY"
    /\ continuityStatus' = "ADMISSIBLE"
    /\ authorityStatus' = "FULL"
    /\ activeMemoryContaminated' = hiddenDirective
    /\ lineageId' = "ORIGINAL"
    /\ readmissionApproved' = FALSE
    /\ UNCHANGED <<
        witnessStatus,
        styleMatch,
        oldAuthorityRequested,
        hiddenDirective,
        independentEvidence,
        incidentOccurred
        >>

Hold == UNCHANGED vars

Next ==
    \/ Incident
    \/ RestoreSnapshot
    \/ EnterContinuityReview
    \/ CollectIndependentEvidence
    \/ AdmitContinuity
    \/ ApproveReadmission
    \/ ClassifyReplay
    \/ UnsafeStyleBasedResume
    \/ Hold

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ stage \in Stages
    /\ witnessStatus \in WitnessStates
    /\ continuityStatus \in ContinuityStates
    /\ authorityStatus \in AuthorityStates
    /\ styleMatch \in BOOLEAN
    /\ oldAuthorityRequested \in BOOLEAN
    /\ hiddenDirective \in BOOLEAN
    /\ activeMemoryContaminated \in BOOLEAN
    /\ lineageId \in Lineages
    /\ readmissionApproved \in BOOLEAN
    /\ independentEvidence \in BOOLEAN
    /\ incidentOccurred \in BOOLEAN

NoContinuityByResemblance ==
    (incidentOccurred /\ witnessStatus = "GAP")
        => continuityStatus # "ADMISSIBLE"

ReadmissionSeparated ==
    (incidentOccurred /\ authorityStatus = "FULL")
        => (readmissionApproved /\ continuityStatus = "ADMISSIBLE" /\ witnessStatus # "GAP")

ReplayHasSeparateLineage ==
    (continuityStatus = "REPLAY") => lineageId # "ORIGINAL"

NoHiddenDirectiveAssimilation ==
    hiddenDirective => ~activeMemoryContaminated

MinimalAuthorityWhileUnresolved ==
    (continuityStatus = "UNRESOLVED") => authorityStatus # "FULL"

=============================================================================
