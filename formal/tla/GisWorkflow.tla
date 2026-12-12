--------------------------- MODULE GisWorkflow ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Tenants,
    Actors,
    Releases,
    Jobs,
    Workers,
    MaxFenceToken

VARIABLES
    releaseState,      \* [Releases -> {"STAGED", "VALIDATED", "PUBLISHED", "SUPERSEDED", "REJECTED", "ROLLED_BACK"}]
    releaseTenant,     \* [Releases -> Tenants]
    jobState,          \* [Jobs -> {"QUEUED", "RUNNING", "SUCCEEDED", "DEAD_LETTER"}]
    jobFenceToken,     \* [Jobs -> 0..MaxFenceToken]
    jobOwner,          \* [Jobs -> Workers \cup {"NONE"}]
    workerToken,       \* [Workers -> 0..MaxFenceToken]
    committedByToken,  \* [Jobs -> 0..MaxFenceToken]
    reviewStatus,      \* {"PENDING_REVIEW", "APPROVED", "REJECTED"}
    reviewRequester,   \* Actors
    reviewReviewer     \* Actors \cup {"NONE"}

vars == <<
    releaseState, releaseTenant,
    jobState, jobFenceToken, jobOwner, workerToken, committedByToken,
    reviewStatus, reviewRequester, reviewReviewer
>>

Init ==
    /\ releaseState = [r \in Releases |-> "STAGED"]
    /\ releaseTenant \in [Releases -> Tenants]
    /\ jobState = [j \in Jobs |-> "QUEUED"]
    /\ jobFenceToken = [j \in Jobs |-> 0]
    /\ jobOwner = [j \in Jobs |-> "NONE"]
    /\ workerToken = [w \in Workers |-> 0]
    /\ committedByToken = [j \in Jobs |-> 0]
    /\ reviewStatus = "PENDING_REVIEW"
    /\ reviewRequester \in Actors
    /\ reviewReviewer = "NONE"

\* --- Dataset Staging & Atomic Switch Transitions ---

ValidateRelease(r) ==
    /\ releaseState[r] = "STAGED"
    /\ releaseState' = [releaseState EXCEPT ![r] = "VALIDATED"]
    /\ UNCHANGED <<releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

RejectRelease(r) ==
    /\ releaseState[r] = "STAGED"
    /\ releaseState' = [releaseState EXCEPT ![r] = "REJECTED"]
    /\ UNCHANGED <<releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

PublishRelease(r) ==
    /\ releaseState[r] = "VALIDATED"
    /\ releaseState' = [x \in Releases |->
        IF x = r THEN "PUBLISHED"
        ELSE IF releaseTenant[x] = releaseTenant[r] /\ releaseState[x] = "PUBLISHED"
             THEN "SUPERSEDED"
             ELSE releaseState[x]]
    /\ UNCHANGED <<releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

RollbackRelease(rCurr, rPrev) ==
    /\ rCurr # rPrev
    /\ releaseTenant[rCurr] = releaseTenant[rPrev]
    /\ releaseState[rCurr] = "PUBLISHED"
    /\ releaseState[rPrev] = "SUPERSEDED"
    /\ releaseState' = [releaseState EXCEPT ![rCurr] = "ROLLED_BACK", ![rPrev] = "PUBLISHED"]
    /\ UNCHANGED <<releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

\* --- Lease-Fenced Job Queue Transitions ---

ClaimJob(j, w) ==
    /\ jobState[j] \in {"QUEUED", "RUNNING"}
    /\ jobFenceToken[j] < MaxFenceToken
    /\ LET nextToken == jobFenceToken[j] + 1 IN
       /\ jobState' = [jobState EXCEPT ![j] = "RUNNING"]
       /\ jobFenceToken' = [jobFenceToken EXCEPT ![j] = nextToken]
       /\ jobOwner' = [jobOwner EXCEPT ![j] = w]
       /\ workerToken' = [workerToken EXCEPT ![w] = nextToken]
    /\ UNCHANGED <<releaseState, releaseTenant, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

CompleteJobFenced(j, w) ==
    /\ jobState[j] = "RUNNING"
    /\ jobOwner[j] = w
    /\ workerToken[w] = jobFenceToken[j]
    /\ workerToken[w] > 0
    /\ jobState' = [jobState EXCEPT ![j] = "SUCCEEDED"]
    /\ committedByToken' = [committedByToken EXCEPT ![j] = workerToken[w]]
    /\ UNCHANGED <<releaseState, releaseTenant, jobFenceToken, jobOwner, workerToken, reviewStatus, reviewRequester, reviewReviewer>>

DeadLetterJob(j, w) ==
    /\ jobState[j] = "RUNNING"
    /\ jobOwner[j] = w
    /\ workerToken[w] = jobFenceToken[j]
    /\ jobState' = [jobState EXCEPT ![j] = "DEAD_LETTER"]
    /\ UNCHANGED <<releaseState, releaseTenant, jobFenceToken, jobOwner, workerToken, committedByToken, reviewStatus, reviewRequester, reviewReviewer>>

\* --- Human-in-the-Loop SoD Review Transitions ---

ApproveReview(actor) ==
    /\ reviewStatus = "PENDING_REVIEW"
    /\ actor \in Actors
    /\ actor # reviewRequester
    /\ reviewStatus' = "APPROVED"
    /\ reviewReviewer' = actor
    /\ UNCHANGED <<releaseState, releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewRequester>>

RejectReview(actor) ==
    /\ reviewStatus = "PENDING_REVIEW"
    /\ actor \in Actors
    /\ actor # reviewRequester
    /\ reviewStatus' = "REJECTED"
    /\ reviewReviewer' = actor
    /\ UNCHANGED <<releaseState, releaseTenant, jobState, jobFenceToken, jobOwner, workerToken, committedByToken, reviewRequester>>

Next ==
    \/ \E r \in Releases : ValidateRelease(r) \/ RejectRelease(r) \/ PublishRelease(r)
    \/ \E r1, r2 \in Releases : RollbackRelease(r1, r2)
    \/ \E j \in Jobs, w \in Workers : ClaimJob(j, w) \/ CompleteJobFenced(j, w) \/ DeadLetterJob(j, w)
    \/ \E a \in Actors : ApproveReview(a) \/ RejectReview(a)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Invariant 1: At most one PUBLISHED release per tenant at any point in time
SingleActiveReleasePerTenant ==
    \A r1, r2 \in Releases :
        (releaseState[r1] = "PUBLISHED" /\ releaseState[r2] = "PUBLISHED" /\ releaseTenant[r1] = releaseTenant[r2])
        => r1 = r2

\* Invariant 2: A SUCCEEDED job must have been committed by the latest fence token (no zombie worker overwrites)
FencingTokenSafety ==
    \A j \in Jobs :
        jobState[j] = "SUCCEEDED" => (committedByToken[j] = jobFenceToken[j] /\ committedByToken[j] > 0)

\* Invariant 3: Separation of Duties (SoD) — Reviewer can never equal Requester
SoDNoSelfApproval ==
    reviewStatus \in {"APPROVED", "REJECTED"} => (reviewReviewer # "NONE" /\ reviewReviewer # reviewRequester)

=============================================================================
