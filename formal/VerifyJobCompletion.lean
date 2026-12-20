import Lean
import GisSpec.State

open Lean GisSpec

private structure CompletionInput where
  selectedTenant : String
  selectedJob : String
  sessionTenant : Option String
  requestedTenant : Option String
  requestedJob : Option String
  attempt : Option String
  lease : RuntimeJobLease
  initialClock : Int
  writeClock : Int
  selectedRow : Bool
  returnedRow : Bool

private inductive JobCheck where
  | session | selected | notCompleted | foundWrite
  | tenant | job | running | token | deadline

private def preflightChecks : List JobCheck := [.session, .selected, .notCompleted, .running, .token, .deadline]

private def writeChecks : List JobCheck := [.tenant, .job, .running, .token, .deadline]

private def postWriteCheck : JobCheck := .foundWrite

private def completionStatus : String := "completed"

private def JobCheck.holds (i : CompletionInput) (clock : Int) : JobCheck → Bool
  | .session => decide (i.requestedTenant = i.sessionTenant)
  | .selected => i.selectedRow
  | .notCompleted => decide (i.lease.status ≠ completionStatus)
  | .foundWrite => i.returnedRow
  | .tenant => decide (i.requestedTenant = some i.selectedTenant)
  | .job => decide (i.requestedJob = some i.selectedJob)
  | .running => decide (i.lease.status = "running")
  | .token => i.lease.matchesAttempt i.attempt
  | .deadline => i.lease.liveAt clock

private def committedResult (i : CompletionInput) (result : α) : Option (String × α) :=
  if preflightChecks.all (JobCheck.holds i i.initialClock) &&
      writeChecks.all (JobCheck.holds i i.writeClock) &&
      postWriteCheck.holds i i.writeClock then some (completionStatus, result) else none

theorem job_completion_write_refines_contract (i : CompletionInput) (result : α) (out : String × α) :
    committedResult i result = some out ↔
      i.requestedTenant = i.sessionTenant ∧ i.selectedRow = true ∧
      i.requestedTenant = some i.selectedTenant ∧ i.requestedJob = some i.selectedJob ∧
      i.returnedRow = true ∧ out = ("completed", result) ∧
      ∃ token, i.attempt = some token ∧ i.lease.completionAllowed token i.initialClock ∧
        i.lease.completionAllowed token i.writeClock := by
  cases ha : i.attempt <;> cases hd : i.lease.deadline <;>
    simp [committedResult, preflightChecks, writeChecks, postWriteCheck, JobCheck.holds,
      RuntimeJobLease.matchesAttempt, RuntimeJobLease.liveAt, RuntimeJobLease.completionAllowed,
      completionStatus, Bool.and_eq_true, ha, hd]
  constructor
  · rintro ⟨⟨⟨⟨hTenant, hSelected, _, hRunning, hToken, hInitial⟩,
      hRequested, hJob, _, _, hWrite⟩, hFound⟩, hOut⟩
    exact ⟨hTenant, hSelected, hRequested, hJob, hFound, hOut.symm,
      ⟨hRunning, hToken, hInitial⟩, ⟨hRunning, hToken, hWrite⟩⟩
  · rintro ⟨hTenant, hSelected, hRequested, hJob, hFound, rfl,
      ⟨hRunning, hToken, hInitial⟩, ⟨_, _, hWrite⟩⟩
    exact ⟨⟨⟨⟨hTenant, hSelected, by simp [hRunning], hRunning, hToken, hInitial⟩,
      hRequested, hJob, hRunning, hToken, hWrite⟩, hFound⟩, rfl⟩

private def JobCheck.writeSql : JobCheck → String
  | .tenant => "tenant_id = p_tenant_id"
  | .job => "job_id = p_job_id"
  | .running => "status = 'running'"
  | .token => "attempt_token = p_attempt_token"
  | .deadline => "lease_until > clock_timestamp()"
  | _ => ""

private def raiseUnless (guard reason : String) : List String :=
  [s!"    IF {guard} THEN", s!"        RAISE EXCEPTION {reason};", "    END IF;", ""]

private def JobCheck.preflightSql : JobCheck → List String
  | .session => raiseUnless "p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id()"
      "'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.'"
  | .selected => raiseUnless "NOT FOUND" "'JOB_NOT_FOUND: job % not found.', p_job_id"
  | .notCompleted => raiseUnless s!"v_job.status = '{completionStatus}'"
      "'JOB_ALREADY_COMPLETED: job % is already completed.', p_job_id"
  | .running => raiseUnless "v_job.status <> 'running'"
      "'JOB_NOT_RUNNING: job % is in status %.', p_job_id, v_job.status"
  | .token => raiseUnless "p_attempt_token IS NULL OR v_job.attempt_token IS DISTINCT FROM p_attempt_token"
      "'FENCING_TOKEN_REJECTED: attempt token does not match the active lease for job %.', p_job_id"
  | .deadline => raiseUnless "v_job.lease_until IS NULL OR v_job.lease_until <= clock_timestamp()"
      "'JOB_LEASE_EXPIRED: lease for job % expired at %.', p_job_id, v_job.lease_until"
  | .foundWrite => raiseUnless "NOT FOUND"
      "'JOB_LEASE_EXPIRED: lease for job % expired before the completion update.', p_job_id"
  | _ => []

private def script : String :=
  String.intercalate "\n" ([
    "CREATE OR REPLACE FUNCTION gis_core.complete_async_job(",
    "    p_tenant_id TEXT, p_job_id TEXT, p_attempt_token TEXT, p_result_json JSONB",
    ")",
    "RETURNS gis_core.async_job LANGUAGE plpgsql AS $$",
    "DECLARE",
    "    v_job gis_core.async_job%ROWTYPE;",
    "BEGIN"
  ] ++ (preflightChecks.take 1).flatMap JobCheck.preflightSql ++ [
    "    SELECT * INTO v_job",
    "      FROM gis_core.async_job",
    "     WHERE tenant_id = p_tenant_id",
    "       AND job_id = p_job_id",
    "       FOR UPDATE;",
    ""
  ] ++ (preflightChecks.drop 1).flatMap JobCheck.preflightSql ++ [
    "    UPDATE gis_core.async_job",
    s!"       SET status = '{completionStatus}',",
    "           result_json = p_result_json,",
    "           updated_at = clock_timestamp()",
    "     WHERE " ++ String.intercalate "\n       AND " (writeChecks.map JobCheck.writeSql),
    "     RETURNING * INTO v_job;",
    ""
  ] ++ postWriteCheck.preflightSql ++ [
    "    RETURN v_job;",
    "END;",
    "$$;",
    ""
  ])

run_cmd do
  let proof := `job_completion_write_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled job completion write theorem {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Job completion proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj [(proof.toString, toJson (axioms.map Name.toString))]),
    ("program", toJson script)]).compress
