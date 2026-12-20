import Lean

open Lean

namespace AccessReview

private structure Review where
  tenant : String
  runId : String
  claimedCreator : String
  reviewer : String

private structure Run where
  tenant : String
  id : String
  creator : String
  status : String
  release : String

private structure Release where
  id : String
  frozen : Bool

private inductive Guard where
  | insert | tenant | runFound | notFinal | frozen | actualCreator | notSelf | updated

private def beginGuards : List Guard := [.insert, .tenant]
private def runGuards : List Guard := [.runFound, .notFinal]
private def decisionGuards : List Guard := [.frozen, .actualCreator, .notSelf]
private def afterGuards : List Guard := [.updated]

private def runKeyMatches (review : Review) (run : Run) : Bool :=
  run.tenant == review.tenant && run.id == review.runId

private def frozenRelease (releases : List Release) (run : Run) : Bool :=
  (releases.find? fun r => r.id == run.release).any Release.frozen

private def finalStatuses : List String := ["approved", "rejected"]

private def passes (session : Option String) (operation : String) (review : Review)
    (run : Option Run) (releases : List Release) (updated : Bool) : Guard → Bool
  | .insert => operation == "INSERT"
  | .tenant => session == some review.tenant
  | .runFound => run.isSome
  | .notFinal => run.any fun r => !finalStatuses.contains r.status
  | .frozen => run.any (frozenRelease releases)
  | .actualCreator => run.any fun r => review.claimedCreator == r.creator
  | .notSelf => run.any fun r => review.reviewer != r.creator
  | .updated => updated

private def triggerAccepts (afterInsert : Bool) (session : Option String) (operation : String)
    (review : Review) (runs : List Run) (releases : List Release) (updated : Bool) : Bool :=
  let checked := passes session operation review (runs.find? (runKeyMatches review)) releases updated
  beginGuards.all checked &&
    if afterInsert then afterGuards.all checked
    else (runGuards ++ decisionGuards).all checked

private def present (setting : Option String) : Option String :=
  if setting == some "" then none else setting

private def licensedRole := "LICENSED_APPRAISER"
private def defaultRole := "VIEWER"

private def principalAccepts (actor role : Option String) (review : Review) : Bool :=
  (present role).getD defaultRole == licensedRole && present actor == some review.reviewer

-- PostgreSQL supplies trigger scheduling, the locked reads and atomic rollback.
-- The schema makes both reviewer and creator non-null in any stored review.
-- A failed entitlement check, constraint, conflict, or outbox write
-- can only veto the INSERT; none can skip its BEFORE trigger.
private def reviewCommits (session actor role : Option String) (review : Review)
    (runs : List Run) (releases : List Release) (otherChecks inserted updated : Bool) : Bool :=
  principalAccepts actor role review && triggerAccepts false session "INSERT" review runs releases updated && otherChecks &&
    inserted && triggerAccepts true session "INSERT" review runs releases updated

theorem access_review_refines_contract (session actor role : Option String) (review : Review)
    (runs : List Run) (releases : List Release) (otherChecks inserted updated : Bool)
    (commits : reviewCommits session actor role review runs releases otherChecks inserted updated = true) :
    session = some review.tenant ∧ present role = some licensedRole ∧
    ∃ reviewer : String, present actor = some reviewer ∧ reviewer = review.reviewer ∧
    ∃ run ∈ runs, ∃ release ∈ releases,
      run.tenant = review.tenant ∧ run.id = review.runId ∧
      release.id = run.release ∧ release.frozen = true ∧
      review.claimedCreator = run.creator ∧ reviewer ≠ run.creator := by
  simp only [reviewCommits, Bool.and_eq_true] at commits
  rcases commits with ⟨⟨⟨⟨principal, before⟩, _⟩, _⟩, _⟩
  simp only [principalAccepts, Bool.and_eq_true, beq_iff_eq] at principal
  obtain ⟨roleMatches, actorMatches⟩ := principal
  have roleIsLicensed : present role = some licensedRole := by
    cases h : present role with
    | none => simp [h, defaultRole, licensedRole] at roleMatches
    | some r => simpa [h] using roleMatches
  cases hr : runs.find? (runKeyMatches review) with
  | none =>
    simp [triggerAccepts, beginGuards, runGuards, decisionGuards, passes, hr] at before
  | some run =>
    have runMem := List.mem_of_find?_eq_some hr
    have runKey := List.find?_some hr
    simp only [runKeyMatches, Bool.and_eq_true, beq_iff_eq] at runKey
    simp [triggerAccepts, beginGuards, runGuards, decisionGuards, passes, hr,
      Bool.and_eq_true] at before
    rcases before with ⟨tenant, _, frozen, creator, reviewer⟩
    cases hf : releases.find? (fun r => r.id == run.release) with
    | none => simp [frozenRelease, hf] at frozen
    | some release =>
      have releaseMem := List.mem_of_find?_eq_some hf
      have releaseKey := List.find?_some hf
      simp [frozenRelease, hf] at frozen
      exact ⟨tenant, roleIsLicensed, review.reviewer, actorMatches, rfl, run, runMem, release, releaseMem, runKey.1, runKey.2,
        beq_iff_eq.mp releaseKey, frozen, creator, reviewer⟩

private def lines (rows : List String) : String := String.intercalate "\n" rows ++ "\n"

private def currentTenant := "gis_core.current_tenant_id()"
private def guardFunction := "gis_core.enforce_review_integrity()"

private def Guard.sql (indent : String) (g : Guard) : String :=
  let (when, failure) := match g with
    | .insert =>
      ("TG_OP <> 'INSERT'", "EXCEPTION 'IMMUTABLE_REVIEW_VIOLATION: Review record % cannot be modified or deleted.', OLD.review_id")
    | .tenant =>
      (s!"NEW.tenant_id IS DISTINCT FROM {currentTenant}", "insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH'")
    | .runFound =>
      ("NOT FOUND", "EXCEPTION 'RUN_NOT_FOUND: analysis_run % does not exist for tenant %.', NEW.run_id, NEW.tenant_id")
    | .notFinal =>
      let states := String.intercalate ", " (finalStatuses.map fun state => "'" ++ state ++ "'")
      (s!"v_run_status IN ({states})", "EXCEPTION 'RUN_ALREADY_REVIEWED: analysis_run % is already %.', NEW.run_id, v_run_status")
    | .frozen =>
      ("v_is_frozen IS DISTINCT FROM TRUE", "EXCEPTION 'UNFROZEN_RELEASE_REVIEW_FORBIDDEN: dataset_release % is not frozen.', v_release_id")
    | .actualCreator =>
      ("NEW.created_by <> v_run_creator", "EXCEPTION 'REVIEW_CREATOR_MISMATCH: review created_by (%) does not match run created_by (%).', NEW.created_by, v_run_creator")
    | .notSelf =>
      ("NEW.reviewer_id = v_run_creator", "EXCEPTION 'SOD_SELF_APPROVAL_FORBIDDEN: reviewer_id (%) cannot equal run creator (%).', NEW.reviewer_id, v_run_creator")
    | .updated => ("NOT FOUND", "EXCEPTION 'RUN_NOT_FOUND: %', NEW.run_id")
  lines [s!"{indent}IF {when} THEN", s!"{indent}    RAISE {failure};", s!"{indent}END IF;"]

private def reviewKeySql (qualifier : String) :=
  s!"{qualifier}tenant_id = NEW.tenant_id AND {qualifier}run_id = NEW.run_id"

private def triggerFunction : String :=
  lines [
    s!"CREATE OR REPLACE FUNCTION {guardFunction}",
    "RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$",
    "DECLARE",
    "    v_run_creator TEXT;",
    "    v_run_status TEXT;",
    "    v_release_id TEXT;",
    "    v_is_frozen BOOLEAN;",
    "BEGIN"] ++ String.join (beginGuards.map (Guard.sql "    ")) ++
  lines [
    "",
    "    -- In particular, a row skipped by ON CONFLICT DO NOTHING must not finalize a run.",
    "    IF TG_WHEN = 'AFTER' THEN",
    "        UPDATE gis_core.analysis_run",
    "           SET status = NEW.decision",
    s!"         WHERE {reviewKeySql ""};"] ++ String.join (afterGuards.map (Guard.sql "        ")) ++
  lines [
    "        RETURN NEW;",
    "    END IF;",
    "",
    "    SELECT r.created_by, r.status, r.release_id",
    "      INTO v_run_creator, v_run_status, v_release_id",
    "      FROM gis_core.analysis_run r",
    s!"     WHERE {reviewKeySql "r."}",
    "     FOR UPDATE;",
    ""] ++ String.join (runGuards.map (Guard.sql "    ")) ++
  lines [
    "",
    "    SELECT is_frozen INTO v_is_frozen FROM gis_core.dataset_release WHERE release_id = v_release_id;"] ++
    String.join (decisionGuards.map (Guard.sql "    ")) ++
  lines ["    RETURN NEW;", "END;", "$$;"]

private def reviewDDL :=
  lines [
    "DO $$",
    "BEGIN",
    "    -- The DDL locks both tables while FK validation must see every tenant, even for a non-BYPASSRLS owner.",
    "    ALTER TABLE gis_core.run_review NO FORCE ROW LEVEL SECURITY;",
    "    ALTER TABLE gis_core.analysis_run NO FORCE ROW LEVEL SECURITY;",
    "",
    "    ALTER TABLE gis_core.run_review ADD CONSTRAINT run_review_outcome_key UNIQUE (tenant_id, run_id, decision);",
    "    ALTER TABLE gis_core.analysis_run",
    "        ADD COLUMN review_outcome TEXT GENERATED ALWAYS AS (",
    "            CASE WHEN status IN ('approved', 'rejected') THEN status END",
    "        ) STORED,",
    "        ADD CONSTRAINT analysis_run_requires_review",
    "            FOREIGN KEY (tenant_id, run_id, review_outcome) REFERENCES gis_core.run_review (tenant_id, run_id, decision);",
    "",
    "    ALTER TABLE gis_core.analysis_run FORCE ROW LEVEL SECURITY;",
    "    ALTER TABLE gis_core.run_review FORCE ROW LEVEL SECURITY;",
    "END;",
    "$$;",
    "",
    "REVOKE UPDATE, DELETE, TRUNCATE ON gis_core.analysis_run, gis_core.run_review",
    "FROM PUBLIC, gis_app_role, gis_platform_admin_role;",
    ""] ++ triggerFunction ++ lines [
    "",
    s!"REVOKE ALL ON FUNCTION {guardFunction} FROM PUBLIC, gis_app_role, gis_platform_admin_role;",
    "",
    "CREATE TRIGGER trg_finalize_reviewed_run AFTER INSERT ON gis_core.run_review",
    s!"FOR EACH ROW EXECUTE FUNCTION {guardFunction};"]

private def inheritedBeforeTrigger := lines [
  "CREATE TRIGGER trg_run_review_integrity",
  "BEFORE INSERT OR UPDATE OR DELETE ON gis_core.run_review",
  s!"FOR EACH ROW EXECUTE FUNCTION {guardFunction};"]

private def actorAccessors := lines [
  "CREATE OR REPLACE FUNCTION gis_core.current_actor_id()",
  "RETURNS TEXT LANGUAGE sql STABLE AS $$",
  "    SELECT NULLIF(current_setting('app.current_actor_id', true), '');",
  "$$;",
  "CREATE OR REPLACE FUNCTION gis_core.current_actor_role()",
  "RETURNS TEXT LANGUAGE sql STABLE AS $$",
  s!"    SELECT COALESCE(NULLIF(current_setting('app.current_actor_role', true), ''), '{defaultRole}');",
  "$$;"]

private def principalDDL := lines [
  "    CREATE OR REPLACE FUNCTION gis_core.require_review_principal()",
  "    RETURNS TRIGGER LANGUAGE plpgsql AS $$",
  "    BEGIN",
  s!"        IF gis_core.current_actor_role() <> '{licensedRole}'",
  "           OR NEW.reviewer_id IS DISTINCT FROM gis_core.current_actor_id() THEN",
  "            RAISE EXCEPTION 'REVIEW_ROLE_FORBIDDEN: review requires the authenticated licensed appraiser';",
  "        END IF;",
  "        RETURN NEW;",
  "    END;",
  "    $$;",
  "    CREATE TRIGGER trg_review_actor",
  "    BEFORE INSERT ON gis_core.run_review",
  "    FOR EACH ROW EXECUTE FUNCTION gis_core.require_review_principal();"]

private def program :=
  "-- 005:beforeReview\n" ++ inheritedBeforeTrigger ++ "-- 005:actorContext\n" ++ actorAccessors ++
    "-- 006:reviewActor\n" ++ principalDDL ++ "-- 012:effectiveReview\n" ++ reviewDDL

run_cmd do
  let proof := `AccessReview.access_review_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled review proof {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Review proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj [(proof.getString!, toJson (axioms.map Name.toString))]),
    ("program", toJson program)]).compress

end AccessReview
