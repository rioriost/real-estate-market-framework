import Lean
import GisSpec.State

open Lean GisSpec

private inductive KeyColumn
  | tenant | idempotencyKey

private def keyColumns : List KeyColumn := [.tenant, .idempotencyKey]

private def KeyColumn.value (tenant key : String) : KeyColumn → String
  | .tenant => tenant
  | .idempotencyKey => key

private inductive RequestColumn
  | payload | kind

private def conflictColumns : List RequestColumn := [.payload, .kind]

private def RequestColumn.read (row : JobRequestIdentity) : RequestColumn → Option String
  | .payload => row.payload
  | .kind => row.kind

private def enqueue (existing : Option JobRequestIdentity) (requested : JobRequestIdentity) : JobEnqueueOutcome :=
  match existing with
  | none => .insert
  | some stored =>
    if conflictColumns.any (fun col => decide (col.read stored ≠ col.read requested)) then .conflict else .replay

theorem job_idempotency_sql_refines_contract (tenant key : String)
    (existing : Option JobRequestIdentity) (requested : JobRequestIdentity) :
    keyColumns.map (KeyColumn.value tenant key) = [tenant, key] ∧
    enqueue existing requested = match existing with
      | none => .insert
      | some stored => if stored = requested then .replay else .conflict := by
  refine ⟨rfl, ?_⟩
  cases existing with
  | none => rfl
  | some stored =>
    cases stored; cases requested
    rename_i a b c d
    by_cases hk : a = c <;> by_cases hp : b = d <;>
      simp [enqueue, conflictColumns, RequestColumn.read, hk, hp]

private def KeyColumn.sql : KeyColumn → String
  | .tenant => "tenant_id"
  | .idempotencyKey => "idempotency_key"

private def RequestColumn.sql : RequestColumn → String
  | .payload => "payload_json"
  | .kind => "job_kind"

private def script : String :=
  let keyNames := keyColumns.map KeyColumn.sql
  let lookup := String.intercalate " AND " (keyNames.map (fun col => s!"{col} = p_{col}"))
  let mismatch := String.intercalate " OR " (conflictColumns.map (fun col => s!"v_job.{col.sql} IS DISTINCT FROM p_{col.sql}"))
  String.intercalate "\n" [
    "CREATE OR REPLACE FUNCTION gis_core.enqueue_async_job(",
    "    p_tenant_id TEXT, p_job_id TEXT, p_idempotency_key TEXT, p_job_kind TEXT,",
    "    p_payload_json JSONB, p_payload_hash TEXT",
    ")",
    "RETURNS gis_core.async_job LANGUAGE plpgsql AS $$",
    "DECLARE",
    "    v_job gis_core.async_job%ROWTYPE;",
    "BEGIN",
    "    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN",
    "        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';",
    "    END IF;",
    "    INSERT INTO gis_core.async_job (",
    "        tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash, status, attempt_number",
    "    ) VALUES (",
    "        p_tenant_id, p_job_id, p_idempotency_key, p_job_kind, p_payload_json, p_payload_hash, 'queued', 0",
    s!"    ) ON CONFLICT ({String.intercalate ", " keyNames}) DO NOTHING",
    "    RETURNING * INTO v_job;",
    "    IF NOT FOUND THEN",
    "        SELECT * INTO STRICT v_job FROM gis_core.async_job",
    s!"         WHERE {lookup};",
    s!"        IF {mismatch} THEN",
    "            RAISE EXCEPTION 'IDEMPOTENCY_PAYLOAD_MISMATCH: key already exists for a different request';",
    "        END IF;",
    "    END IF;",
    "    RETURN v_job;",
    "END;",
    "$$;",
    ""
  ]

run_cmd do
  let proof := `job_idempotency_sql_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled job idempotency theorem {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Job idempotency proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj [(proof.toString, toJson (axioms.map Name.toString))]),
    ("program", toJson script)]).compress
