import Lean

open Lean

private inductive Wire where
  | text | strings (values : List String)
  | boolean | bool (value : Bool)
  deriving DecidableEq

private inductive Value where
  | text (value : String)
  | bool (value : Bool)
  | other

private def Wire.accepts : Wire → Value → Prop
  | .text, .text _ | .boolean, .bool _ => True
  | .strings codes, .text code => code ∈ codes
  | .bool a, .bool b => a = b
  | _, _ => False

private def wireRefines (r s : Wire) : Bool :=
  decide (r = s) || match r, s with
  | .strings _, .text | .bool _, .boolean => true
  | .strings xs, .strings ys => xs.all ys.contains
  | _, _ => false

private theorem wireSound (r s : Wire) (val : Value)
    (h : wireRefines r s = true) (hv : r.accepts val) : s.accepts val := by
  by_cases e : r = s
  · simpa [e] using hv
  simp [wireRefines, e] at h
  cases r <;> cases s <;> simp_all
  all_goals cases val <;> simp_all [Wire.accepts]

private abbrev Fields := List (String × Wire)
private abbrev Payload := List (String × Value)

private structure Schema where
  required : List String
  fields : Fields
  openFields : Bool

private structure Reply where
  operation : String
  status : Nat
  fields : Fields

private structure Contract where
  operation : String
  status : Nat
  schema : Schema

private def Reply.matches (r : Reply) (s : Contract) : Bool :=
  (r.operation == s.operation) && (r.status == s.status)

private def Reply.realizes (r : Reply) (payload : Payload) : Prop :=
  payload.map Prod.fst = r.fields.map Prod.fst ∧
  ∀ pair ∈ payload, ∃ wire, (pair.1, wire) ∈ r.fields ∧ wire.accepts pair.2

private def Schema.accepts (schema : Schema) (payload : Payload) : Prop :=
  (∀ key ∈ schema.required, key ∈ payload.map Prod.fst) ∧
  ∀ pair ∈ payload,
    match schema.fields.lookup pair.1 with
    | some expected => expected.accepts pair.2
    | none => schema.openFields = true

private def Reply.refines (r : Reply) (schema : Schema) : Bool :=
  schema.required.all (fun name => (r.fields.map Prod.fst).contains name) &&
  r.fields.all (fun (name, wire) =>
    match schema.fields.lookup name with
    | some expected => wireRefines wire expected
    | none => schema.openFields)

private theorem responseSound (r : Reply) (schema : Schema) (payload : Payload)
    (checked : r.refines schema = true) (typed : r.realizes payload) : schema.accepts payload := by
  simp only [Reply.refines, Bool.and_eq_true] at checked
  constructor
  · intro key required
    rw [typed.1]
    simpa using List.all_eq_true.mp checked.1 key required
  · intro pair inPayload
    obtain ⟨wire, field, hv⟩ := typed.2 pair inPayload
    have h := List.all_eq_true.mp checked.2 (pair.1, wire) field
    dsimp only at h
    cases named : schema.fields.lookup pair.1 with
    | none => simpa [named] using h
    | some expected =>
      simp only [named] at h ⊢
      exact wireSound _ _ _ h hv

private structure Normalizer where
  branches : List (List String × Reply)
  fallback : Reply

private def Normalizer.select (n : Normalizer) (message : String) : Reply :=
  (((n.branches.find? (fun entry => entry.1.contains message)).map Prod.snd).getD n.fallback)

private def Normalizer.outputs (n : Normalizer) : List Reply :=
  n.fallback :: n.branches.map Prod.snd

private theorem selectedOutput (n : Normalizer) (message : String) :
    n.select message ∈ n.outputs := by
  unfold Normalizer.select Normalizer.outputs
  cases h : n.branches.find? (fun entry => entry.1.contains message) with
  | none => simp
  | some entry =>
    change entry.2 ∈ n.fallback :: n.branches.map Prod.snd
    exact List.mem_cons.mpr (Or.inr (List.mem_map.mpr ⟨entry, List.mem_of_find?_eq_some h, rfl⟩))

private def Reply.codeIs (r : Reply) (message : String) : Bool :=
  match r.fields.lookup "error" with
  | some (.strings codes) => codes.contains message
  | _ => false

private structure BusinessError where
  handler : Normalizer
  message : String
  status : Nat

private def BusinessError.preserved (event : BusinessError) : Bool :=
  let r := event.handler.select event.message
  (r.status == event.status) && r.codeIs event.message

-- API_ERROR_DECLARATIONS

private def validReply (r : Reply) : Bool :=
  match contracts.find? r.matches with
  | some spec => r.refines spec.schema
  | none => false

private theorem validReplySound (r : Reply) (payload : Payload) (h : validReply r = true)
    (realized : r.realizes payload) :
    ∃ spec ∈ contracts, spec.operation = r.operation ∧ spec.status = r.status ∧ spec.schema.accepts payload := by
  unfold validReply at h
  cases found : contracts.find? r.matches with
  | none => simp [found] at h
  | some spec =>
    simp only [found] at h
    have same := List.find?_some found
    simp only [Reply.matches, Bool.and_eq_true, beq_iff_eq] at same
    exact ⟨spec, List.mem_of_find?_eq_some found, same.1.symm, same.2.symm,
      responseSound _ _ _ h realized⟩

set_option maxRecDepth 4096
set_option maxHeartbeats 1500000

theorem api_error_responses_refine_contract :
    (∀ r ∈ fixedReplies, ∀ payload, r.realizes payload →
      ∃ spec ∈ contracts, spec.operation = r.operation ∧ spec.status = r.status ∧ spec.schema.accepts payload) ∧
    (∀ spec ∈ contracts, ∃ r ∈ fixedReplies ++ normalizers.flatMap Normalizer.outputs, r.matches spec = true) := by
  have checked : fixedReplies.all validReply = true := by decide
  have declared : contracts.all (fun spec =>
    (fixedReplies ++ normalizers.flatMap Normalizer.outputs).any (fun r => r.matches spec)) = true := by decide
  exact ⟨fun r hr payload hp => validReplySound r payload (List.all_eq_true.mp checked _ hr) hp,
    fun spec hs => List.any_eq_true.mp (List.all_eq_true.mp declared _ hs)⟩

theorem api_dynamic_error_responses_refine_contract :
    (∀ n ∈ normalizers, ∀ raw payload, (n.select raw).realizes payload →
      ∃ spec ∈ contracts, spec.operation = (n.select raw).operation ∧
        spec.status = (n.select raw).status ∧ spec.schema.accepts payload) ∧
    (∀ event ∈ businessErrors,
      (event.handler.select event.message).status = event.status ∧
      (event.handler.select event.message).codeIs event.message = true) := by
  have checked : normalizers.all (fun n => n.outputs.all validReply) = true := by decide
  have preserved : businessErrors.all BusinessError.preserved = true := by decide
  refine ⟨?_, ?_⟩
  · intro n hn raw p hp
    exact validReplySound _ _ (List.all_eq_true.mp (List.all_eq_true.mp checked _ hn) _ (selectedOutput n raw)) hp
  · intro event he
    simpa [BusinessError.preserved] using List.all_eq_true.mp preserved _ he

theorem api_outer_error_mapping_refines_contract :
    (∀ r ∈ outerReplies, r.status = 503 ∧ r.codeIs "DATABASE_UNAVAILABLE" = true) ∧
    (∀ r ∈ outerReplies, ∀ payload, r.realizes payload →
      ∃ spec ∈ contracts, spec.operation = r.operation ∧ spec.status = r.status ∧ spec.schema.accepts payload) := by
  have checked : outerReplies.all validReply = true := by decide
  have mapped : outerReplies.all (fun r => (r.status == 503) && r.codeIs "DATABASE_UNAVAILABLE") = true := by decide
  exact ⟨fun r hr => by simpa using List.all_eq_true.mp mapped _ hr,
    fun r hr payload hp => validReplySound r payload (List.all_eq_true.mp checked _ hr) hp⟩

run_cmd do
  let proofs := [`api_error_responses_refine_contract, `api_dynamic_error_responses_refine_contract,
    `api_outer_error_mapping_refines_contract]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled API error theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "API error proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
