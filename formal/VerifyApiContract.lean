import Lean

open Lean

private inductive Segment where
  | literal (value : String)
  | parameter
  | suffix (value : String)
  deriving DecidableEq

private structure Route where
  method : String
  segments : List Segment
  operation : String
  deriving DecidableEq

private inductive ProxyRoute where
  | exact (segments : List String)
  | prefix (segments : List String)

private def segmentMatches (p : Segment) (s : String) : Bool :=
  match p with
  | .literal t => s == t
  | .parameter => true
  | .suffix t => s.endsWith t

private def pathMatches : List Segment → List String → Bool
  | [], [] => true
  | p :: ps, s :: ss => segmentMatches p s && pathMatches ps ss
  | _, _ => false

private def Route.matches (r : Route) (method : String) (parts : List String) : Bool :=
  (r.method == method) && pathMatches r.segments parts

private def segmentsDisjoint : Segment → Segment → Bool
  | .literal p, .literal q => p != q
  | _, _ => false

private def pathsDisjoint : List Segment → List Segment → Bool
  | p :: ps, q :: qs => segmentsDisjoint p q || pathsDisjoint ps qs
  | [], [] => false
  | _, _ => true

private theorem disjointSegment (p q : Segment) (s : String)
    (h : segmentsDisjoint p q = true) (hm : segmentMatches p s = true) :
    segmentMatches q s = false := by
  cases p <;> cases q <;> simp_all [segmentsDisjoint, segmentMatches]

private theorem disjointPaths (l r : List Segment) (parts : List String)
    (h : pathsDisjoint l r = true) (hm : pathMatches l parts = true) :
    pathMatches r parts = false := by
  induction l generalizing r parts with
  | nil =>
    cases r <;> cases parts <;> simp_all [pathsDisjoint, pathMatches]
  | cons p ps ih =>
    cases r with
    | nil => cases parts <;> simp_all [pathMatches]
    | cons q qs =>
      cases parts with
      | nil => simp [pathMatches] at hm
      | cons s ss =>
        simp only [pathMatches, Bool.and_eq_true] at hm
        simp only [pathsDisjoint, Bool.or_eq_true] at h
        rcases h with h | h
        · simp [pathMatches, disjointSegment _ _ _ h hm.1]
        · simp [pathMatches, ih qs ss h hm.2]

private def Route.disjoint (l r : Route) : Bool :=
  (l.method != r.method) || pathsDisjoint l.segments r.segments

private theorem disjointRoutes (l r : Route) (m : String) (p : List String)
    (h : l.disjoint r = true) (hm : l.matches m p = true) : r.matches m p = false := by
  simp only [Route.disjoint, bne_iff_ne, Bool.or_eq_true] at h
  simp only [Route.matches, Bool.and_eq_true, beq_iff_eq] at hm
  rcases h with h | h
  · have he : r.method ≠ m := fun eq => h (hm.1.trans eq.symm)
    simp [Route.matches, he]
  · simp [Route.matches, disjointPaths _ _ _ h hm.2]

private def dispatch (routes : List Route) (method : String) (parts : List String) : Option String :=
  (routes.find? (fun r => r.matches method parts)).map Route.operation

private def certified (op : Route) : List Route → Bool
  | [] => false
  | r :: rs =>
    if r = op then true else op.disjoint r && certified op rs

private theorem certifiedDispatch (op : Route) (rs : List Route) (m : String) (p : List String)
    (h : certified op rs = true) (hm : op.matches m p = true) :
    dispatch rs m p = some op.operation := by
  induction rs with
  | nil => simp [certified] at h
  | cons r rs ih =>
    by_cases e : r = op
    · subst r
      simp [dispatch, hm]
    · simp [certified, e, Bool.and_eq_true] at h
      simpa [dispatch, disjointRoutes _ _ _ _ h.1 hm] using ih h.2

private def proxyMatches : ProxyRoute → List String → Bool
  | .exact expected, parts => expected == parts
  | .prefix expected, parts => expected == parts.take expected.length && expected.length < parts.length

private def exactSegments : List String → List Segment :=
  List.map Segment.literal

private def includes : ProxyRoute → List Segment → Bool
  | .exact parts, ps => decide (exactSegments parts = ps)
  | .prefix parts, ps => decide (exactSegments parts = ps.take parts.length) && parts.length < ps.length

private theorem exactMatches (parts : List String) (ss : List String)
    (h : pathMatches (exactSegments parts) ss = true) : parts = ss := by
  induction parts generalizing ss with
  | nil => cases ss <;> simp_all [exactSegments, pathMatches]
  | cons p ps ih =>
    cases ss with
    | nil => simp [exactSegments, pathMatches] at h
    | cons s ss =>
      simp [exactSegments, pathMatches, segmentMatches] at h
      simp [h.1, ih _ h.2]

private theorem matchedPrefix (ps : List Segment) (ss : List String) (n : Nat)
    (h : pathMatches ps ss = true) :
    ps.length = ss.length ∧ pathMatches (ps.take n) (ss.take n) = true := by
  induction ps generalizing ss n with
  | nil => cases ss <;> simp_all [pathMatches]
  | cons p ps ih =>
    cases ss with
    | nil => simp [pathMatches] at h
    | cons s ss =>
      simp only [pathMatches, Bool.and_eq_true] at h
      obtain ⟨hl, ht⟩ := ih ss (n - 1) h.2
      cases n <;> simp_all [pathMatches]

private theorem includedProxy (r : ProxyRoute) (ps : List Segment) (ss : List String)
    (h : includes r ps = true) (hm : pathMatches ps ss = true) : proxyMatches r ss = true := by
  cases r with
  | exact parts =>
    simp [includes] at h
    simp [proxyMatches, exactMatches _ _ (h ▸ hm)]
  | «prefix» parts =>
    simp [includes, Bool.and_eq_true] at h
    obtain ⟨hl, ht⟩ := matchedPrefix _ _ parts.length hm
    simp only [proxyMatches, Bool.and_eq_true]
    exact ⟨beq_iff_eq.mpr (exactMatches _ _ (h.1 ▸ ht)), by simpa only [← hl, decide_eq_true_eq] using h.2⟩

private def ecmaWhitespace : List Nat :=
  [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
   0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F,
   0x3000, 0xFEFF]

private def hasNonspace (spaces characters : List Nat) : Bool :=
  characters.any (fun c => !spaces.contains c)

private inductive FieldValue where
  | text (codepoints : List Nat) (pythonNonblank isoDate : Bool) (trimmedLength : Nat)
  | integer (value : Int)
  | number (positive finite : Bool)
  | boolean | null
  | integerPair (first second : Int)
  | list
  | other
  deriving DecidableEq

private inductive EffectiveInput where
  | tupleFirstTwoInt (rows columns : Nat) (rejected : String)
  | truthyString | truthyList (rejected : String) | unsignedReviewer
  deriving DecidableEq

private inductive Constraint where
  | ignored
  | string | runtimeNonblank (spaces : List Nat) | schemaNonblank | date | positive | finitePositive | bool
  | minLength (size : Nat) | nullableMinLength (size : Nat)
  | trimmedMinLength (size : Nat)
  | intRange (minimum : Int) (maximum : Option Int)
  | choices (values : List String)
  | effective (kind : EffectiveInput)
  deriving DecidableEq

private def Constraint.test : Constraint → FieldValue → Bool
  | .ignored, _ => true
  | .string, .text .. => true
  | .runtimeNonblank spaces, .text cs nonempty .. => nonempty && hasNonspace spaces cs
  | .schemaNonblank, .text cs .. => hasNonspace ecmaWhitespace cs
  | .date, .text _ _ isoDate _ => isoDate
  | .minLength n, .text s .. => n ≤ s.length
  | .nullableMinLength n, .text s .. => n ≤ s.length
  | .nullableMinLength _, .null => true
  | .trimmedMinLength n, .text s _ _ length => n ≤ min length s.length
  | .choices opts, .text s .. => (opts.map (fun name => name.toList.map Char.toNat)).contains s
  | .bool, .boolean => true
  | .positive, .number pos _ => pos
  | .finitePositive, .number pos finite => pos && finite
  | .positive, .integer i => 0 < i
  | .finitePositive, .integer i => 0 < i
  | .intRange lo hi, .integer i => (lo ≤ i) && hi.toList.all (fun cap => i ≤ cap)
  | .effective (.tupleFirstTwoInt rows cols _), .integerPair row col =>
    (0 ≤ row) && (row < Int.ofNat rows) && (0 ≤ col) && (col < Int.ofNat cols)
  | .effective .truthyString, .text .. | .effective .unsignedReviewer, .text .. => true
  | .effective (.truthyList _), .list => true
  | _, _ => false

private def Constraint.accepts (c : Constraint) (v : FieldValue) : Prop :=
  c.test v = true

private def constraintRefines (r s : Constraint) : Bool :=
  decide (r = s) || match r, s with
  | .runtimeNonblank spaces, .schemaNonblank => decide (spaces = ecmaWhitespace)
  | .runtimeNonblank _, .string => true
  | .minLength _, .string => true
  | .nullableMinLength n, .nullableMinLength m => decide (m ≤ n)
  | .finitePositive, .positive => true
  | .trimmedMinLength x, .minLength y => decide (y ≤ x)
  | .choices xs, .choices ys => xs.all ys.contains
  | .intRange lo hi, .intRange slo shi => decide (slo ≤ lo ∧ ∀ cap ∈ shi.toList, ∃ max ∈ hi.toList, max ≤ cap)
  | _, _ => false

private theorem constraintSound (r s : Constraint) (v : FieldValue)
    (h : constraintRefines r s = true) (hv : r.accepts v) : s.accepts v := by
  by_cases e : r = s
  · simpa [e] using hv
  simp [constraintRefines, e] at h
  cases r <;> cases s <;> simp_all
  all_goals cases v <;> simp_all [Constraint.accepts, Constraint.test, Bool.and_eq_true]
  all_goals first
    | omega
    | obtain ⟨name, mem, shape⟩ := hv
      exact ⟨name, h name mem, shape⟩
    | refine ⟨Int.le_trans h.1 hv.1, ?_⟩
      intro cap hcap
      obtain ⟨max, hx, hy⟩ := h.2 cap hcap
      exact Int.le_trans (hv.2 _ hx) hy

private inductive InputProfile where
  | postgis | demo
  deriving DecidableEq

private structure DefaultValue where
  literal : String
  value : FieldValue
  deriving DecidableEq

private structure Field where
  profile : InputProfile
  operation : String
  key : String
  bodyField : Bool
  required : Bool
  constraint : Constraint
  defaultValue : Option DefaultValue

private def Field.accepts (f : Field) (v : Option FieldValue) : Prop :=
  match v with
  | none => f.required = false
  | some val => f.constraint.accepts val

private def fieldRefines (r s : Field) : Bool :=
  decide (r.profile = s.profile ∧ (r.profile = .demo → r.required = s.required)) &&
  (r.operation == s.operation) && (r.key == s.key) && (!s.required || r.required) &&
  (s.defaultValue.isNone || decide (r.defaultValue = s.defaultValue)) &&
  constraintRefines r.constraint s.constraint

private theorem fieldSound (r s : Field) (v : Option FieldValue)
    (h : fieldRefines r s = true) (hv : r.accepts v) : s.accepts v := by
  simp [fieldRefines, Bool.and_eq_true] at h
  cases v with
  | none => simp_all [Field.accepts]
  | some val => exact constraintSound _ _ val h.2 hv

private structure BodyRule where
  profile : InputProfile
  operation : String
  required : Bool

private def acceptsMissingBody (rule : BodyRule) (fields : List (Field × Field)) : Bool :=
  !(fields.any (fun (r, _) =>
    r.bodyField && decide (r.profile = rule.profile) && r.operation == rule.operation && r.required))

private inductive Wire where
  | text | null | array | bool (value : Bool) | unknown
  | strings (values : List String)
  | nullableText
  deriving DecidableEq

private inductive WireValue where
  | text (value : String)
  | array | null | bool (value : Bool) | other

private def Wire.accepts : Wire → WireValue → Prop
  | .unknown, _ => True
  | .strings values, .text s => s ∈ values
  | .null, .null | .array, .array | .text, .text _ | .nullableText, .text _ | .nullableText, .null => True
  | .bool a, .bool b => a = b
  | _, _ => False

private structure ObjectSchema where
  required : List String
  fields : List (String × Wire)
  openFields : Bool

private structure Projection where
  operation : String
  status : Nat
  fields : List (String × Wire)
  schema : ObjectSchema

private def wireRefines (r s : Wire) : Bool :=
  decide (r = s) || match r, s with
  | .strings _, .text => true
  | .strings xs, .strings ys => xs.all ys.contains
  | .text, .nullableText | .null, .nullableText => true
  | _, _ => false

private def objectRefines (fields : List (String × Wire)) (schema : ObjectSchema) : Bool :=
  schema.required.all (fun name => fields.any (fun field => field.1 == name)) &&
  fields.all (fun (name, wire) =>
    match schema.fields.find? (fun field => field.1 == name) with
    | some (_, expected) => wireRefines wire expected
    | none => schema.openFields)

private theorem wireSound (r s : Wire) (val : WireValue)
    (h : wireRefines r s = true) (hv : r.accepts val) : s.accepts val := by
  by_cases e : r = s
  · simpa [e] using hv
  simp [wireRefines, e] at h
  cases r <;> cases s <;> simp_all
  all_goals cases val <;> simp_all [Wire.accepts]

private def realizes (fields : List (String × Wire)) (payload : List (String × WireValue)) : Prop :=
  payload.map Prod.fst = fields.map Prod.fst ∧
  ∀ pair ∈ payload, ∃ wire, (pair.1, wire) ∈ fields ∧ wire.accepts pair.2

private def satisfies (schema : ObjectSchema) (payload : List (String × WireValue)) : Prop :=
  (∀ key ∈ schema.required, key ∈ payload.map Prod.fst) ∧
  ∀ pair ∈ payload,
    match schema.fields.find? (fun field => field.1 == pair.1) with
    | some (_, expected) => expected.accepts pair.2
    | none => schema.openFields = true

private theorem objectSound (fields : List (String × Wire)) (schema : ObjectSchema)
    (payload : List (String × WireValue)) (checked : objectRefines fields schema = true)
    (typed : realizes fields payload) : satisfies schema payload := by
  simp only [objectRefines, Bool.and_eq_true] at checked
  constructor
  · intro key required
    obtain ⟨field, hmem, hkey⟩ := List.any_eq_true.mp (List.all_eq_true.mp checked.1 key required)
    rw [typed.1]
    exact List.mem_map.mpr ⟨field, hmem, beq_iff_eq.mp hkey⟩
  · intro pair inPayload
    obtain ⟨wire, field, hv⟩ := typed.2 pair inPayload
    have h := List.all_eq_true.mp checked.2 (pair.1, wire) field
    dsimp only at h
    cases named : schema.fields.find? (fun binding => binding.1 == pair.1) with
    | none => simpa [named] using h
    | some binding =>
      simp only [named] at h ⊢
      exact wireSound _ _ _ h hv

private structure SuccessKey where
  operation : String
  status : Nat
  deriving DecidableEq

private structure SuccessSchema where
  key : SuccessKey
  digest : String

private structure SuccessSite where
  dispatch : String
  key : SuccessKey

-- API_CONTRACT_DECLARATIONS

theorem api_documented_dispatch_refines_contract (op : Route) (method : String) (parts : List String)
    (listed : op ∈ declaredRoutes) (matched : op.matches method parts = true) :
    dispatch runtimeRoutes method parts = some op.operation ∧
    (∀ row ∈ runtimeRoutes, row ∈ declaredRoutes) := by
  have checked : declaredRoutes.all (fun row => certified row runtimeRoutes) = true := by decide
  have noExtras : runtimeRoutes.all (fun row => decide (row ∈ declaredRoutes)) = true := by decide
  refine ⟨certifiedDispatch _ _ _ _ (List.all_eq_true.mp checked op listed) matched, ?_⟩
  intro row member
  simpa using List.all_eq_true.mp noExtras row member

private def forwardHeader (incoming : String → Option String) (name : String) : Option String :=
  if forwardedHeaders.contains name then incoming name else none

private def proxyDecision (method : String) (parts : List String) : Bool :=
  (method != preflightMethod) && proxyRoutes.any (fun r => proxyMatches r parts)

theorem api_bff_forwarding_refines_contract (op : Route) (parts : List String)
    (incoming : String → Option String) (listed : op ∈ declaredRoutes)
    (matched : pathMatches op.segments parts = true) :
    proxyDecision op.method parts = true ∧ proxyDecision "OPTIONS" parts = false ∧
    forwardHeader incoming "authorization" = incoming "authorization" ∧
    (∀ name, incoming name = none → forwardHeader incoming name = none) ∧
    forwardedHeaders = ["content-type", "authorization", "x-tenant-id", "idempotency-key",
                         "x-actor-role", "x-actor-id"] ∧ proxyPostLimit = 1048576 := by
  have checked : declaredRoutes.all (fun row =>
    (row.method != preflightMethod) && proxyRoutes.any (fun r => includes r row.segments)) = true := by decide
  have h := List.all_eq_true.mp checked op listed
  simp only [Bool.and_eq_true] at h
  obtain ⟨route, mem, covers⟩ := List.any_eq_true.mp h.2
  have hp : proxyRoutes.any (fun r => proxyMatches r parts) = true :=
    List.any_eq_true.mpr ⟨route, mem, includedProxy _ _ _ covers matched⟩
  refine ⟨by simp [proxyDecision, h.1, hp], ?_, ?_, ?_, rfl, rfl⟩
  · simp [proxyDecision, preflightMethod]
  · simp [forwardHeader, forwardedHeaders]
  · intro name missing
    simp [forwardHeader, missing]

theorem api_request_guards_refine_contract (pair : Field × Field) (value : Option FieldValue)
    (mapped : pair ∈ requestFields)
    (accepted : pair.1.accepts value) :
    pair.2.accepts value ∧
    (pair.2.defaultValue.isSome = true → pair.1.defaultValue = pair.2.defaultValue) ∧
    (∀ fallback ∈ pair.1.defaultValue.toList, pair.1.constraint.accepts fallback.value) ∧
    (pair.1.profile = .demo → pair.1.required = pair.2.required) ∧
    apiPostLimit = 1048576 := by
  have checked : requestFields.all (fun (r, s) => fieldRefines r s) = true := by decide
  have h := List.all_eq_true.mp checked pair mapped
  refine ⟨fieldSound _ _ _ h accepted, ?_, ?_, ?_, rfl⟩
  · simp only [fieldRefines, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    intro provided
    rcases h.1.2 with absent | same
    · cases hd : pair.2.defaultValue <;> simp_all
    · exact same
  · have defaults : requestFields.all (fun row =>
        row.1.defaultValue.toList.all (fun fallback => row.1.constraint.test fallback.value)) = true := by
      decide
    intro fallback present
    exact List.all_eq_true.mp (List.all_eq_true.mp defaults pair mapped) fallback present
  · simp only [fieldRefines, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    exact h.1.1.1.1.1.2

theorem api_request_body_absence_refines_contract :
    apiMissingBody = [] ∧
    (∀ rule ∈ requestBodies, acceptsMissingBody rule requestFields = !rule.required) := by
  have checked : requestBodies.all (fun rule => acceptsMissingBody rule requestFields == !rule.required) = true := by
    decide
  refine ⟨rfl, ?_⟩
  intro rule listed
  exact beq_iff_eq.mp (List.all_eq_true.mp checked rule listed)

theorem api_response_projections_refine_contract :
    (∀ row ∈ responseProjections, ∀ payload, realizes row.fields payload → satisfies row.schema payload) ∧
    apiTileMime = contractTileMime ∧ proxyTileMime = contractTileMime ∧
    apiTileCache = contractTileCache ∧ proxyTileCache = contractTileCache := by
  have checked : responseProjections.all (fun row => objectRefines row.fields row.schema) = true := by decide
  refine ⟨?_, by decide⟩
  intro row member payload typed
  exact objectSound _ _ _ (List.all_eq_true.mp checked row member) typed

private def successSchemaFor (key : SuccessKey) : Option String :=
  (successSchemas.find? (fun entry => decide (entry.key = key))).map (·.digest)

-- A serializer and the Draft 2020-12 validator are library boundaries. The
-- registered schema is used on the decoded wire representation, not on the
-- pre-serialization application value.
private def checkedSuccess (validates : String → String → Bool) (key : SuccessKey)
    (body : Option String) : Option (Nat × String) :=
  match successSchemaFor key, body with
  | some schema, some bytes => if validates schema bytes then some (key.status, bytes) else none
  | _, _ => none

theorem api_json_success_uses_declared_wire_schema
    (validates : String → String → Bool) :
    (∀ schema ∈ successSchemas, ∃ site ∈ successSites, site.key = schema.key) ∧
    (∀ site ∈ successSites, site.dispatch = site.key.operation ∧
      ∃ schema, successSchemaFor site.key = some schema ∧
        (∀ bytes, checkedSuccess validates site.key (some bytes) = some (site.key.status, bytes) ↔
          validates schema bytes = true) ∧
        checkedSuccess validates site.key none = none) ∧
    (∀ key body, successSchemaFor key = none → checkedSuccess validates key body = none) := by
  have covered : successSchemas.all (fun schema =>
    successSites.any (fun site => decide (site.key = schema.key))) = true := by decide
  have checked : successSites.all (fun site =>
    decide (site.dispatch = site.key.operation) && (successSchemaFor site.key).isSome) = true := by decide
  refine ⟨?_, ?_, ?_⟩
  · intro schema found
    obtain ⟨site, mem, same⟩ := List.any_eq_true.mp (List.all_eq_true.mp covered schema found)
    exact ⟨site, mem, of_decide_eq_true same⟩
  · intro site found
    have h := List.all_eq_true.mp checked site found
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    cases hs : successSchemaFor site.key with
    | none => simp [hs] at h
    | some schema => exact ⟨h.1, schema, rfl, by simp [checkedSuccess, hs], by simp [checkedSuccess, hs]⟩
  · intro key body missing
    simp [checkedSuccess, missing]

run_cmd do
  let proofs := [`api_documented_dispatch_refines_contract, `api_bff_forwarding_refines_contract,
    `api_request_guards_refine_contract, `api_request_body_absence_refines_contract, `api_response_projections_refine_contract,
    `api_json_success_uses_declared_wire_schema]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled API contract theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "API contract proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
