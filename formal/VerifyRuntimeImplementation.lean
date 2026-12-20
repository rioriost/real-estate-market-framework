import Lean
import GisSpec.Theorems

open Lean GisSpec

private structure PublicCatchmentCounts where
  popA : Int
  popB : Int
  overlap : Int
  union : Int
  addedB : Int

private structure SpatialImportInputs where
  srid : Option Int
  isText : Bool
  nonblank : Bool
  parseFailed : Bool
  empty : Bool
  finiteCoords : Bool
  geographic : Bool
  inGeographicBounds : Bool
  emptyRepaired : Bool
  transformFailed : Bool
  finiteBeforeArea : Bool
  finiteAfterArea : Bool
  validTarget : Bool
  areaDenominator : Bool
  validSource : Bool
  areaDeltaExceeded : Bool
  expectedProvided : Bool
  expectedPositive : Bool
  expectedDeltaExceeded : Bool

-- RUNTIME_IMPLEMENTATION_DECLARATIONS

theorem runtime_valuation_status_refines_spec (sales : List SaleCandidate) (area : Nat) :
    runtimeValuationStatus sales.length =
      (match evaluateValuation sales area 3 with
       | .insufficientEvidence => "insufficient_evidence"
       | .completed _ => "completed") := by
  by_cases h : sales.length < 3 <;> simp [runtimeValuationStatus, evaluateValuation, h]

theorem runtime_comparable_decision_refines_spec (f : ComparableFailures) :
    runtimeComparableDecision f = comparableDecision f := by
  rcases f with ⟨a, b, c, d, e, f, g, h⟩
  cases a <;> cases b <;> cases c <;> cases d <;>
    cases e <;> cases f <;> cases g <;> cases h <;> rfl

theorem runtime_catchment_counts_refine_spec (aOnly shared bOnly : Int) :
    let counts := runtimeCatchmentCounts aOnly shared bOnly
    counts.popA = aOnly + shared ∧ counts.popB = bOnly + shared ∧
    counts.overlap = shared ∧ counts.addedB = bOnly ∧
    counts.union = counts.popA + counts.addedB ∧
    counts.union + counts.overlap = counts.popA + counts.popB := by
  dsimp [runtimeCatchmentCounts]
  refine ⟨rfl, rfl, rfl, rfl, rfl, ?_⟩
  ac_rfl

theorem runtime_job_completion_refines_contract
    (lease : RuntimeJobLease) (token : String) (now : Int) (result : α) (out : String × α) :
    runtimeJobCompletion lease token now result = some out ↔
      lease.completionAllowed token now ∧ out = ("completed", result) := by
  cases d : lease.deadline with
  | none => simp [runtimeJobCompletion, RuntimeJobLease.completionAllowed, d]
  | some deadline =>
    by_cases running : lease.status = "running" <;>
      by_cases tokenMatches : lease.attempt = some token <;>
      by_cases live : now < deadline <;>
      simp [runtimeJobCompletion, RuntimeJobLease.completionAllowed, d, running, tokenMatches, live,
        ← Int.not_lt, eq_comm (a := ("completed", result))]

theorem runtime_job_idempotency_refines_contract
    (tenant key : String) (existing : Option JobRequestIdentity) (requested : JobRequestIdentity) :
    runtimeJobIndex tenant key = (tenant, key) ∧
    runtimeJobReplay existing requested = match existing with
      | none => .insert
      | some stored => if stored = requested then .replay else .conflict := by
  refine ⟨rfl, ?_⟩
  cases existing with
  | none => rfl
  | some stored =>
    cases stored; cases requested
    rename_i a b c d
    by_cases hk : a = c <;> by_cases hp : b = d <;> simp [runtimeJobReplay, hk, hp]

private def firstSpatialRejection : List (Bool × String) → Option String
  | [] => none
  | (failed, reason) :: rest => if failed then some reason else firstSpatialRejection rest

private theorem firstSpatialRejection_accepts_iff (checks : List (Bool × String)) :
    firstSpatialRejection checks = none ↔ (∀ test ∈ checks, test.1 = false) := by
  induction checks with
  | nil => simp [firstSpatialRejection]
  | cons test rest ih =>
    rcases test with ⟨failed, reason⟩
    cases failed <;> simp [firstSpatialRejection, ih]

private def spatialImportContract (f : SpatialImportInputs) : List (Bool × String) := [
  (f.srid.isNone, "MISSING_OR_INVALID_SOURCE_SRID"),
  (f.srid.any fun s => !([6668, 6677, 4326, 4612, 3857] : List Int).contains s, "UNSUPPORTED_SOURCE_SRID"),
  (!f.isText || !f.nonblank, "MISSING_GEOMETRY"),
  (f.parseFailed, "WKT_PARSE_ERROR"),
  (f.empty, "EMPTY_GEOMETRY"),
  (!f.finiteCoords || (f.geographic && !f.inGeographicBounds), "COORDINATE_OUT_OF_RANGE"),
  (f.emptyRepaired, "MAKE_VALID_PRODUCED_EMPTY_GEOMETRY"),
  (f.transformFailed, "CRS_TRANSFORM_FAILED"),
  (!f.finiteBeforeArea || !f.finiteAfterArea || !f.validTarget, "INVALID_TRANSFORMED_GEOMETRY"),
  (f.areaDenominator && (f.validSource && f.areaDeltaExceeded), "AREA_DELTA_EXCEEDED"),
  ((f.expectedProvided && f.expectedPositive) && f.expectedDeltaExceeded, "EXPECTED_AREA_MISMATCH")
]

theorem runtime_spatial_import_refines_contract (f : SpatialImportInputs) :
    runtimeSpatialChecks f = spatialImportContract f ∧
    (firstSpatialRejection (runtimeSpatialChecks f) = none ↔
      ∀ test ∈ spatialImportContract f, test.1 = false) := by
  have same : runtimeSpatialChecks f = spatialImportContract f := rfl
  exact ⟨same, same ▸ firstSpatialRejection_accepts_iff (runtimeSpatialChecks f)⟩

run_cmd do
  let proofs := [
    `runtime_valuation_status_refines_spec, `runtime_comparable_decision_refines_spec,
    `runtime_catchment_counts_refine_spec, `runtime_job_completion_refines_contract,
    `runtime_job_idempotency_refines_contract, `runtime_spatial_import_refines_contract]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled implementation theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Implementation proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
