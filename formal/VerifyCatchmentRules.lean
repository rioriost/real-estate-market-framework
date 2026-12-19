import Lean

open Lean

/-!
The rendered declarations are guarded by a closed AST check. Polygon operations,
metric/ellipsoidal distance, and Dijkstra itself are not implemented here.

Area ratios are numerator/positive-denominator pairs, and pre-buffer road intervals
are exact rational lengths in common time units. These are not claims that GEOS or
binary floating-point arithmetic produce exact areas or exact budget endpoints.

For population totals, `Int` encodes an ordered finite numeric domain; `Numeric`
keeps the actual multiply, add, subtract and rounding primitives explicit.
The release theorems do not require a law about any of those primitives: guards
compare the final Python integers. Other failures (e.g. invalid geometry) are
outside the successful arithmetic and geometry boundary.
-/

private structure Five (α : Type) where
  a : α
  b : α
  overlap : α
  union : α
  added : α

private def Five.map (f : α → β) (x : Five α) : Five β :=
  ⟨f x.a, f x.b, f x.overlap, f x.union, f x.added⟩

private def Five.zip (f : α → β → γ) (x : Five α) (y : Five β) : Five γ :=
  ⟨f x.a y.a, f x.b y.b, f x.overlap y.overlap, f x.union y.union, f x.added y.added⟩

private def Five.zero : Five Int := ⟨0, 0, 0, 0, 0⟩
private def bit (b : Bool) : Int := if b then 1 else 0

private structure Numeric where
  promote : Int → Int
  add : Int → Int → Int
  sub : Int → Int → Int
  mul : Int → Int → Int
  round : Int → Int

private structure Projection where
  population : Option Int
  confidential : Bool
  symbol : Option String
  category : String
  added : Option Int

private inductive GridCode where
  | tuple (r c : Int)
  | decimalMeshCode (r c : Int)
  | ignored

private structure GridRow where
  conf : Bool
  pop : Int
  weights : Five Int

-- CATCHMENT_RULE_DECLARATIONS

theorem runtime_spatial_road_arcs (u v start finish : String) (bidirectional : Bool) :
    (u, v) ∈ runtimeRoadPairs start finish bidirectional ↔
      (u = start ∧ v = finish) ∨ (bidirectional = true ∧ u = finish ∧ v = start) := by
  cases bidirectional <;> simp [runtimeRoadPairs]

private theorem arc_update_minimum (old : Option Int) (minutes : Int) :
    runtimeArcUpdate old minutes = some (old.elim minutes (fun prior => min prior minutes)) := by
  cases old with
  | none => rfl
  | some prior =>
    by_cases h : minutes < prior
    · simp [runtimeArcUpdate, h, Int.min_eq_right (Int.le_of_lt h)]
    · simp [runtimeArcUpdate, h, Int.min_eq_left (by omega : prior ≤ minutes)]

/-- Fold the costs selected for one ordered arc, as opposed to its reverse. -/
theorem runtime_spatial_fastest_parallel_arc (candidates : List Int) :
    (candidates.foldl runtimeArcUpdate none = none ↔ candidates = []) ∧
    (∀ cost, candidates.foldl runtimeArcUpdate none = some cost →
      cost ∈ candidates ∧ ∀ m ∈ candidates, cost ≤ m) := by
  have foldMin : ∀ (xs : List Int) (initial : Int), ∃ cost,
      xs.foldl runtimeArcUpdate (some initial) = some cost ∧
      cost ∈ initial :: xs ∧ ∀ m ∈ initial :: xs, cost ≤ m := by
    intro xs
    induction xs with
    | nil =>
      intro initial
      exact ⟨initial, rfl, by simp, by simp⟩
    | cons x xs ih =>
      intro initial
      let smaller := min initial x
      obtain ⟨cost, computed, present, minimum⟩ := ih smaller
      have hi : cost ≤ smaller := minimum _ (List.mem_cons_self _ _)
      refine ⟨cost, ?_, ?_, ?_⟩
      · simpa [List.foldl_cons, arc_update_minimum, smaller] using computed
      · rcases List.mem_cons.mp present with rfl | hm
        · by_cases h : initial ≤ x
          · simp [smaller, Int.min_eq_left h]
          · have hx : x ≤ initial := Int.le_of_lt (Int.not_le.mp h)
            simp [smaller, Int.min_eq_right hx]
        · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm)
      · intro m hm
        rcases List.mem_cons.mp hm with rfl | hm
        · exact Int.le_trans hi (Int.min_le_left _ _)
        · rcases List.mem_cons.mp hm with rfl | hm
          · exact Int.le_trans hi (Int.min_le_right _ _)
          · exact minimum _ (List.mem_cons_of_mem _ hm)
  cases candidates with
  | nil => simp
  | cons x xs =>
    obtain ⟨cost, value, present, minimum⟩ := foldMin xs x
    have found : (x :: xs).foldl runtimeArcUpdate none = some cost := by
      simpa [List.foldl_cons, arc_update_minimum] using value
    refine ⟨by simp [found], ?_⟩
    intro m same
    rw [found] at same
    cases (Option.some.inj same)
    exact ⟨present, minimum⟩

theorem runtime_spatial_snap_budget (cutoff snap units : Int) :
    runtimeSnapAccepted cutoff snap units = true ↔
      snap ≤ 250 * units ∧ snap ≤ cutoff * (80 * units) := by
  unfold runtimeSnapAccepted runtimeRemaining
  simp only [Bool.not_eq_true', Bool.or_eq_false_iff, decide_eq_false_iff_not, Int.not_lt]
  exact ⟨fun ⟨a, b⟩ => ⟨a, Int.le_of_sub_nonneg b⟩,
    fun ⟨a, b⟩ => ⟨a, Int.sub_nonneg_of_le b⟩⟩

private theorem fraction_budget (remaining time travel : Int)
    (arrived : time ≤ remaining) (positive : 0 < travel) :
    0 ≤ runtimeSegmentNumerator remaining time travel ∧
    runtimeSegmentNumerator remaining time travel ≤ travel ∧
    time + runtimeSegmentNumerator remaining time travel ≤ remaining := by
  unfold runtimeSegmentNumerator
  exact ⟨Int.le_min.mpr ⟨Int.le_of_lt positive, Int.sub_nonneg_of_le arrived⟩,
    Int.min_le_left _ _, Int.add_le_of_le_sub_left (Int.min_le_right _ _)⟩

/-- The exported buffer is a separate access allowance, not an extension of the road-travel proof. -/
theorem runtime_spatial_direction_and_budget (remaining travel : Int) (twoWay : Bool)
    (startTime endTime : Option Int) (positive : 0 < travel)
    (validStart : ∀ t, startTime = some t → t ≤ remaining)
    (validEnd : ∀ t, endTime = some t → t ≤ remaining) :
    (runtimeForward remaining travel startTime).isSome = startTime.isSome ∧
    (runtimeReverse remaining travel twoWay endTime).isSome = (twoWay && endTime.isSome) ∧
    (∀ lo hi, runtimeForward remaining travel startTime = some (lo, hi) →
      ∃ t, startTime = some t ∧ lo = 0 ∧ 0 ≤ hi ∧ hi ≤ travel ∧ t + hi ≤ remaining) ∧
    (∀ lo hi, runtimeReverse remaining travel twoWay endTime = some (lo, hi) →
      ∃ t, twoWay = true ∧ endTime = some t ∧ hi = travel ∧
        0 ≤ lo ∧ lo ≤ hi ∧ t + (hi - lo) ≤ remaining) ∧ runtimeAccessBuffer = 50 := by
  refine ⟨?_, ?_, ?_, ?_, rfl⟩
  · cases startTime <;> rfl
  · cases twoWay <;> cases endTime <;> rfl
  · intro lo hi out
    cases startTime with
    | none => simp [runtimeForward] at out
    | some t =>
      simp [runtimeForward] at out
      rcases out with ⟨hlo, hhi⟩
      exact ⟨t, rfl, hlo.symm, hhi ▸ fraction_budget remaining t travel (validStart t rfl) positive⟩
  · intro lo hi out
    cases twoWay with
    | false => simp [runtimeReverse] at out
    | true =>
      cases endTime with
      | none => simp [runtimeReverse] at out
      | some t =>
        simp [runtimeReverse] at out
        rcases out with ⟨rfl, rfl⟩
        have ⟨nonneg, cap, within⟩ := fraction_budget remaining t travel (validEnd t rfl) positive
        refine ⟨t, rfl, rfl, rfl, Int.sub_nonneg_of_le cap, Int.sub_le_self _ nonneg, ?_⟩
        have cancel (d : Int) : travel - (travel - d) = d := by
          rw [Int.sub_eq_add_neg, Int.neg_sub, Int.add_comm, Int.sub_add_cancel]
        rw [cancel]
        exact within

theorem runtime_grid_bridge_edges (row col rows cols bridgeRow river : Int) (bridgeOpen : Bool) :
    (runtimeGridVertical row rows = true ↔ row + 1 < rows) ∧
    (runtimeGridHorizontal row col cols bridgeRow river bridgeOpen = some false ↔
      col + 1 < cols ∧ col ≠ river) ∧
    (runtimeGridHorizontal row col cols bridgeRow river bridgeOpen = some true ↔
      col + 1 < cols ∧ col = river ∧ bridgeOpen = true ∧ row = bridgeRow) := by
  by_cases hcol : col + 1 < cols <;> by_cases hriver : col = river <;>
    by_cases hrow : row = bridgeRow <;> cases bridgeOpen <;>
    simp [runtimeGridVertical, runtimeGridHorizontal, hcol, hriver, hrow]

/-- The float encoding distinguishes integer promotion, literal conversion, and arithmetic. -/
theorem runtime_grid_time_reachability (geometry : String) (euclidean geodesic cutoff : Int)
    (network : Option Int) (plus : Int → Int → Int) (promote : Int → Int) (decimal : Nat → Nat → Int) :
    let budget := plus (promote cutoff) (decimal 1 1000000000)
    (runtimeGridReached (runtimeGridMinutes geometry euclidean geodesic network)
      (runtimeGridThreshold plus promote decimal cutoff) = true ↔
      (geometry = "euclidean" ∧ euclidean ≤ budget) ∨
      (geometry = "geodesic" ∧ geodesic ≤ budget) ∨
      (geometry ≠ "euclidean" ∧ geometry ≠ "geodesic" ∧
        ∃ time, network = some time ∧ time ≤ budget)) := by
  by_cases h₁ : geometry = "euclidean"
  · subst geometry
    simp [runtimeGridMinutes, runtimeGridReached, runtimeGridThreshold]
  · by_cases h₂ : geometry = "geodesic"
    · subst geometry
      simp [runtimeGridMinutes, runtimeGridReached, runtimeGridThreshold]
    · cases network <;> simp [runtimeGridMinutes, runtimeGridReached, runtimeGridThreshold, h₁, h₂]

private def membershipWeights (a b : Bool) : Five Int :=
  ⟨bit a, bit b, bit (a && b), bit (a || b), bit (!a && b)⟩

theorem runtime_spatial_weights (mode : String) (a b : Bool) (areas : Five Nat) (area : Nat) :
    runtimeSpatialBits a b = membershipWeights a b ∧
    runtimeSpatialWeights mode a b areas area =
      if mode = "areal_polygon" then
        areas.map (fun n => (if n ≤ area then n else area, area))
      else (membershipWeights a b).map (fun x => (x.toNat, 1)) := by
  have bits : runtimeSpatialBits a b = membershipWeights a b := by
    cases a <;> cases b <;> rfl
  refine ⟨bits, ?_⟩
  have clamp (n : Nat) : min area n = (if n ≤ area then n else area) := by
    by_cases h : n ≤ area
    · simp [h, Nat.min_eq_right h]
    · simp [h, Nat.min_eq_left (by omega : area ≤ n)]
  simp [runtimeSpatialWeights, bits, clamp]

/-- Only Euclidean areal mode interpolates; network and geodesic keep binary weights.
For exact ratios with positive cell area, ratio positivity is numerator positivity. -/
theorem runtime_grid_weights (mode geometry : String) (a b : Bool) (areas : Five Nat) (area : Nat) :
    runtimeGridBits a b = membershipWeights a b ∧
    runtimeGridWeights mode geometry a b areas area =
      if mode = "areal_polygon" then
        if geometry = "euclidean" then
          (areas.map (fun n => (n, area)), (!decide (areas.a = 0), !decide (areas.b = 0)))
        else ((membershipWeights a b).map (fun x => (x.toNat, 1)), (a, b))
      else ((membershipWeights a b).map (fun x => (x.toNat, 1)), (a, b)) := by
  have bits : runtimeGridBits a b = membershipWeights a b := by
    cases a <;> cases b <;> rfl
  have pos (n : Nat) : decide (0 < n) = !decide (n = 0) := by
    cases n <;> simp
  refine ⟨bits, ?_⟩
  by_cases hmode : mode = "areal_polygon" <;> by_cases hgeo : geometry = "euclidean" <;>
    simp [runtimeGridWeights, bits, hmode, hgeo, pos]

theorem runtime_spatial_confidential_contribution (n : Numeric)
    (weights : Five Int) (before after : List (Option Int × Five Int)) :
    runtimeSpatialTotals n (before ++ (none, weights) :: after) =
      runtimeSpatialTotals n (before ++ after) ∧
    runtimeSpatialProjection n none weights = ⟨none, true, some "X", "CONFIDENTIAL", none⟩ ∧
    (runtimeSpatialSuppressionDelta none weights.union = 1 ↔ 0 < weights.union) ∧
    (∀ p, runtimeSpatialSuppressionDelta (some p) weights.union = 0) := by
  simp [runtimeSpatialTotals, List.foldl_append, runtimeSpatialStep, runtimeSpatialProjection,
    runtimeSpatialSuppressionDelta]

/-- Classification of successful tuple/decimal-code parses, not Python `int` errors. -/
theorem runtime_grid_confidential_coordinates (codes : List GridCode) (r c : Int) :
    runtimeGridConfidential codes (r, c) = true ↔
      ∃ code ∈ codes, match code with
        | .tuple row col => r = row ∧ c = col
        | .decimalMeshCode row col => r + 1 = row ∧ c + 1 = col
        | .ignored => False := by
  simp only [runtimeGridConfidential, List.contains_iff_mem, List.mem_filterMap]
  apply exists_congr
  intro code
  apply and_congr_right
  intro _
  cases code with
  | tuple row col => simp [runtimeGridCoordinate, eq_comm]
  | ignored => simp [runtimeGridCoordinate]
  | decimalMeshCode row col =>
    simp only [runtimeGridCoordinate, Option.some.injEq, Prod.mk.injEq]
    exact ⟨fun ⟨hr, hc⟩ => ⟨by rw [← hr, Int.sub_add_cancel], by rw [← hc, Int.sub_add_cancel]⟩,
      fun ⟨hr, hc⟩ => ⟨by rw [← hr, Int.add_sub_cancel], by rw [← hc, Int.add_sub_cancel]⟩⟩

theorem runtime_grid_confidential_contribution (n : Numeric) (raw : Int)
    (a b : Bool) (weights : Five Int) (before after : List GridRow)
    (mulZero : ∀ w, n.mul (n.promote 0) w = 0) (addZero : ∀ x, n.add x 0 = x)
    (roundZero : n.round 0 = 0) :
    runtimeGridTotals n (before ++ ⟨true, raw, weights⟩ :: after) =
      runtimeGridTotals n (before ++ after) ∧
    runtimeGridProjection n true a b raw weights = ⟨none, true, some "X", "CONFIDENTIAL", none⟩ ∧
    runtimeGridSuppressionDelta true = 1 ∧ runtimeGridSuppressionDelta false = 0 := by
  simp [runtimeGridTotals, List.foldl_append, runtimeGridStep, runtimeGridExact,
    runtimeGridRounded, mulZero, addZero, roundZero, Five.zero, Five.map, Five.zip,
    runtimeGridProjection, runtimeGridSuppressionDelta]

private theorem guarded_option (reject : Bool) (pending : Option α) (out : α) :
    (if reject then none else pending) = some out ↔ reject = false ∧ pending = some out := by
  cases reject <;> simp

private theorem spatial_populations_accepted (rows : List (Option Int × Five Int)) :
    rows.any (fun row => runtimeSpatialPopulationRejected row.1) = false ↔
      ∀ p weights, (some p, weights) ∈ rows → 0 ≤ p := by
  rw [List.any_eq_false]
  constructor
  · intro check p weights member
    simpa [runtimeSpatialPopulationRejected, Int.not_lt] using check (some p, weights) member
  · intro check row member
    rcases row with ⟨p, weights⟩
    cases p with
    | none => simp [runtimeSpatialPopulationRejected]
    | some value =>
      simpa [runtimeSpatialPopulationRejected, Int.not_lt] using check value weights member

private theorem spatial_result_accepted (n : Numeric) (totals : Five Int) :
    runtimeSpatialResultRejected (n.round totals.overlap) (n.round totals.added) = false ↔
      (runtimeSpatialPublic n totals).added ≤ (runtimeSpatialPublic n totals).b := by
  simp [runtimeSpatialResultRejected, runtimeSpatialPublic, runtimeSpatialCounts, Int.not_lt]

private theorem grid_result_accepted (counts : Five Int) :
    runtimeGridResultRejected counts = false ↔ counts.added ≤ counts.b := by
  simp [runtimeGridResultRejected, Int.not_lt]

/-- A released result preserves the pre-guard integer projection and satisfies the bound. -/
theorem runtime_spatial_added_bound (n : Numeric) (rows : List (Option Int × Five Int))
    (conservation : Bool) (out : Five Int) :
    runtimeSpatialRelease n rows conservation = some out ↔
      (∀ p weights, (some p, weights) ∈ rows → 0 ≤ p) ∧ conservation = true ∧
      out = runtimeSpatialPublic n (runtimeSpatialTotals n rows) ∧ out.added ≤ out.b := by
  cases conservation with
  | false => simp [runtimeSpatialRelease]
  | true =>
    simp only [runtimeSpatialRelease, Bool.not_true, Bool.or_false, guarded_option,
      spatial_populations_accepted, spatial_result_accepted, Option.some.injEq, true_and]
    constructor
    · rintro ⟨rowsOK, bound, rfl⟩
      exact ⟨rowsOK, rfl, bound⟩
    · rintro ⟨rowsOK, rfl, bound⟩
      exact ⟨rowsOK, bound, rfl⟩

/-- Both finalization modes enforce the bound, even with inconsistent areal measurements. -/
theorem runtime_grid_added_bound (n : Numeric) (mode : String) (rows : List GridRow) (out : Five Int) :
    runtimeGridRelease n mode rows = some out ↔
      (∀ row ∈ rows, 0 ≤ row.pop) ∧ out = runtimeGridPublic n mode (runtimeGridTotals n rows) ∧
        out.added ≤ out.b := by
  simp only [runtimeGridRelease, guarded_option, List.any_eq_false, runtimeGridPopulationRejected,
    grid_result_accepted, decide_eq_true_eq, Int.not_lt, Option.some.injEq]
  constructor
  · rintro ⟨rowsOK, bound, rfl⟩
    exact ⟨rowsOK, rfl, bound⟩
  · rintro ⟨rowsOK, rfl, bound⟩
    exact ⟨rowsOK, bound, rfl⟩

private def Conserved (counts : Five Int) : Prop :=
  counts.union = counts.a + counts.added ∧ counts.union + counts.overlap = counts.a + counts.b

private theorem binary_cell_conserved (n : Numeric) (p : Int) (conf a b : Bool)
    (zeroWeight : ∀ pop, n.round (n.mul (n.promote pop) 0) = 0) :
    Conserved (runtimeGridRounded n (runtimeGridExact n conf p (runtimeGridBits a b))) := by
  cases a <;> cases b <;>
    simp [Conserved, runtimeGridRounded, runtimeGridExact, runtimeGridBits, Five.map, bit, zeroWeight]

private theorem grid_binary_fold_conserved (n : Numeric) (rows : List GridRow)
    (zeroWeight : ∀ pop, n.round (n.mul (n.promote pop) 0) = 0)
    (binaryWeights : ∀ row ∈ rows, ∃ a b, row.weights = runtimeGridBits a b)
    (initial : Five Int × Five Int) (conserved : Conserved initial.2) :
    Conserved (rows.foldl (fun totals row => runtimeGridStep n row totals) initial).2 := by
  induction rows generalizing initial with
  | nil => exact conserved
  | cons row rows ih =>
    rw [List.foldl_cons]
    apply ih (fun r mem => binaryWeights r (List.mem_cons_of_mem _ mem))
    obtain ⟨a, b, weights⟩ := binaryWeights row (List.mem_cons_self _ _)
    let update := runtimeGridRounded n (runtimeGridExact n row.conf row.pop row.weights)
    have cell : Conserved update := by
      simpa [update, weights] using binary_cell_conserved n row.pop row.conf a b zeroWeight
    change Conserved (initial.2.zip (· + ·) update)
    rcases conserved with ⟨union₁, overlap₁⟩
    rcases cell with ⟨union₂, overlap₂⟩
    constructor
    · change initial.2.union + update.union =
        initial.2.a + update.a + (initial.2.added + update.added)
      omega
    · change initial.2.union + update.union + (initial.2.overlap + update.overlap) =
        initial.2.a + update.a + (initial.2.b + update.b)
      omega

/-- Areal mode reconstructs totals after rounding. The other modes only add binary cells. -/
theorem runtime_grid_counts_refine_contract (n : Numeric) (mode : String)
    (rows : List GridRow) (out : Five Int)
    (binary : mode ≠ "areal_polygon" →
      (∀ pop, n.round (n.mul (n.promote pop) 0) = 0) ∧
      (∀ row ∈ rows, ∃ a b, row.weights = runtimeGridBits a b))
    (released : runtimeGridRelease n mode rows = some out) :
    out.union = out.a + out.added ∧ out.union + out.overlap = out.a + out.b := by
  have emitted := ((runtime_grid_added_bound n mode rows out).mp released).2.1
  rw [emitted]
  change Conserved (runtimeGridPublic n mode (runtimeGridTotals n rows))
  by_cases areal : mode = "areal_polygon"
  · simp only [runtimeGridPublic, if_pos areal]
    let counts := (runtimeGridTotals n rows).1.map n.round
    constructor
    · rfl
    · change counts.a + counts.added + (counts.a + counts.b - (counts.a + counts.added)) =
        counts.a + counts.b
      omega
  · obtain ⟨zeroWeight, binaryWeights⟩ := binary areal
    simpa [runtimeGridPublic, areal, runtimeGridTotals] using
      grid_binary_fold_conserved n rows zeroWeight binaryWeights (Five.zero, Five.zero) (by exact ⟨rfl, rfl⟩)

run_cmd do
  let proofs := [
    `runtime_spatial_road_arcs, `runtime_spatial_fastest_parallel_arc, `runtime_spatial_snap_budget,
    `runtime_spatial_direction_and_budget, `runtime_grid_bridge_edges, `runtime_grid_time_reachability,
    `runtime_spatial_weights, `runtime_grid_weights, `runtime_spatial_confidential_contribution,
    `runtime_grid_confidential_coordinates, `runtime_grid_confidential_contribution,
    `runtime_spatial_added_bound, `runtime_grid_added_bound, `runtime_grid_counts_refine_contract]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled catchment theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Catchment proof {proof} depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
