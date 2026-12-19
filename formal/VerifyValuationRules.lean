import Lean

open Lean

-- The target is first-party control and data flow for successful evaluations.
-- Coercions, Python numerical primitives, stable sorting of finite units and
-- CPython's two distinct round overloads are external operations, not real arithmetic.
private structure PricePrimitives (α : Type) where
  literal : Nat → α
  isFinite : α → Bool
  gt : α → α → Bool
  le : α → α → Bool
  mul : α → α → α
  add : α → α → α
  div : α → α → α
  roundDigits : α → Nat → α
  roundWhole : α → Int
  sortUnits : List α → List α

private structure Request (α : Type) where
  zone : String
  land : String
  radius : α
  area : α
  asOf : Int
  knownAt : Int

private structure Sale (α : Type) where
  distance : α
  outsideRadius : Option Bool
  zone : String
  land : String
  startDayProvided : Option Int
  endDay : Int
  publishedDay : Int
  precision : String
  base : α
  factor : α

private def Sale.startDay (sale : Sale α) : Int :=
  sale.startDayProvided.getD sale.endDay

private structure Prices (α : Type) where
  medianMan : α
  totalMan : α
  lowMan : α
  highMan : α
  unitYen : Int
  totalYen : Int
  lowYen : Int
  highYen : Int

private structure ValuationResult (α β : Type) where
  prices : Prices α
  aiNarrative : Option β

private structure JoinedSale where
  tenant : String
  release : String
  region : String
  id : String
  publishedDay : Int

-- VALUATION_RUNTIME_DECLARATIONS

private def runtimeCheckedComparable (p : PricePrimitives α) (req : Request α)
    (sale : Sale α) (adjusted : α) : Option (Bool × String) :=
  if runtimeFinite p sale adjusted then some (runtimeComparable p req sale adjusted) else none

private def finiteSale (p : PricePrimitives α) (sale : Sale α) (adjusted : α) : Prop :=
  p.isFinite sale.distance = true ∧ p.isFinite sale.base = true ∧
    p.isFinite sale.factor = true ∧ p.isFinite adjusted = true

private theorem finite_iff (p : PricePrimitives α) (sale : Sale α) (adjusted : α) :
    runtimeFinite p sale adjusted = true ↔ finiteSale p sale adjusted := by
  simp [runtimeFinite, finiteSale, and_assoc]

-- A DB-provided geography decision overrides any comparison of its rounded
-- display distance. Other callers compare their own unrounded distance inputs.
private def withinRadius (p : PricePrimitives α) (req : Request α) (sale : Sale α) : Prop :=
  match sale.outsideRadius with
  | some outside => outside = false
  | none => p.gt sale.distance req.radius = false

private def eligible (p : PricePrimitives α) (req : Request α) (sale : Sale α) (adjusted : α) : Prop :=
  withinRadius p req sale ∧
  sale.zone = req.zone ∧ sale.land = req.land ∧
  sale.endDay ≤ req.asOf ∧ sale.publishedDay ≤ req.knownAt ∧
  sale.precision = "verified_point" ∧ p.le adjusted (p.literal 0) = false

private theorem guard_rejects (guard : Prop) [Decidable guard] (reason : String) (next : Bool × String) :
    (if guard then (false, reason) else next).1 = true ↔ ¬ guard ∧ next.1 = true := by
  by_cases h : guard <;> simp [h]

private theorem adoption_refines_mapped_predicates
    (p : PricePrimitives α) (req : Request α) (sale : Sale α) (adjusted : α) :
    (runtimeComparable p req sale adjusted).1 = true ↔ eligible p req sale adjusted := by
  simp only [runtimeComparable, eligible, guard_rejects, Decidable.not_not, Int.not_lt, Bool.not_eq_true, and_true]
  constructor
  · rintro ⟨radius, zone, land, _, effective, cutoff, precision, price⟩
    have within : withinRadius p req sale := by
      cases bound : sale.outsideRadius <;> simpa [withinRadius, runtimeOutsideRadius, bound] using radius
    exact ⟨within, zone, land, effective, cutoff, precision, price⟩
  · rintro ⟨radius, zone, land, effective, cutoff, precision, price⟩
    have within : runtimeOutsideRadius p req sale = false := by
      cases bound : sale.outsideRadius <;> simpa [withinRadius, runtimeOutsideRadius, bound] using radius
    exact ⟨within, zone, land, by omega, effective, cutoff, precision, price⟩

theorem runtime_valuation_candidate_refines_mapped_predicates
    (p : PricePrimitives α) (req : Request α) (sale : Sale α) :
    let adjusted := runtimeAdjusted p sale
    (runtimeCheckedComparable p req sale adjusted).map Prod.fst = some true ↔
      finiteSale p sale adjusted ∧ eligible p req sale adjusted := by
  dsimp only
  by_cases h : runtimeFinite p sale (runtimeAdjusted p sale) = true
  · simp [runtimeCheckedComparable, h, (finite_iff p sale _).mp h, adoption_refines_mapped_predicates]
  · have notFinite : ¬ finiteSale p sale (runtimeAdjusted p sale) := fun f => h ((finite_iff p sale _).mpr f)
    simp [runtimeCheckedComparable, h, notFinite]

theorem runtime_valuation_bitemporal_refines_contract
    (p : PricePrimitives α) (req : Request α) (sale : Sale α)
    (adopted : (runtimeCheckedComparable p req sale (runtimeAdjusted p sale)).map Prod.fst = some true) :
    sale.endDay ≤ req.asOf ∧ sale.publishedDay ≤ req.knownAt ∧
      ¬ (sale.startDay ≤ req.asOf ∧ req.asOf < sale.endDay) := by
  have ⟨_, _, _, _, effective, cutoff, _, _⟩ :=
    (runtime_valuation_candidate_refines_mapped_predicates p req sale).mp adopted
  exact ⟨effective, cutoff, by omega⟩

-- This proves only the outer scoped lookup: projectedId comes from the inner
-- SQL routine, and the facts here are about the joined sale_record row.
theorem runtime_postgis_candidate_gate_refines_contract
    (tenant release region projectedId : String) (knownAt : Int) (row : JoinedSale) :
    runtimeCandidateGate tenant release region projectedId knownAt row = true ↔
      row.id = projectedId ∧ row.tenant = tenant ∧ row.release = release ∧
        row.region = region ∧ row.publishedDay ≤ knownAt := by
  simp only [runtimeCandidateGate, Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨tenantOk, releaseOk, idOk⟩, regionOk, cutoff⟩
    exact ⟨idOk, tenantOk, releaseOk, regionOk, cutoff⟩
  · rintro ⟨idOk, tenantOk, releaseOk, regionOk, cutoff⟩
    exact ⟨⟨tenantOk, releaseOk, idOk⟩, regionOk, cutoff⟩

theorem runtime_postgis_raw_radius_refines_contract (p : PricePrimitives α) (req : Request α)
    (row : Sale α) (insideRadius wrongZone wrongLand futureSale futurePublication midSale lowPrecision : Bool) :
    let reason := runtimeSQLReason insideRadius wrongZone wrongLand futureSale futurePublication midSale lowPrecision
    let sale := { row with outsideRadius := runtimeReadOutsideRadius reason }
    runtimeOutsideRadius p req sale = !insideRadius ∧
      ((runtimeCheckedComparable p req sale (runtimeAdjusted p sale)).map Prod.fst = some true →
        insideRadius = true) := by
  have decoded : runtimeReadOutsideRadius
      (runtimeSQLReason insideRadius wrongZone wrongLand futureSale futurePublication midSale lowPrecision) =
      some (!insideRadius) := by
    cases insideRadius <;> cases wrongZone <;> cases wrongLand <;> cases futureSale <;>
      cases futurePublication <;> cases midSale <;> cases lowPrecision <;> decide
  dsimp only
  simp only [decoded, runtimeOutsideRadius, Option.getD_some, true_and]
  intro adopted
  have ⟨_, radius, _⟩ := (runtime_valuation_candidate_refines_mapped_predicates p req _).mp adopted
  simpa [withinRadius, decoded] using radius

private def runtimeAdoptedUnits (p : PricePrimitives α) (req : Request α)
    (sales : List (Sale α)) : List α :=
  sales.filterMap fun sale =>
    let adjusted := runtimeAdjusted p sale
    if (runtimeComparable p req sale adjusted).1 then some adjusted else none

private def adjustedUnit (p : PricePrimitives α) (sale : Sale α) : α :=
  p.roundDigits (p.mul sale.base sale.factor) 4

private def qualified (p : PricePrimitives α) (req : Request α) (sale : Sale α) : Bool :=
  !(match sale.outsideRadius with | some outside => outside | none => p.gt sale.distance req.radius) &&
    decide (sale.zone = req.zone ∧ sale.land = req.land ∧
      sale.endDay ≤ req.asOf ∧ sale.publishedDay ≤ req.knownAt ∧ sale.precision = "verified_point") &&
    !(p.le (adjustedUnit p sale) (p.literal 0))

private def eligibleUnits (p : PricePrimitives α) (req : Request α) (sales : List (Sale α)) : List α :=
  (sales.filter (qualified p req)).map (adjustedUnit p)

private theorem units_refine_contract (p : PricePrimitives α) (req : Request α) (sales : List (Sale α)) :
    runtimeAdoptedUnits p req sales = eligibleUnits p req sales := by
  induction sales with
  | nil => rfl
  | cons sale sales ih =>
    have sameUnit : runtimeAdjusted p sale = adjustedUnit p sale := rfl
    have sameAdoption : (runtimeComparable p req sale (runtimeAdjusted p sale)).1 = qualified p req sale := by
      apply Bool.eq_iff_iff.mpr
      rw [adoption_refines_mapped_predicates]
      cases bound : sale.outsideRadius <;> simp [eligible, withinRadius, qualified, bound, sameUnit, and_assoc]
    simp only [runtimeAdoptedUnits, eligibleUnits] at ih ⊢
    rw [List.filterMap_cons, List.filter_cons, sameAdoption, sameUnit, ih]
    by_cases takeSale : qualified p req sale = true
    · simp [takeSale]
    · simp [takeSale]

private def contractPrices (p : PricePrimitives α) (area : α) (ordered : List α) : Prices α :=
  let zero := p.literal 0
  let n := ordered.length
  let atIndex := fun index => ordered[index]?.getD zero
  let hasEvidence := 3 ≤ n
  let unit :=
    if hasEvidence then
      if n % 2 = 1 then atIndex (n / 2)
      else p.roundDigits (p.div (p.add (atIndex (n / 2 - 1)) (atIndex (n / 2))) (p.literal 2)) 4
    else zero
  let toMan := fun price => p.roundDigits (p.mul price area) 2
  let toYen := fun price => p.roundWhole (p.mul price (p.literal 10000))
  let total := if hasEvidence then toMan unit else zero
  let low := if hasEvidence then toMan (atIndex 0) else zero
  let high := if hasEvidence then toMan (ordered.getLastD zero) else zero
  ⟨unit, total, low, high, toYen unit, toYen total, toYen low, toYen high⟩

private def runtimeValuationPrices (p : PricePrimitives α) (req : Request α) (sales : List (Sale α)) :
    Option (Prices α) :=
  if sales.all (fun sale => runtimeFinite p sale (runtimeAdjusted p sale)) then
    some (runtimePrices p req.area (runtimeAdoptedUnits p req sales))
  else none

theorem runtime_valuation_price_refines_contract
    (p : PricePrimitives α) (req : Request α) (sales : List (Sale α))
    (sortPerm : ∀ units, (p.sortUnits units).Perm units) :
    (∀ prices, runtimeValuationPrices p req sales = some prices ↔
      (∀ sale ∈ sales, finiteSale p sale (adjustedUnit p sale)) ∧
        prices = contractPrices p req.area (p.sortUnits (eligibleUnits p req sales))) ∧
    ((p.sortUnits (eligibleUnits p req sales)).length = (eligibleUnits p req sales).length) ∧
    (3 ≤ (eligibleUnits p req sales).length →
      let n := (p.sortUnits (eligibleUnits p req sales)).length
      0 < n ∧ n / 2 - 1 < n ∧ n / 2 < n) := by
  constructor
  · intro prices
    have sameUnit (sale : Sale α) : runtimeAdjusted p sale = adjustedUnit p sale := rfl
    have allFinite :
        (sales.all (fun sale => runtimeFinite p sale (runtimeAdjusted p sale))) = true ↔
          (∀ sale ∈ sales, finiteSale p sale (adjustedUnit p sale)) := by
      simp [List.all_eq_true, sameUnit, finite_iff]
    have samePrice :
        runtimePrices p req.area (runtimeAdoptedUnits p req sales) =
          contractPrices p req.area (p.sortUnits (eligibleUnits p req sales)) := by
      rw [units_refine_contract]
      by_cases enough : 3 ≤ (p.sortUnits (eligibleUnits p req sales)).length
      · simp [runtimePrices, contractPrices, enough, Nat.not_lt.mpr enough]
      · simp [runtimePrices, contractPrices, enough, Nat.lt_of_not_ge enough]
    by_cases valid : (sales.all (fun sale => runtimeFinite p sale (runtimeAdjusted p sale))) = true
    · rw [runtimeValuationPrices, if_pos valid, samePrice]
      exact ⟨fun eq => ⟨allFinite.mp valid, (Option.some.inj eq).symm⟩,
        fun ⟨_, eq⟩ => congrArg some eq.symm⟩
    · have invalid : ¬ (∀ sale ∈ sales, finiteSale p sale (adjustedUnit p sale)) :=
        fun finite => valid (allFinite.mpr finite)
      simp [runtimeValuationPrices, valid, invalid]
  · have sameCount := (sortPerm (eligibleUnits p req sales)).length_eq
    refine ⟨sameCount, ?_⟩
    intro enough
    dsimp
    rw [sameCount]
    have positive := Nat.lt_of_lt_of_le (by decide : 0 < 3) enough
    have center := Nat.div_lt_self positive (by decide : 1 < 2)
    exact ⟨positive, Nat.lt_of_le_of_lt (Nat.sub_le _ _) center, center⟩

theorem runtime_narrative_price_immutability (result : ValuationResult α β)
    (describe : ValuationResult α β → β) :
    (runtimeAttachNarrative result describe).prices = result.prices := by
  rfl

run_cmd do
  let proofs := [
    `runtime_valuation_bitemporal_refines_contract,
    `runtime_valuation_candidate_refines_mapped_predicates,
    `runtime_postgis_candidate_gate_refines_contract,
    `runtime_postgis_raw_radius_refines_contract,
    `runtime_valuation_price_refines_contract,
    `runtime_narrative_price_immutability]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled valuation theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Valuation proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
