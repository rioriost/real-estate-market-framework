/-
  Real Estate Valuation & Trade-Area Catchment GIS — Formal State & Transitions
  File: formal/GisSpec/State.lean
  License: MIT
-/

namespace GisSpec

/-- Multi-tenant isolation mode: Deployment Stamps (default) or Shared Cluster + RLS (selectable). -/
inductive IsolationMode where
  | deploymentStamp
  | sharedRls
  deriving DecidableEq, Repr

/-- Bi-temporal clock: `asOfDays` (valuation effective date) and `knownAtDays` (information cutoff date). -/
structure Clock where
  asOfDays : Nat
  knownAtDays : Nat
  deriving DecidableEq, Repr

/-- Candidate comparable sale record. -/
structure SaleCandidate where
  saleId : String
  tenantId : Nat
  zone : Nat
  distanceM : Nat
  txStartDays : Nat
  txEndDays : Nat
  publishedDays : Nat
  adjustedUnitPrice : Nat
  verifiedAndEntitled : Bool
  deriving DecidableEq, Repr

/-- Checks whether an uncertain multi-day (e.g., quarterly) transaction interval straddles `asOfDays`. -/
def crossesAsOf (s : SaleCandidate) (asOfDays : Nat) : Bool :=
  decide (s.txStartDays ≤ asOfDays ∧ asOfDays < s.txEndDays)

/-- Predicate for selecting a valid comparable sale under bitemporal, spatial, zoning, and entitlement rules. -/
def isEligibleSale
    (reqTenant : Nat)
    (subjectZone : Nat)
    (radiusM : Nat)
    (clk : Clock)
    (s : SaleCandidate) : Bool :=
  decide (s.tenantId = reqTenant) &&
  decide (s.zone = subjectZone) &&
  decide (s.distanceM ≤ radiusM) &&
  decide (s.txEndDays ≤ clk.asOfDays) &&
  decide (s.publishedDays ≤ clk.knownAtDays) &&
  !(crossesAsOf s clk.asOfDays) &&
  s.verifiedAndEntitled &&
  decide (0 < s.adjustedUnitPrice)

/-- Filters candidate sales to those eligible under the bitemporal and spatial rules. -/
def selectEligibleSales
    (reqTenant : Nat)
    (subjectZone : Nat)
    (radiusM : Nat)
    (clk : Clock)
    (sales : List SaleCandidate) : List SaleCandidate :=
  sales.filter (isEligibleSale reqTenant subjectZone radiusM clk)

/-- Outcomes of the shipped evaluator's comparisons, before choosing an exclusion reason. -/
structure ComparableFailures where
  outsideRadius : Bool
  zoneMismatch : Bool
  landTypeMismatch : Bool
  midTransaction : Bool
  txAfterAsOf : Bool
  publishedAfterKnownAt : Bool
  lowPrecision : Bool
  nonPositivePrice : Bool

/-- The earliest applicable exclusion wins. No exclusion means the record is adopted. -/
def comparableDecision (f : ComparableFailures) : Bool × String :=
  let exclusions := [
    (f.outsideRadius, "EXCLUDED_OUTSIDE_RADIUS"),
    (f.zoneMismatch, "EXCLUDED_ZONE_MISMATCH"),
    (f.landTypeMismatch, "EXCLUDED_LAND_TYPE_MISMATCH"),
    (f.midTransaction, "EXCLUDED_MID_TRANSACTION"),
    (f.txAfterAsOf, "EXCLUDED_TX_AFTER_AS_OF"),
    (f.publishedAfterKnownAt, "EXCLUDED_PUBLISHED_AFTER_KNOWN_AT"),
    (f.lowPrecision, "EXCLUDED_LOW_PRECISION"),
    (f.nonPositivePrice, "EXCLUDED_NON_POSITIVE_PRICE")]
  match exclusions.find? Prod.fst with
  | some (_, reason) => (false, reason)
  | none => (true, "ADOPTED")

/-- Outcome of a comparable-sales land valuation run. -/
inductive ValuationOutcome where
  | insufficientEvidence
  | completed (referencePriceYen : Nat)
  deriving DecidableEq, Repr

/-- Inserts a natural number into a sorted list (ascending). -/
def insertSorted (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insertSorted x ys

/-- Deterministic insertion sort for unit prices. -/
def sortNatList : List Nat → List Nat
  | [] => []
  | x :: xs => insertSorted x (sortNatList xs)

/-- Deterministic median unit price calculation (scaled by 1, or average of two middle elements). -/
def medianUnitPrice (sortedPrices : List Nat) : Nat :=
  let n := sortedPrices.length
  if n == 0 then 0
  else if n % 2 == 1 then
    sortedPrices.getD (n / 2) 0
  else
    let a := sortedPrices.getD (n / 2 - 1) 0
    let b := sortedPrices.getD (n / 2) 0
    (a + b) / 2

/-- Evaluates land reference price given eligible sales, subject area, and minimum comparable threshold. -/
def evaluateValuation
    (eligibleSales : List SaleCandidate)
    (subjectAreaM2 : Nat)
    (minComps : Nat) : ValuationOutcome :=
  if eligibleSales.length < minComps then
    ValuationOutcome.insufficientEvidence
  else
    let prices := sortNatList (eligibleSales.map (fun s => s.adjustedUnitPrice))
    let med := medianUnitPrice prices
    ValuationOutcome.completed (med * subjectAreaM2)

/-- Statistical mesh cell for trade-area catchment analysis. -/
structure MeshCell where
  meshId : String
  pop : Nat
  reachA : Bool
  reachB : Bool
  confidential : Bool
  deriving DecidableEq, Repr

/-- Population of cell `m` covered by existing store network `A` (0 if confidential). -/
def cellPopA (m : MeshCell) : Nat :=
  if m.confidential then 0 else if m.reachA then m.pop else 0

/-- Population of cell `m` covered by candidate site `B` (0 if confidential). -/
def cellPopB (m : MeshCell) : Nat :=
  if m.confidential then 0 else if m.reachB then m.pop else 0

/-- Population of cell `m` covered by both `A` and `B` (`A ∩ B`). -/
def cellPopOverlap (m : MeshCell) : Nat :=
  if m.confidential then 0 else if m.reachA && m.reachB then m.pop else 0

/-- Population of cell `m` covered by `A` or `B` (`A ∪ B`). -/
def cellPopUnion (m : MeshCell) : Nat :=
  if m.confidential then 0 else if m.reachA || m.reachB then m.pop else 0

/-- Newly added population of cell `m` reached only by candidate `B` (`B \ A`). -/
def cellPopAddedB (m : MeshCell) : Nat :=
  if m.confidential then 0 else if (!m.reachA) && m.reachB then m.pop else 0

/-- Total population reached by existing store network `A`. -/
def totalPopA : List MeshCell → Nat
  | [] => 0
  | m :: ms => cellPopA m + totalPopA ms

/-- Total population reached by candidate site `B`. -/
def totalPopB : List MeshCell → Nat
  | [] => 0
  | m :: ms => cellPopB m + totalPopB ms

/-- Total overlapping population (`A ∩ B`). -/
def totalPopOverlap : List MeshCell → Nat
  | [] => 0
  | m :: ms => cellPopOverlap m + totalPopOverlap ms

/-- Total union population (`A ∪ B`). -/
def totalPopUnion : List MeshCell → Nat
  | [] => 0
  | m :: ms => cellPopUnion m + totalPopUnion ms

/-- Total newly added population (`B \ A`). -/
def totalPopAddedB : List MeshCell → Nat
  | [] => 0
  | m :: ms => cellPopAddedB m + totalPopAddedB ms

/-- Separation-of-Duties (SoD) and frozen-release gate for approving an analysis run. -/
def canApproveRun (releaseFrozen : Bool) (creatorId reviewerId : Nat) : Bool :=
  releaseFrozen && !(decide (creatorId = reviewerId))

/-- Fail-closed tenant and dataset-entitlement access gate across Deployment Stamps and Shared RLS. -/
def canAccessFeature
    (_mode : IsolationMode)
    (reqTenantOpt : Option Nat)
    (featureTenant : Nat)
    (entitledMaxZoom : Nat)
    (requestedZoom : Nat) : Bool :=
  match reqTenantOpt with
  | none => false
  | some reqTenant =>
      decide (reqTenant = featureTenant) && decide (requestedZoom ≤ entitledMaxZoom)

/-- Crypto-shredded PII vault entry state (`GIS-03`): valuation run output is decoupled from PII key presence. -/
structure ShreddedValuationRecord where
  referencePriceYen : Nat
  piiKeyPresent : Bool
  deriving DecidableEq, Repr

def cryptoShredRecord (r : ShreddedValuationRecord) : ShreddedValuationRecord :=
  { r with piiKeyPresent := false }

/-- Fabric OneLake k-anonymity suppression gate (`GIS-06`): suppresses aggregates with `sampleCount < 10`. -/
def publishKAnonymousStat (sampleCount : Nat) (medianPrice : Nat) : Option Nat :=
  if sampleCount < 10 then none else some medianPrice

/-- Lease-fenced async worker commit gate (`GIS-11`): accepts completion iff worker fence token matches current job fence token. -/
def canCommitFencedJob (currentFenceToken workerFenceToken : Nat) : Bool :=
  decide (0 < currentFenceToken) && decide (workerFenceToken = currentFenceToken)

/-- Job lease fields after decoding DB NULLs and normalizing timestamps to a common order. -/
structure RuntimeJobLease where
  status : String
  attempt : Option String
  deadline : Option Int

def RuntimeJobLease.matchesAttempt (lease : RuntimeJobLease) (provided : Option String) : Bool :=
  match provided with
  | none => false
  | some token => decide (lease.attempt = some token)

def RuntimeJobLease.liveAt (lease : RuntimeJobLease) (now : Int) : Bool :=
  match lease.deadline with
  | none => false
  | some deadline => decide (now < deadline)

def RuntimeJobLease.completionAllowed (lease : RuntimeJobLease) (token : String) (now : Int) : Prop :=
  lease.status = "running" ∧ lease.attempt = some token ∧
    ∃ deadline, lease.deadline = some deadline ∧ now < deadline

/-- Identifiers for the stored request payload and kind, after backend-specific decoding. -/
structure JobRequestIdentity where
  kind : Option String
  payload : Option String
  deriving DecidableEq

inductive JobEnqueueOutcome where
  | insert | replay | conflict

/-- Dataset staging release lifecycle (`GIS-12`). -/
inductive ReleaseStage where
  | staged
  | validated
  | published
  | rejected
  deriving DecidableEq, Repr

def canPublishRelease (stage : ReleaseStage) : Bool :=
  match stage with
  | ReleaseStage.validated => true
  | _ => false

/-- Grounded AI narrative generator wrapper (`GIS-14`): attaches narrative without mutating deterministic valuation price. -/
structure GroundedValuationOutput where
  referencePriceYen : Nat
  narrativeAttached : Bool
  deriving DecidableEq, Repr

def attachGroundedNarrative (priceYen : Nat) : GroundedValuationOutput :=
  { referencePriceYen := priceYen, narrativeAttached := true }

end GisSpec
