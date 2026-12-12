/-
  Real Estate Valuation & Trade-Area Catchment GIS — Machine-Checked Theorems
  File: formal/GisSpec/Theorems.lean
  License: MIT
  Complete machine-checked proofs (no incomplete proof placeholders or custom axioms).
-/

import GisSpec.State

namespace GisSpec

-- =============================================================================
-- Theorem 1: Bi-temporal Snapshot Consistency & No Future Information Leakage
-- =============================================================================

theorem thm_bitemporal_no_future_leakage
    (reqTenant subjectZone radiusM : Nat)
    (clk : Clock)
    (sales : List SaleCandidate)
    (s : SaleCandidate)
    (hMem : s ∈ selectEligibleSales reqTenant subjectZone radiusM clk sales) :
    s.txEndDays ≤ clk.asOfDays ∧
    s.publishedDays ≤ clk.knownAtDays ∧
    crossesAsOf s clk.asOfDays = false := by
  unfold selectEligibleSales at hMem
  rw [List.mem_filter] at hMem
  rcases hMem with ⟨_, hElig⟩
  unfold isEligibleSale at hElig
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hElig
  rcases hElig with ⟨⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, hTxEnd⟩, hPub⟩, hNotCross⟩, _⟩, _⟩
  exact ⟨hTxEnd, hPub, hNotCross⟩

/-- Corollary 1b: Any sale published strictly after `knownAtDays` (such as Case E) is never selected. -/
theorem thm_future_published_sale_excluded
    (reqTenant subjectZone radiusM : Nat)
    (clk : Clock)
    (sales : List SaleCandidate)
    (s : SaleCandidate)
    (hFuture : clk.knownAtDays < s.publishedDays) :
    s ∉ selectEligibleSales reqTenant subjectZone radiusM clk sales := by
  intro hMem
  have h := (thm_bitemporal_no_future_leakage reqTenant subjectZone radiusM clk sales s hMem).2.1
  omega

-- =============================================================================
-- Theorem 2: Comparable Selection Soundness, Positive Unit Price & Min-Comps Gate
-- =============================================================================

theorem thm_valuation_comparable_soundness
    (reqTenant subjectZone radiusM : Nat)
    (clk : Clock)
    (sales : List SaleCandidate)
    (s : SaleCandidate)
    (hMem : s ∈ selectEligibleSales reqTenant subjectZone radiusM clk sales) :
    s.tenantId = reqTenant ∧
    s.zone = subjectZone ∧
    s.distanceM ≤ radiusM ∧
    s.verifiedAndEntitled = true ∧
    0 < s.adjustedUnitPrice := by
  unfold selectEligibleSales at hMem
  rw [List.mem_filter] at hMem
  rcases hMem with ⟨_, hElig⟩
  unfold isEligibleSale at hElig
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hElig
  rcases hElig with ⟨⟨⟨⟨⟨⟨⟨hTen, hZone⟩, hDist⟩, _⟩, _⟩, _⟩, hVer⟩, hPos⟩
  exact ⟨hTen, hZone, hDist, hVer, hPos⟩

theorem thm_valuation_insufficient_when_below_min_comps
    (eligibleSales : List SaleCandidate)
    (subjectAreaM2 minComps : Nat)
    (hFew : eligibleSales.length < minComps) :
    evaluateValuation eligibleSales subjectAreaM2 minComps = ValuationOutcome.insufficientEvidence := by
  unfold evaluateValuation
  simp [hFew]

-- =============================================================================
-- Theorem 3: Trade-Area Catchment Inclusion-Exclusion & Deduplication Bounds
-- =============================================================================

theorem cell_inclusion_exclusion (m : MeshCell) :
    cellPopUnion m + cellPopOverlap m = cellPopA m + cellPopB m := by
  unfold cellPopUnion cellPopOverlap cellPopA cellPopB
  cases m.confidential <;> cases m.reachA <;> cases m.reachB <;> simp [Nat.add_comm]

theorem cell_partition_added_b (m : MeshCell) :
    cellPopA m + cellPopAddedB m = cellPopUnion m := by
  unfold cellPopA cellPopAddedB cellPopUnion
  cases m.confidential <;> cases m.reachA <;> cases m.reachB <;> simp

theorem cell_added_b_le_b (m : MeshCell) :
    cellPopAddedB m ≤ cellPopB m := by
  unfold cellPopAddedB cellPopB
  cases m.confidential <;> cases m.reachA <;> cases m.reachB <;> simp

theorem cell_confidential_zero_disclosure (m : MeshCell) (hConf : m.confidential = true) :
    cellPopA m = 0 ∧ cellPopB m = 0 ∧ cellPopOverlap m = 0 ∧ cellPopUnion m = 0 ∧ cellPopAddedB m = 0 := by
  unfold cellPopA cellPopB cellPopOverlap cellPopUnion cellPopAddedB
  simp [hConf]

/-- Grid-wide Inclusion-Exclusion Principle: `pop(A ∪ B) + pop(A ∩ B) = pop(A) + pop(B)`. -/
theorem thm_catchment_inclusion_exclusion (meshes : List MeshCell) :
    totalPopUnion meshes + totalPopOverlap meshes = totalPopA meshes + totalPopB meshes := by
  induction meshes with
  | nil => rfl
  | cons m ms ih =>
    unfold totalPopUnion totalPopOverlap totalPopA totalPopB
    have hCell := cell_inclusion_exclusion m
    omega

/-- Grid-wide Partition Identity: `pop(A) + pop(B \ A) = pop(A ∪ B)`. -/
theorem thm_catchment_partition_identity (meshes : List MeshCell) :
    totalPopA meshes + totalPopAddedB meshes = totalPopUnion meshes := by
  induction meshes with
  | nil => rfl
  | cons m ms ih =>
    unfold totalPopA totalPopAddedB totalPopUnion
    have hCell := cell_partition_added_b m
    omega

/-- Grid-wide Added Population Upper Bound: `pop(B \ A) ≤ pop(B)`. -/
theorem thm_catchment_added_bounded_by_candidate (meshes : List MeshCell) :
    totalPopAddedB meshes ≤ totalPopB meshes := by
  induction meshes with
  | nil => exact Nat.le_refl 0
  | cons m ms ih =>
    unfold totalPopAddedB totalPopB
    have hCell := cell_added_b_le_b m
    omega

-- =============================================================================
-- Theorem 4: Release Immutability & Separation of Duties (SoD)
-- =============================================================================

theorem thm_release_immutability_and_sod
    (releaseFrozen : Bool)
    (creatorId reviewerId : Nat)
    (hApprove : canApproveRun releaseFrozen creatorId reviewerId = true) :
    releaseFrozen = true ∧ creatorId ≠ reviewerId := by
  unfold canApproveRun at hApprove
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at hApprove
  exact hApprove

theorem thm_self_approval_always_rejected
    (releaseFrozen : Bool)
    (actorId : Nat) :
    canApproveRun releaseFrozen actorId actorId = false := by
  unfold canApproveRun
  simp

-- =============================================================================
-- Theorem 5: Tenant & Dataset Entitlement Fail-Closed Isolation
-- =============================================================================

theorem thm_tenant_entitlement_isolation
    (mode : IsolationMode)
    (reqTenantOpt : Option Nat)
    (featureTenant entitledMaxZoom requestedZoom : Nat)
    (hAccess : canAccessFeature mode reqTenantOpt featureTenant entitledMaxZoom requestedZoom = true) :
    reqTenantOpt = some featureTenant ∧ requestedZoom ≤ entitledMaxZoom := by
  unfold canAccessFeature at hAccess
  cases reqTenantOpt with
  | none => contradiction
  | some reqTenant =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hAccess
    rcases hAccess with ⟨hEq, hZoom⟩
    subst hEq
    exact ⟨rfl, hZoom⟩

theorem thm_unauthenticated_tenant_fails_closed
    (mode : IsolationMode)
    (featureTenant entitledMaxZoom requestedZoom : Nat) :
    canAccessFeature mode none featureTenant entitledMaxZoom requestedZoom = false := by
  rfl

-- =============================================================================
-- Theorem 6: Crypto-Shredding Preserves Immutable Valuation Price (GIS-03)
-- =============================================================================

theorem thm_crypto_shred_preserves_valuation (r : ShreddedValuationRecord) :
    (cryptoShredRecord r).referencePriceYen = r.referencePriceYen ∧
    (cryptoShredRecord r).piiKeyPresent = false := by
  unfold cryptoShredRecord
  exact ⟨rfl, rfl⟩

-- =============================================================================
-- Theorem 7: Fabric OneLake k-Anonymity Suppression Gate k >= 10 (GIS-06)
-- =============================================================================

theorem thm_k_anonymity_suppression_gate
    (sampleCount medianPrice : Nat)
    (hSmall : sampleCount < 10) :
    publishKAnonymousStat sampleCount medianPrice = none := by
  unfold publishKAnonymousStat
  simp [hSmall]

-- =============================================================================
-- Theorem 8: Lease Fencing Token Rejects Stale Worker Completion (GIS-11)
-- =============================================================================

theorem thm_fenced_lease_rejects_stale_worker
    (currentFenceToken workerFenceToken : Nat)
    (hStale : workerFenceToken < currentFenceToken) :
    canCommitFencedJob currentFenceToken workerFenceToken = false := by
  unfold canCommitFencedJob
  simp only [Bool.and_eq_false_imp, decide_eq_true_eq]
  intro _
  exact decide_eq_false (Nat.ne_of_lt hStale)

-- =============================================================================
-- Theorem 9: Dataset Staging Requires Validated State Before Publish (GIS-12)
-- =============================================================================

theorem thm_staging_publish_requires_validated
    (stage : ReleaseStage)
    (hPub : canPublishRelease stage = true) :
    stage = ReleaseStage.validated := by
  cases stage <;> simp [canPublishRelease] at hPub ⊢

-- =============================================================================
-- Theorem 10: Grounded AI Narrative Never Mutates Deterministic Price (GIS-14)
-- =============================================================================

theorem thm_grounded_ai_never_mutates_price (priceYen : Nat) :
    (attachGroundedNarrative priceYen).referencePriceYen = priceYen := by
  rfl

end GisSpec
