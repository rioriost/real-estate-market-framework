import Lean
import GisSpec.Theorems

open Lean

private def requiredProofs : List Name := [
  `GisSpec.thm_bitemporal_no_future_leakage,
  `GisSpec.thm_future_published_sale_excluded,
  `GisSpec.thm_valuation_comparable_soundness,
  `GisSpec.thm_valuation_insufficient_when_below_min_comps,
  `GisSpec.cell_inclusion_exclusion,
  `GisSpec.cell_partition_added_b,
  `GisSpec.cell_added_b_le_b,
  `GisSpec.cell_confidential_zero_disclosure,
  `GisSpec.thm_catchment_inclusion_exclusion,
  `GisSpec.thm_catchment_partition_identity,
  `GisSpec.thm_catchment_added_bounded_by_candidate,
  `GisSpec.thm_release_immutability_and_sod,
  `GisSpec.thm_self_approval_always_rejected,
  `GisSpec.thm_tenant_entitlement_isolation,
  `GisSpec.thm_unauthenticated_tenant_fails_closed,
  `GisSpec.thm_crypto_shred_preserves_valuation,
  `GisSpec.thm_k_anonymity_suppression_gate,
  `GisSpec.thm_fenced_lease_rejects_stale_worker,
  `GisSpec.thm_staging_publish_requires_validated,
  `GisSpec.thm_grounded_ai_never_mutates_price
]

run_cmd do
  let env ← getEnv
  for (name, constant) in env.constants.toList do
    if name.getPrefix == `GisSpec then
      if let .thmInfo _ := constant then
        unless requiredProofs.contains name do
          throwError "GisSpec theorem {name} is not included in the release proof audit"
  let mut report : List (String × Json) := []
  for proof in requiredProofs do
    match env.find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Required theorem {proof} is missing or is not a theorem"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Theorem {proof} depends on an unapproved axiom: {dependency}"
    report := (proof.toString, toJson (axioms.map Name.toString)) :: report
  IO.println (Json.mkObj report).compress
