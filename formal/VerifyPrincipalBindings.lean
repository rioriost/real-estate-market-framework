import Lean

open Lean

private structure JwtClaimFacts where
  issuerConfigured : Bool
  audienceConfigured : Bool
  issuerMatches : Bool
  audiencesList : Bool
  audienceMatches : Bool
  expiryInt : Bool
  expired : Bool
  hasStart : Bool
  startInt : Bool
  startsLater : Bool

private structure SignedPrincipalFacts where
  tenantText : Bool
  tenantNonblank : Bool
  actorText : Bool
  actorNonblank : Bool

private structure PrincipalHints where
  headerTenant : String
  bodyTenant : String
  queryTenant : String
  headerActor : String
  bodyActor : String
  headerRole : String
  bodyRole : String

private structure HintLists where
  tenant : List String
  actor : List String
  role : List String

-- PRINCIPAL_RUNTIME_DECLARATIONS

private def noConflicts (hints : List String) (allowed : String → Bool) : Bool :=
  !(hints.any fun hint => (hint != "") && !(allowed hint))

private theorem noConflicts_iff (hints : List String) (allowed : String → Bool) :
    noConflicts hints allowed = true ↔ ∀ hint ∈ hints, hint = "" ∨ allowed hint = true := by
  induction hints with
  | nil => simp [noConflicts]
  | cons hint rest ih =>
    by_cases empty : hint = "" <;> cases accepted : allowed hint <;>
      simp_all [noConflicts, List.any_cons, ← Bool.not_eq_true]

private def bindingAccepted (f : SignedPrincipalFacts) (h : PrincipalHints) (tenant actor : String)
    (roles : List String) : Bool :=
  let hints := runtimePrincipalHints h
  !runtimePrincipalMalformed f &&
    noConflicts hints.tenant (· == tenant) &&
    noConflicts hints.actor (· == actor) &&
    noConflicts hints.role roles.contains

theorem runtime_principal_claims_refine_contract (j : JwtClaimFacts)
    (f : SignedPrincipalFacts) (h : PrincipalHints) (tenant actor : String) (roles : List String) :
    runtimeJwtFailures j = [
      !j.issuerConfigured || !j.audienceConfigured || !j.issuerMatches || !j.audiencesList || !j.audienceMatches,
      !j.expiryInt || j.expired, j.hasStart && (!j.startInt || j.startsLater)] ∧
    runtimeRecognizedRoles =
      ["ANALYST", "COMPLIANCE_AUDITOR", "LICENSED_APPRAISER", "PLATFORM_ADMIN",
       "PRIVACY_OFFICER", "TENANT_ADMIN", "VIEWER"] ∧
    (bindingAccepted f h tenant actor roles = true ↔
      (f.tenantText = true ∧ f.tenantNonblank = true ∧ f.actorText = true ∧ f.actorNonblank = true) ∧
      (∀ hint ∈ [h.headerTenant, h.bodyTenant, h.queryTenant], hint = "" ∨ hint = tenant) ∧
      (∀ hint ∈ [h.headerActor, h.bodyActor], hint = "" ∨ hint = actor) ∧
      (∀ hint ∈ [h.headerRole, h.bodyRole], hint = "" ∨ hint ∈ roles)) := by
  refine ⟨rfl, rfl, ?_⟩
  rcases f with ⟨a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;>
    simp [bindingAccepted, runtimePrincipalMalformed, runtimePrincipalHints, Bool.and_eq_true,
      noConflicts_iff, and_assoc]

theorem runtime_principal_tenant_fails_closed (f : SignedPrincipalFacts)
    (strict authorizationPresented hasTenant : Bool) :
    ((f.tenantText = false ∨ f.tenantNonblank = false) → runtimePrincipalMalformed f = true) ∧
    runtimeDemoTenantRejected strict authorizationPresented true false = true ∧
    (strict = true → runtimeDemoTenantRejected strict authorizationPresented true hasTenant = true) := by
  constructor
  · rintro (h | h) <;> simp [runtimePrincipalMalformed, h]
  constructor
  · cases strict <;> cases authorizationPresented <;> rfl
  · intro h
    simp [runtimeDemoTenantRejected, h]

run_cmd do
  let proofs := [`runtime_principal_claims_refine_contract, `runtime_principal_tenant_fails_closed]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled principal theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Principal proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
