import Lean

open Lean

/- The renderer supplies typed declarations from the compiled inline ARM templates and
   the shipped parameters file. The proof does not model an Azure deployment: absence
   of an ACL declaration is not a private-network guarantee; public HTTPS ingress
   and the stamp's Allow/AzureServices ACLs are intentional static facts. Fabric is
   external intent only. Live network reachability, RLS, provider defaults, existing
   resources/connectors, azd substitutions, and other templates are outside scope. -/

private inductive Predicate where
  | literal (value : Bool)
  | flag (name : String)
  | modeEq (value : String)
  | neg (term : Predicate)
  | both (left right : Predicate)
  | either (left right : Predicate)

private def Predicate.eval (mode : String) (flags : String → Bool) : Predicate → Bool
  | .literal value => value
  | .flag name => flags name
  | .modeEq value => mode == value
  | .neg term => !(eval mode flags term)
  | .both left right => eval mode flags left && eval mode flags right
  | .either left right => eval mode flags left || eval mode flags right

private inductive ExportText where
  | literal (value : String)
  | mode
  | localFqdn
  | choose (test : Predicate) (yes no : ExportText)

private def ExportText.eval (mode : String) (flags : String → Bool) (fqdn : String) : ExportText → String
  | .literal value => value
  | .mode => mode
  | .localFqdn => fqdn
  | .choose test yes no =>
    if test.eval mode flags then eval mode flags fqdn yes else eval mode flags fqdn no

private structure Database where
  defaultDeploy : Bool
  rootInput : Predicate
  guard : Predicate
  fqdn : ExportText

private structure ResourceNetwork where
  blobPublic : Bool
  storageSharedKey : Bool
  storageDefaultOAuth : Bool
  storageTls : String
  storageHttpsOnly : Bool
  vaultRBAC : Bool
  vaultSoftDelete : Bool
  vaultPurgeProtection : Bool
  postgresVersion : String
  postgresEntraAuth : String
  postgresPasswordAuth : String
  postgresAvailability : String
  storageAcl : Option (String × String)
  vaultAcl : Option (String × String)

private structure Ingress where
  app : String
  external : Bool
  allowInsecure : Bool
  targetPort : Nat
  transport : String

-- DEPLOYMENT_RUNTIME_DECLARATIONS

private def declaredNetwork (acl : Option (String × String)) : ResourceNetwork where
  blobPublic := false
  storageSharedKey := false
  storageDefaultOAuth := true
  storageTls := "TLS1_2"
  storageHttpsOnly := true
  vaultRBAC := true
  vaultSoftDelete := true
  vaultPurgeProtection := true
  postgresVersion := "17"
  postgresEntraAuth := "Enabled"
  postgresPasswordAuth := "Disabled"
  postgresAvailability := "ZoneRedundant"
  storageAcl := acl
  vaultAcl := acl

private def postgresFlag := "deployPostgresFlexibleServer"

private def activeDatabase (mode : String) (flags : String → Bool) (gate : Predicate)
    (db : Database) : Bool :=
  gate.eval mode flags &&
    db.guard.eval mode (fun name => if name = postgresFlag then db.rootInput.eval mode flags else flags name)

private def databaseContract (db : Database) (mode : String) (flags : String → Bool) (fqdn : String) : Prop :=
  db.defaultDeploy = false ∧
  db.rootInput.eval mode flags = flags postgresFlag ∧
  db.guard.eval mode flags = flags postgresFlag ∧
  db.fqdn.eval mode flags fqdn = (if flags postgresFlag then fqdn else "")

theorem deployment_isolation_refines_contract (mode : String) (flags : String → Bool) :
    runtimeIsolationDefault = "DEPLOYMENT_STAMP" ∧
    runtimeIsolationConfigured = runtimeIsolationDefault ∧
    (mode ∈ runtimeIsolationAllowed ↔ mode = "DEPLOYMENT_STAMP" ∨ mode = "SHARED_RLS") ∧
    runtimeSelectedMode.eval mode flags "" = mode ∧
    runtimeStampGuard.eval mode flags = (mode == "DEPLOYMENT_STAMP") ∧
    runtimeSharedGuard.eval mode flags = (mode == "SHARED_RLS") ∧
    !(runtimeStampGuard.eval mode flags && runtimeSharedGuard.eval mode flags) = true ∧
    (∀ defaults ∈ runtimeApiIsolationDefaults, defaults = ["DEPLOYMENT_STAMP"]) ∧
    runtimeSharedRlsClaim = "NOT_VERIFIED_BY_ARM" := by
  by_cases h : mode = "DEPLOYMENT_STAMP" <;>
    simp [runtimeIsolationDefault, runtimeIsolationConfigured, runtimeIsolationAllowed,
      runtimeSelectedMode, runtimeStampGuard, runtimeSharedGuard, runtimeApiIsolationDefaults, runtimeSharedRlsClaim,
      Predicate.eval, ExportText.eval, h, or_comm]

theorem deployment_network_refines_contract (mode : String) (flags : String → Bool) (fqdn : String) :
    runtimeStampNetwork = declaredNetwork (some ("Allow", "AzureServices")) ∧
    runtimeSharedNetwork = declaredNetwork none ∧
    runtimeStampVnet = (["10.40.0.0/16"], [("snet-aca", "10.40.1.0/24"), ("snet-horizondb", "10.40.2.0/24")]) ∧
    runtimeStampIngress = [⟨"gis-api", true, false, 8000, "auto"⟩, ⟨"gis-web", true, false, 8080, "auto"⟩] ∧
    runtimeProviderNetworkOverrides = [] ∧
    runtimePostgresDefault = false ∧ runtimePostgresConfigured = false ∧
    databaseContract runtimeStampDatabase mode flags fqdn ∧
    databaseContract runtimeSharedDatabase mode flags fqdn ∧
    activeDatabase mode flags runtimeStampGuard runtimeStampDatabase =
      ((mode == "DEPLOYMENT_STAMP") && flags postgresFlag) ∧
    activeDatabase mode flags runtimeSharedGuard runtimeSharedDatabase =
      ((mode == "SHARED_RLS") && flags postgresFlag) := by
  simp [runtimeStampNetwork, runtimeSharedNetwork, declaredNetwork, runtimeStampVnet, runtimeStampIngress,
    runtimeProviderNetworkOverrides, runtimePostgresDefault, runtimePostgresConfigured,
    databaseContract, activeDatabase, postgresFlag,
    runtimeStampDatabase, runtimeSharedDatabase, runtimeStampGuard, runtimeSharedGuard, Predicate.eval, ExportText.eval]

theorem deployment_export_refines_contract (mode : String) (flags : String → Bool) :
    runtimeFabricDefault = false ∧ runtimeFabricConfigured = false ∧
    runtimeFabricEnabled.eval mode flags = false ∧
    runtimeFabricRequested.eval mode flags = ((mode == "DEPLOYMENT_STAMP") && flags "enableFabricMirroring") ∧
    runtimeFabricDeclarations =
      ["outputs.fabricMirroringEnabled", "outputs.fabricMirroringRequested", "parameters.enableFabricMirroring"] ∧
    runtimeFabricParameterReads = ["outputs.fabricMirroringRequested.value"] ∧
    runtimeRootResourceTypes = [
      "microsoft.resources/deployments", "microsoft.resources/deployments", "microsoft.resources/resourcegroups"] ∧
    runtimeStampResourceTypes = [
      "microsoft.app/containerapps", "microsoft.app/containerapps", "microsoft.app/managedenvironments",
      "microsoft.authorization/roleassignments", "microsoft.containerregistry/registries",
      "microsoft.dbforpostgresql/flexibleservers", "microsoft.insights/components",
      "microsoft.insights/diagnosticsettings", "microsoft.keyvault/vaults",
      "microsoft.managedidentity/userassignedidentities", "microsoft.managedidentity/userassignedidentities",
      "microsoft.network/virtualnetworks", "microsoft.operationalinsights/workspaces",
      "microsoft.resources/deployments", "microsoft.resources/deployments", "microsoft.storage/storageaccounts"] ∧
    runtimeSharedResourceTypes = [
      "microsoft.dbforpostgresql/flexibleservers", "microsoft.keyvault/vaults",
      "microsoft.managedidentity/userassignedidentities", "microsoft.storage/storageaccounts"] := by
  simp [runtimeFabricDefault, runtimeFabricConfigured, runtimeFabricEnabled, runtimeFabricRequested, Predicate.eval,
    runtimeFabricDeclarations, runtimeFabricParameterReads, runtimeRootResourceTypes, runtimeStampResourceTypes,
    runtimeSharedResourceTypes, Bool.and_comm]

run_cmd do
  let proofs := [`deployment_isolation_refines_contract, `deployment_network_refines_contract,
    `deployment_export_refines_contract]
  let entries ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled deployment theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Deployment proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj entries).compress
