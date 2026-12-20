import Lean

open Lean

private structure RelationName where
  schema : String
  name : String
  deriving DecidableEq

private structure Publication where
  name : String
  allTables : Bool
  namespaces : List Nat
  tables : List RelationName

private def snapshot : RelationName := ⟨"gis_core", "fabric_sales_snapshot"⟩

private inductive ScopeCheck where
  | explicitTables
  | noNamespaces
  | snapshotOnly

private def requiredChecks : List ScopeCheck := [.explicitTables, .noNamespaces, .snapshotOnly]

private def singleSnapshot (tables : List RelationName) : Bool :=
  tables.length == 1 && tables.all (fun table => decide (table = snapshot))

private def ScopeCheck.holds (p : Publication) : ScopeCheck → Bool
  | .explicitTables => !p.allTables
  | .noNamespaces => p.namespaces.isEmpty
  | .snapshotOnly => singleSnapshot p.tables

private def accepts (selected : Option String) (catalog : List Publication) : Bool :=
  match selected with
  | none => false
  | some name => catalog.any (fun p => decide (p.name = name) && requiredChecks.all (ScopeCheck.holds p))

private theorem singleton_snapshot (tables : List RelationName) :
    singleSnapshot tables = true ↔ tables = [snapshot] := by
  cases tables with
  | nil => simp [singleSnapshot]
  | cons head tail => cases tail <;> simp [singleSnapshot]

private theorem holds_iff (p : Publication) :
    requiredChecks.all (ScopeCheck.holds p) = true ↔
    p.allTables = false ∧ p.namespaces = [] ∧ p.tables = [snapshot] := by
  simp only [requiredChecks, List.all_cons, List.all_nil, Bool.and_true, ScopeCheck.holds,
    Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_iff, singleton_snapshot]

theorem fabric_publication_scope_refines_contract (selected : Option String) (catalog : List Publication) :
    accepts selected catalog = true ↔
      ∃ name p, selected = some name ∧ p ∈ catalog ∧ p.name = name ∧
        p.allTables = false ∧ p.namespaces = [] ∧ p.tables = [⟨"gis_core", "fabric_sales_snapshot"⟩] := by
  cases selected with
  | none => simp [accepts]
  | some name =>
    simp only [accepts, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, holds_iff, Option.some.injEq]
    constructor
    · rintro ⟨p, hMem, hName, hAll, hNamespaces, hTables⟩
      exact ⟨name, p, rfl, hMem, hName, hAll, hNamespaces, hTables⟩
    · rintro ⟨_, p, rfl, hMem, hName, hAll, hNamespaces, hTables⟩
      exact ⟨p, hMem, hName, hAll, hNamespaces, hTables⟩

private def ScopeCheck.sql : ScopeCheck → List String
  | .explicitTables => ["      AND NOT p.puballtables"]
  | .noNamespaces =>
      ["      AND NOT EXISTS (SELECT FROM pg_catalog.pg_publication_namespace n WHERE n.pnpubid = p.oid)"]
  | .snapshotOnly => [
      "      AND (",
      s!"          SELECT count(*) = 1 AND bool_and(t.schemaname = '{snapshot.schema}' AND t.tablename = '{snapshot.name}')",
      "          FROM pg_catalog.pg_publication_tables t",
      "          WHERE t.pubname = p.pubname",
      "      )"]

private def script : String :=
  String.intercalate "\n" ([
    "\\set ON_ERROR_STOP on",
    "\\if :{?fabric_publication}",
    "SELECT EXISTS (",
    "    SELECT FROM pg_catalog.pg_publication p",
    "    WHERE p.pubname::text = :'fabric_publication'"
  ] ++ requiredChecks.flatMap ScopeCheck.sql ++ [
    ") AS fabric_snapshot_only",
    "\\gset",
    "\\else",
    "\\set fabric_snapshot_only false",
    "\\endif",
    "",
    "\\if :fabric_snapshot_only",
    "SELECT 'PASS' AS fabric_publication_scope;",
    "\\else",
    "DO $$ BEGIN RAISE EXCEPTION 'FABRIC_PUBLICATION_NOT_SNAPSHOT_ONLY'; END $$;",
    "\\endif",
    ""
  ])

run_cmd do
  let proof := `fabric_publication_scope_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled Fabric publication theorem {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Fabric publication proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj [(proof.toString, toJson (axioms.map Name.toString))]),
    ("program", toJson script)]).compress
