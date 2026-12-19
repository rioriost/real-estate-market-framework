import Lean

open Lean

private structure Scope where
  release : String
  region : String
  deriving DecidableEq

private structure MeshRow where
  scope : Scope
  code : String
  gridRow : Int
  gridCol : Int
  geometry : String
  confidential : Bool
  population : Option Int
  households : Option Int

private structure VisibleMesh where
  code : String
  gridRow : Int
  gridCol : Int
  population : Option Int
  households : Option Int
  geometry : String

private inductive RowCheck where
  | requestedScope | entitlement

private def requiredChecks : List RowCheck := [.requestedScope, .entitlement]

private def RowCheck.holds (m : MeshRow) (requested : Scope) (entitled : Bool) : RowCheck → Bool
  | .requestedScope => decide (m.scope = requested)
  | .entitlement => entitled

private def redactConfidential : Bool := true

private def visibleCount (confidential : Bool) (stored : Option Int) : Option Int :=
  if redactConfidential && confidential then none else stored

private def readMesh (m : MeshRow) (requested : Scope) (entitled : Bool) : Option VisibleMesh :=
  if requiredChecks.all (RowCheck.holds m requested entitled) then
    some ⟨m.code, m.gridRow, m.gridCol, visibleCount m.confidential m.population,
      visibleCount m.confidential m.households, m.geometry⟩
  else
    none

private inductive Column where
  | releaseId | regionCode | meshCode | geom | population | households | suppressionSymbol
  deriving DecidableEq

private def Column.sql : Column → String
  | .releaseId => "release_id"
  | .regionCode => "region_code"
  | .meshCode => "mesh_code"
  | .geom => "geom"
  | .population => "population"
  | .households => "households"
  | .suppressionSymbol => "suppression_symbol"

private def directlyGranted : List Column := [.releaseId, .regionCode, .meshCode, .geom]

private def restrictedColumns : List Column := [.population, .households, .suppressionSymbol]

theorem mesh_count_visibility_refines_contract (m : MeshRow) (requested : Scope) (entitled : Bool) :
    (m.scope = requested ∧ entitled = true →
      readMesh m requested entitled =
        if m.confidential then some ⟨m.code, m.gridRow, m.gridCol, none, none, m.geometry⟩
        else some ⟨m.code, m.gridRow, m.gridCol, m.population, m.households, m.geometry⟩) ∧
    (m.scope ≠ requested ∨ entitled = false → readMesh m requested entitled = none) ∧
    (restrictedColumns = [.population, .households, .suppressionSymbol]) ∧
    (∀ col, col ∈ restrictedColumns → col ∉ directlyGranted) := by
  have allowed : requiredChecks.all (RowCheck.holds m requested entitled) = true ↔
      m.scope = requested ∧ entitled = true := by
    simp [requiredChecks, RowCheck.holds, Bool.and_eq_true]
  refine ⟨?_, ?_, rfl, ?_⟩
  · intro authorized
    cases hc : m.confidential <;> simp [readMesh, visibleCount, redactConfidential, allowed.mpr authorized, hc]
  · intro denied
    have cannotRead : ¬ requiredChecks.all (RowCheck.holds m requested entitled) = true := by
      intro h
      rcases denied with different | absent
      · exact different (allowed.mp h).1
      · have present := (allowed.mp h).2
        rw [absent] at present
        contradiction
    simp [readMesh, cannotRead]
  · intro col
    cases col <;> decide

private def countProjection (col : Column) : String :=
  if redactConfidential then s!"           CASE WHEN NOT m.is_confidential THEN m.{col.sql} END"
  else s!"           m.{col.sql}"

private def RowCheck.sql : RowCheck → String
  | .requestedScope => "m.release_id = p_release_id AND m.region_code = p_region_code"
  | .entitlement => "gis_core.has_region_entitlement(p_release_id, p_region_code)"

private def whereSql (checks : List RowCheck) : String :=
  if checks.isEmpty then ""
  else "     WHERE " ++ String.intercalate "\n       AND " (checks.map RowCheck.sql) ++ ";"

private def columnsSql (columns : List Column) : String :=
  String.intercalate ", " (columns.map Column.sql)

private def script : String :=
  String.intercalate "\n" [
    "CREATE FUNCTION gis_core.read_entitled_mesh(p_release_id TEXT, p_region_code TEXT)",
    "RETURNS TABLE (mesh_code TEXT, grid_row INTEGER, grid_col INTEGER, population INTEGER, households INTEGER, geom geometry)",
    "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$",
    "    SELECT m.mesh_code, m.grid_row, m.grid_col,",
    countProjection .population ++ ",",
    countProjection .households ++ ", m.geom",
    "      FROM gis_core.mesh_stat m",
    whereSql requiredChecks,
    "$$;",
    "",
    "REVOKE ALL ON FUNCTION gis_core.read_entitled_mesh(TEXT, TEXT) FROM PUBLIC;",
    "GRANT EXECUTE ON FUNCTION gis_core.read_entitled_mesh(TEXT, TEXT) TO gis_app_role;",
    "",
    "REVOKE SELECT ON gis_core.mesh_stat FROM PUBLIC, gis_app_role;",
    s!"REVOKE SELECT ({columnsSql restrictedColumns}) ON gis_core.mesh_stat FROM PUBLIC, gis_app_role;",
    s!"GRANT SELECT ({columnsSql directlyGranted}) ON gis_core.mesh_stat TO gis_app_role;",
    ""
  ]

run_cmd do
  let proof := `mesh_count_visibility_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled mesh count theorem {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Mesh count proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj [(proof.toString, toJson (axioms.map Name.toString))]),
    ("program", toJson script)]).compress
