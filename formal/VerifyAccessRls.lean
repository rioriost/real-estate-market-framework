import Lean

open Lean

namespace AccessRls

private structure Request where
  tenantSetting : Option String
  release : Option String
  region : Option String
  purpose : Option String
  zoom : Option Int

private structure Grant where
  tenant : String
  release : String
  regions : List (Option String)
  expires : Int
  maxZoom : Int
  exportAllowed : Bool

private structure Release where
  id : String
  frozen : Bool

private def present (setting : Option String) : Option String :=
  if setting == some "" then none else setting

private inductive Check where
  | tenant | release | frozen | region | expiry | zoom | purpose

private def checks : List Check := [.tenant, .release, .frozen, .region, .expiry, .zoom, .purpose]

-- A SQL WHERE retains only TRUE. A NULL array element cannot witness ANY (text equality).
private def Check.passes (q : Request) (g : Grant) (r : Release) (today : Int) : Check → Bool
  | .tenant => present q.tenantSetting == some g.tenant
  | .release => q.release == some g.release
  | .frozen => r.frozen
  | .region => q.region.isSome && g.regions.contains q.region
  | .expiry => decide (today ≤ g.expires)
  | .zoom => q.zoom.isNone || q.zoom.any (fun z => decide (z ≤ g.maxZoom))
  | .purpose => q.purpose.any (· != "export") || g.exportAllowed

private def verify (q : Request) (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  grants.any fun g => releases.any fun r =>
    r.id == g.release && checks.all (Check.passes q g r today)

private def scopeContract (q : Request) (g : Grant) (r : Release) (today : Int) : Prop :=
  r.id = g.release ∧ present q.tenantSetting = some g.tenant ∧ q.release = some g.release ∧
    r.frozen = true ∧ (∃ region : String, q.region = some region ∧ some region ∈ g.regions) ∧
    today ≤ g.expires ∧ (∀ z, q.zoom = some z → z ≤ g.maxZoom) ∧
    ((∃ p : String, q.purpose = some p ∧ p ≠ "export") ∨ g.exportAllowed = true)

private theorem verify_exact (q : Request) (grants : List Grant) (releases : List Release) (today : Int) :
    verify q grants releases today = true ↔
      ∃ g ∈ grants, ∃ r ∈ releases, scopeContract q g r today := by
  simp only [verify, List.any_eq_true]
  refine exists_congr fun g => and_congr_right fun _ => exists_congr fun r => and_congr_right fun _ => ?_
  cases hr : q.region <;> cases hz : q.zoom <;> cases hp : q.purpose <;>
    simp [scopeContract, checks, Check.passes, hr, hz, hp, Bool.and_eq_true, and_assoc]

private inductive Layer where
  | sale | zone | subdividedZone | mesh | road
  deriving DecidableEq

private def tenantScoped : Layer → Bool
  | .sale => true
  | _ => false

private structure Feature where
  tenant : String -- read only on the tenant-owned table
  release : String
  region : String

private def queryRequest (setting : Option String) (f : Feature) : Request :=
  ⟨setting, some f.release, some f.region, some "query", none⟩

private def tenantMatch (layer : Layer) (setting : Option String) (f : Feature) : Bool :=
  !tenantScoped layer || present setting == some f.tenant

private def rawRead (layer : Layer) (setting : Option String) (f : Feature)
    (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  tenantMatch layer setting f && verify (queryRequest setting f) grants releases today

private def tileLayers : List (String × Layer × String) :=
  [("sales", .sale, "sale_id"), ("zones", .zone, "zone_id"),
   ("meshes", .mesh, "mesh_code"), ("roads", .road, "edge_id")]

private def tileZoomLimit : Int := 22

private def zoomAllowed (z : Int) : Bool :=
  decide (0 ≤ z ∧ z ≤ tileZoomLimit)

private def tileRead (layer : Layer) (setting : Option String) (release region : String) (z : Int)
    (validCoordinates spatialCandidate : Bool) (f : Feature)
    (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  (tileLayers.any fun entry => entry.2.1 == layer) && zoomAllowed z && validCoordinates &&
    verify ⟨setting, some release, some region, some "tile", some z⟩ grants releases today &&
    f.release == release && f.region == region && spatialCandidate &&
    rawRead layer setting f grants releases today

private def liveScope (setting : Option String) (f : Feature) (today : Int) (g : Grant) (r : Release) : Prop :=
  r.id = f.release ∧ r.frozen = true ∧ g.release = f.release ∧
    present setting = some g.tenant ∧ some f.region ∈ g.regions ∧ today ≤ g.expires

theorem access_release_region_refines_contract (layer : Layer) (setting : Option String)
    (f : Feature) (grants : List Grant) (releases : List Release) (today : Int) :
    rawRead layer setting f grants releases today = true ↔
      (layer = .sale → present setting = some f.tenant) ∧
        ∃ g ∈ grants, ∃ r ∈ releases, liveScope setting f today g r := by
  rw [rawRead, Bool.and_eq_true, verify_exact]
  apply and_congr
  · cases layer <;> simp [tenantMatch, tenantScoped]
  · refine exists_congr fun g => and_congr_right fun _ => exists_congr fun r => and_congr_right fun _ => ?_
    simp [scopeContract, liveScope, queryRequest]
    constructor
    · rintro ⟨joined, tenant, release, frozen, region, expiry⟩
      exact ⟨joined.trans release.symm, frozen, release.symm, tenant, region, expiry⟩
    · rintro ⟨release, frozen, grant, tenant, region, expiry⟩
      exact ⟨release.trans grant.symm, tenant, grant.symm, frozen, region, expiry⟩

theorem access_tenant_entitlement_refines_contract (layer : Layer) (setting : Option String)
    (release region : String) (z : Int) (validCoordinates spatialCandidate : Bool)
    (f : Feature) (grants : List Grant) (releases : List Release) (today : Int) :
    tileRead layer setting release region z validCoordinates spatialCandidate f grants releases today = true ↔
      (∃ entry ∈ tileLayers, entry.2.1 = layer) ∧ 0 ≤ z ∧ z ≤ 22 ∧
      validCoordinates = true ∧ f.release = release ∧ f.region = region ∧ spatialCandidate = true ∧
      (layer = .sale → present setting = some f.tenant) ∧
      ∃ g ∈ grants, ∃ r ∈ releases, liveScope setting f today g r ∧ z ≤ g.maxZoom := by
  have gate :
      verify ⟨setting, some f.release, some f.region, some "tile", some z⟩ grants releases today = true ↔
        ∃ g ∈ grants, ∃ r ∈ releases, liveScope setting f today g r ∧ z ≤ g.maxZoom := by
    rw [verify_exact]
    refine exists_congr fun g => and_congr_right fun _ => exists_congr fun r => and_congr_right fun _ => ?_
    simp [scopeContract, liveScope]
    constructor
    · rintro ⟨joined, tenant, release, frozen, region, expiry, zoom⟩
      exact ⟨⟨joined.trans release.symm, frozen, release.symm, tenant, region, expiry⟩, zoom⟩
    · rintro ⟨⟨release, frozen, grant, tenant, region, expiry⟩, zoom⟩
      exact ⟨release.trans grant.symm, tenant, grant.symm, frozen, region, expiry, zoom⟩
  simp only [tileRead, Bool.and_eq_true, List.any_eq_true, beq_iff_eq, zoomAllowed, tileZoomLimit,
    decide_eq_true_eq, access_release_region_refines_contract, and_assoc]
  constructor
  · rintro ⟨layerOk, lower, upper, coord, entitled, rel, reg, spatial, tenant, _⟩
    subst release
    subst region
    exact ⟨layerOk, lower, upper, coord, rfl, rfl, spatial, tenant, gate.mp entitled⟩
  · rintro ⟨layerOk, lower, upper, coord, rel, reg, spatial, tenant, scope⟩
    subst release
    subst region
    have regional : ∃ g ∈ grants, ∃ r ∈ releases, liveScope setting f today g r := by
      rcases scope with ⟨g, hg, r, hr, h, _⟩
      exact ⟨g, hg, r, hr, h⟩
    exact ⟨layerOk, lower, upper, coord, gate.mpr scope, rfl, rfl, spatial, tenant, regional⟩

private def entitledMeshRead (setting : Option String) (f : Feature) (release region : String)
    (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  f.release == release && f.region == region &&
    verify (queryRequest setting ⟨"", release, region⟩) grants releases today

theorem access_release_region_mesh_reader_refines_contract (setting : Option String) (f : Feature)
    (release region : String) (grants : List Grant) (releases : List Release) (today : Int) :
    entitledMeshRead setting f release region grants releases today = true ↔
      f.release = release ∧ f.region = region ∧
        ∃ g ∈ grants, ∃ r ∈ releases, liveScope setting f today g r := by
  simp only [entitledMeshRead, Bool.and_eq_true, beq_iff_eq, and_assoc]
  constructor
  · rintro ⟨rfl, rfl, gate⟩
    exact ⟨rfl, rfl, ((access_release_region_refines_contract .mesh setting f grants releases today).mp
      (by simpa [rawRead, tenantMatch, tenantScoped, queryRequest] using gate)).2⟩
  · rintro ⟨rfl, rfl, scopeProof⟩
    have gate := (access_release_region_refines_contract .mesh setting f grants releases today).mpr
      ⟨by simp, scopeProof⟩
    exact ⟨rfl, rfl, by simpa [rawRead, tenantMatch, tenantScoped, queryRequest] using gate⟩

private structure RunInput where
  kind : String
  primary : Option String
  region : Option String
  road : Option String
  mode : Option String

private def valuationKind := "valuation"
private def catchmentKind := "catchment"
private def euclideanMode := "euclidean"
private def networkMode := "network"

private def validKind (kind : String) (mode road : Option String) : Bool :=
  kind == valuationKind ||
    (kind == catchmentKind && (mode == some euclideanMode || (mode == some networkMode && road.isSome)))

private def selectRunInputs (input : RunInput) : List (String × String) :=
  match input.primary, present input.region, present input.road with
  | some primary, some region, road =>
    if validKind input.kind input.mode road then
      (primary, region) :: (road.toList.filter (· != primary)).map (·, region)
    else []
  | _, _, _ => []

private def allowedPurposes : List String := ["query", "export"]

private def verifyInput (setting : Option String) (purpose : String) (grants : List Grant)
    (releases : List Release) (today : Int) (scope : String × String) : Bool :=
  verify ⟨setting, some scope.1, some scope.2, some purpose, none⟩ grants releases today

private def savedRunVisible (setting : Option String) (tenant : String) (input : RunInput)
    (purpose : String) (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  let selected := selectRunInputs input
  present setting == some tenant && allowedPurposes.contains purpose && !selected.isEmpty &&
    selected.all (verifyInput setting purpose grants releases today)

private def inputContract (setting : Option String) (purpose : String) (grants : List Grant)
    (releases : List Release) (today : Int) (release region : String) : Prop :=
  ∃ g ∈ grants, ∃ r ∈ releases,
    liveScope setting ⟨"", release, region⟩ today g r ∧ (purpose ≠ "export" ∨ g.exportAllowed = true)

private theorem verifyInput_exact (setting : Option String) (purpose : String) (grants : List Grant)
    (releases : List Release) (today : Int) (release region : String) :
    verifyInput setting purpose grants releases today (release, region) = true ↔
      inputContract setting purpose grants releases today release region := by
  rw [verifyInput, verify_exact]
  unfold inputContract
  refine exists_congr fun g => and_congr_right fun _ => exists_congr fun r => and_congr_right fun _ => ?_
  simp [scopeContract, liveScope]
  constructor
  · rintro ⟨joined, tenant, rel, frozen, member, expiry, exported⟩
    exact ⟨⟨joined.trans rel.symm, frozen, rel.symm, tenant, member, expiry⟩, exported⟩
  · rintro ⟨⟨rel, frozen, grant, tenant, member, expiry⟩, exported⟩
    exact ⟨rel.trans grant.symm, tenant, grant.symm, frozen, member, expiry, exported⟩

private def savedReadContract (setting : Option String)
    (tenant : String) (input : RunInput) (purpose : String) (grants : List Grant)
    (releases : List Release) (today : Int) : Prop :=
  present setting = some tenant ∧ (purpose = "query" ∨ purpose = "export") ∧
      ∃ primary region,
        input.primary = some primary ∧ present input.region = some region ∧
        (input.kind = "valuation" ∨ (input.kind = "catchment" ∧
          (input.mode = some "euclidean" ∨ (input.mode = some "network" ∧ (present input.road).isSome = true)))) ∧
        inputContract setting purpose grants releases today primary region ∧
        ∀ road, present input.road = some road → inputContract setting purpose grants releases today road region

theorem access_release_region_saved_reads_refine_contract (setting : Option String)
    (tenant : String) (input : RunInput) (purpose : String) (grants : List Grant)
    (releases : List Release) (today : Int) :
    savedRunVisible setting tenant input purpose grants releases today = true ↔
      savedReadContract setting tenant input purpose grants releases today := by
  simp only [savedRunVisible, savedReadContract, Bool.and_eq_true, beq_iff_eq, and_assoc, List.contains_iff_mem,
    allowedPurposes, List.mem_cons, List.not_mem_nil, or_false]
  refine and_congr_right fun _ => and_congr_right fun _ => ?_
  cases hp : input.primary with
  | none => simp [selectRunInputs, hp]
  | some primary =>
    cases hg : present input.region with
    | none => simp [selectRunInputs, hp, hg]
    | some region =>
      simp only [selectRunInputs, hp, hg, Option.some.injEq, exists_eq_left']
      have kindEquiv : validKind input.kind input.mode (present input.road) = true ↔
          (input.kind = "valuation" ∨ (input.kind = "catchment" ∧
            (input.mode = some "euclidean" ∨ (input.mode = some "network" ∧ (present input.road).isSome = true)))) := by
        simp [validKind, valuationKind, catchmentKind, euclideanMode, networkMode, Bool.and_eq_true]
      rw [← kindEquiv]
      by_cases valid : validKind input.kind input.mode (present input.road) = true
      · simp only [valid, if_true, true_and]
        cases hd : present input.road with
        | none => simp [hd, verifyInput_exact]
        | some road =>
          by_cases h : road = primary
          · subst road
            simp [hd, verifyInput_exact]
          · simp [hd, h, verifyInput_exact, List.all_cons, Bool.and_eq_true]
      · simp [valid]

private structure RunRow where
  tenant : String
  id : String
  input : RunInput

private def evidenceVisible (setting : Option String) (tenant id : String) (runs : List RunRow)
    (grants : List Grant) (releases : List Release) (today : Int) : Bool :=
  present setting == some tenant && runs.any fun parent =>
    parent.tenant == tenant && parent.id == id &&
      savedRunVisible setting parent.tenant parent.input "query" grants releases today

theorem access_release_region_evidence_reads_refine_contract (setting : Option String) (tenant id : String)
    (runs : List RunRow) (grants : List Grant) (releases : List Release) (today : Int) :
    evidenceVisible setting tenant id runs grants releases today = true ↔
      present setting = some tenant ∧ ∃ parent ∈ runs, parent.tenant = tenant ∧ parent.id = id ∧
        savedReadContract setting parent.tenant parent.input "query" grants releases today := by
  simp [evidenceVisible, Bool.and_eq_true, List.any_eq_true, and_assoc,
    access_release_region_saved_reads_refine_contract]

private def lines (rows : List String) : String := String.intercalate "\n" rows ++ "\n"

private def currentTenantSql := "gis_core.current_tenant_id()"
private def tenantSettingSql := "'app.current_tenant_id'"

private def Check.sql : Check → String
  | .tenant => s!"e.tenant_id = {currentTenantSql}"
  | .release => "e.release_id = p_release_id"
  | .frozen => "r.is_frozen = TRUE"
  | .region => "p_region_code = ANY(e.allowed_regions)"
  | .expiry => "e.expires_at >= CURRENT_DATE"
  | .zoom => "(p_requested_zoom IS NULL OR p_requested_zoom <= e.max_zoom)"
  | .purpose => "(p_purpose <> 'export' OR e.allow_export = TRUE)"

private def verifySql := "gis_core.verify_entitlement_scope"
private def hasRegionSql := "gis_core.has_region_entitlement"
private def currentTenant := lines [
  s!"CREATE OR REPLACE FUNCTION {currentTenantSql}",
  "RETURNS TEXT LANGUAGE sql STABLE AS $$",
  s!"    SELECT NULLIF(current_setting({tenantSettingSql}, true), '');",
  "$$;"]

private def verifyDDL := lines [
  s!"CREATE OR REPLACE FUNCTION {verifySql}(",
  "    p_release_id        TEXT,",
  "    p_region_code       TEXT,",
  "    p_purpose           TEXT DEFAULT 'query',",
  "    p_requested_zoom    INTEGER DEFAULT NULL",
  ")",
  "RETURNS BOOLEAN LANGUAGE sql STABLE AS $$",
  "    SELECT EXISTS (",
  "        SELECT 1",
  "        FROM gis_core.dataset_entitlement e",
  "        JOIN gis_core.dataset_release r",
  "          ON r.release_id = e.release_id",
  "        WHERE " ++ String.intercalate "\n          AND " (checks.map Check.sql),
  "    );",
  "$$;"]

private def hasRegionDDL := lines [
  s!"CREATE OR REPLACE FUNCTION {hasRegionSql}(",
  "    p_release_id    TEXT,",
  "    p_region_code   TEXT",
  ")",
  "RETURNS BOOLEAN LANGUAGE sql STABLE AS $$",
  s!"    SELECT {verifySql}(p_release_id, p_region_code, 'query', NULL);",
  "$$;"]

private def Layer.table : Layer → String
  | .sale => "sale_record"
  | .zone => "zone_polygon"
  | .subdividedZone => "zone_polygon_subdivided"
  | .mesh => "mesh_stat"
  | .road => "road_edge"

private def Layer.policy : Layer → String
  | .sale => "p_tenant_sale_record"
  | .zone => "p_zone_polygon_entitlement"
  | .subdividedZone => "p_zone_subdivided_entitlement"
  | .mesh => "p_mesh_stat_entitlement"
  | .road => "p_road_query"

private def forceRls (table : String) := lines [
  s!"ALTER TABLE gis_core.{table} ENABLE ROW LEVEL SECURITY;",
  s!"ALTER TABLE gis_core.{table} FORCE ROW LEVEL SECURITY;"]

private def tenantRowSql := s!"tenant_id = {currentTenantSql}"

private def regionRowSql := s!"{hasRegionSql}(release_id, region_code)"

private def rowPolicy (layer : Layer) : String :=
  let header := s!"CREATE POLICY {layer.policy} ON gis_core.{layer.table}"
  if tenantScoped layer then lines [
    header, "    USING (", s!"        {tenantRowSql}", s!"        AND {regionRowSql}", "    )",
    s!"    WITH CHECK ({tenantRowSql});"]
  else if layer == .road then lines [
    header ++ " FOR SELECT TO gis_app_role", s!"    USING ({regionRowSql});"]
  else lines [header, "    FOR SELECT", s!"    USING ({regionRowSql});"]

private def grantPolicy := lines [
  "CREATE POLICY p_tenant_entitlement_select ON gis_core.dataset_entitlement",
  "    FOR SELECT",
  s!"    USING ({tenantRowSql});"]

private def meshReaderFilter := lines [
  "     WHERE m.release_id = p_release_id AND m.region_code = p_region_code",
  s!"       AND {hasRegionSql}(p_release_id, p_region_code);"]

private def runInputsDDL := lines [
  "CREATE FUNCTION gis_core.analysis_run_inputs(p_kind TEXT, p_release_id TEXT, p_result JSONB)",
  "RETURNS TABLE (release_id TEXT, region_code TEXT)",
  "LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$",
  "    WITH scope AS (",
  "        SELECT NULLIF(p_result ->> 'region_code', '') AS region_code,",
  "               NULLIF(p_result ->> 'road_release_id', '') AS road_release_id,",
  "               p_result ->> 'geometry_mode' AS geometry_mode",
  "    )",
  "    SELECT DISTINCT input.release_id, scope.region_code",
  "      FROM scope CROSS JOIN LATERAL unnest(ARRAY[p_release_id, scope.road_release_id]) AS input(release_id)",
  "     WHERE p_release_id IS NOT NULL AND scope.region_code IS NOT NULL AND input.release_id IS NOT NULL",
  s!"       AND (p_kind = '{valuationKind}' OR (p_kind = '{catchmentKind}' AND (",
  s!"           scope.geometry_mode = '{euclideanMode}' OR (scope.geometry_mode = '{networkMode}' AND scope.road_release_id IS NOT NULL)",
  "       )));",
  "$$;"]

private def runEntitlementDDL := lines [
  "CREATE FUNCTION gis_core.analysis_run_is_entitled(",
  "    p_kind TEXT, p_release_id TEXT, p_result JSONB, p_purpose TEXT DEFAULT 'query'",
  ")",
  "RETURNS BOOLEAN LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$",
  s!"    SELECT COALESCE(bool_and({verifySql}(i.release_id, i.region_code, p_purpose)), FALSE)",
  "      FROM gis_core.analysis_run_inputs(p_kind, p_release_id, p_result) i",
  "     WHERE p_purpose IN (" ++ String.intercalate ", " (allowedPurposes.map fun p => s!"'{p}'") ++ ");",
  "$$;"]

private def tenantPolicy (table : String) := lines [
  s!"CREATE POLICY p_tenant_{table} ON gis_core.{table}",
  s!"    USING ({tenantRowSql})",
  s!"    WITH CHECK ({tenantRowSql});"]

private def runReadPolicy := lines [
  "CREATE POLICY p_entitled_analysis_run ON gis_core.analysis_run",
  "AS RESTRICTIVE FOR SELECT TO gis_app_role, gis_platform_admin_role",
  "USING (gis_core.analysis_run_is_entitled(run_kind, release_id, result_json));"]

private def evidenceReadPolicy (table : String) := lines [
  s!"CREATE POLICY p_entitled_{table} ON gis_core.{table}",
  "AS RESTRICTIVE FOR SELECT TO gis_app_role, gis_platform_admin_role",
  "USING (EXISTS (",
  "    SELECT FROM gis_core.analysis_run r",
  s!"    WHERE r.tenant_id = {table}.tenant_id AND r.run_id = {table}.run_id",
  "));"]

private def contextMethod := lines [
  "    def _set_tx_context(",
  "        self,",
  "        conn: psycopg.Connection[Any],",
  "        tenant_id: str,",
  "        actor_id: str = \"system\",",
  "        actor_role: str = \"VIEWER\",",
  "    ) -> None:",
  "        conn.execute(",
  "            \"\"\"",
  s!"            SELECT set_config({tenantSettingSql}, %s, true),",
  "                   set_config('app.current_actor_id', %s, true),",
  "                   set_config('app.current_actor_role', %s, true)",
  "            \"\"\",",
  "            (tenant_id, actor_id, actor_role),",
  "        )"]

private def tileMethod :=
  let renderEntry := fun (key, layer, id) => s!"\"{key}\": (\"{Layer.table layer}\", \"{id}\")"
  lines [
    "    def vector_tile(",
    "        self, tenant_id: str, release_id: str, region: str, layer: str, z: int, x: int, y: int",
    "    ) -> bytes:",
    "        layers = {" ++ String.intercalate ", " ((tileLayers.take 2).map renderEntry) ++ ",",
    "                  " ++ String.intercalate ", " ((tileLayers.drop 2).map renderEntry) ++ "}",
    s!"        if layer not in layers or not 0 <= z <= {tileZoomLimit} or not (0 <= x < 2**z and 0 <= y < 2**z):",
    "            raise ValueError(\"INVALID_TILE_PARAMETERS\")",
    "        table, identifier = layers[layer]",
    "        with self._connect() as conn:",
    "            self._set_tx_context(conn, tenant_id)",
    "            row = conn.execute(",
    "                sql.SQL(\"\"\"",
    "                    WITH entitlement AS MATERIALIZED (",
    s!"                        SELECT {verifySql}(%s, %s, 'tile', %s) AS allowed",
    "                    ),",
    "                    envelope AS (SELECT ST_TileEnvelope(%s, %s, %s) AS bounds),",
    "                    features AS (",
    "                        SELECT {identifier} AS feature_id,",
    "                               ST_AsMVTGeom(ST_Transform(geom, 3857), bounds, 4096, 0) AS geom",
    "                          FROM gis_core.{table} CROSS JOIN envelope",
    "                         WHERE release_id = %s AND region_code = %s",
    "                           AND geom && ST_Transform(bounds, 4326)",
    "                    )",
    "                    SELECT allowed, CASE WHEN allowed THEN (",
    "                        SELECT ST_AsMVT(features, %s, 4096, 'geom') FROM features",
    "                    ) END",
    "                    FROM entitlement",
    "                \"\"\").format(identifier=sql.Identifier(identifier), table=sql.Identifier(table)),",
    "                (release_id, region, z, z, x, y, release_id, region, layer),",
    "            ).fetchone()",
    "            if row is None:",
    "                raise RuntimeError(\"MVT query returned no result\")",
    "            if not row[0]:",
    "                raise PermissionError(\"TILE_NOT_ENTITLED\")",
    "            if row[1] is None:",
    "                raise RuntimeError(\"Entitled MVT query returned no payload\")",
    "            return bytes(row[1])"]

private def fragment (label source : String) := s!"-- {label}\n{source}"

private def program := String.join ([
    fragment "003:currentTenant" currentTenant,
    fragment "003:grantForce" (forceRls "dataset_entitlement"),
    fragment "003:saleForce" (forceRls Layer.sale.table),
    fragment "003:salePolicy" (rowPolicy .sale),
    fragment "005:verify" verifyDDL,
    fragment "005:hasRegion" hasRegionDDL,
    fragment "005:grantPolicy" grantPolicy] ++
    ([Layer.zone, .subdividedZone, .mesh, .road].flatMap fun layer =>
      let migration := if layer == .road then "007" else "005"
      [fragment s!"{migration}:{layer.table}:force" (forceRls layer.table),
       fragment s!"{migration}:{layer.table}:policy" (rowPolicy layer)]) ++ [
    fragment "020:meshReaderFilter" meshReaderFilter,
    fragment "019:runInputs" runInputsDDL,
    fragment "019:runEntitlement" runEntitlementDDL,
    fragment "003:runTenant" (tenantPolicy "analysis_run"),
    fragment "019:runEntitledRead" runReadPolicy] ++
    (["comparable_evidence", "mesh_contribution"].flatMap fun table =>
      [fragment s!"003:{table}:tenant" (tenantPolicy table),
       fragment s!"019:{table}:entitledRead" (evidenceReadPolicy table)]) ++ [
    fragment "repository:_set_tx_context" contextMethod,
    fragment "repository:vector_tile" tileMethod])

run_cmd do
  let proofs := [
    `AccessRls.access_tenant_entitlement_refines_contract,
    `AccessRls.access_release_region_refines_contract,
    `AccessRls.access_release_region_mesh_reader_refines_contract,
    `AccessRls.access_release_region_saved_reads_refine_contract,
    `AccessRls.access_release_region_evidence_reads_refine_contract]
  let mut axiomsByTheorem := []
  for proof in proofs do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled access proof {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Access proof depends on an unapproved axiom: {dependency}"
    axiomsByTheorem := (proof.getString!, toJson (axioms.map Name.toString)) :: axiomsByTheorem
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj axiomsByTheorem),
    ("program", toJson program)]).compress

end AccessRls
