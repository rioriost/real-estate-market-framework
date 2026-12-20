import Lean

open Lean

/-!
The release check binds the rendered SQL to migration 008 byte-for-byte. Sale
inputs are eligible rows after geometry and trimming, with SQL grouping equality.
Grid values are canonical scalar observations, not user input strings.

The materialization inputs are scoped query observations, including the two
export checks. Numeric aggregates, ordering/JSON and digest calculation are
opaque primitives; digest equality does not assert collision resistance.
Committed effects rely on PostgreSQL's locks, unique-key arbitration, statement
snapshots, and rollback on errors. Nothing here verifies a live Fabric service.
-/

private def minK : Nat := 10
private def gridDegrees : String := "0.01"
private def priceScale : Nat := 4

private structure Bucket where
  cell : String
  zone : String
  land : String
  deriving DecidableEq

private inductive BucketColumn
  | cell | zone | land

private def bucketColumns : List BucketColumn := [.cell, .zone, .land]

private def BucketColumn.read (b : Bucket) : BucketColumn → String
  | .cell => b.cell
  | .zone => b.zone
  | .land => b.land

private def Bucket.groupKey (b : Bucket) : List String :=
  bucketColumns.map (BucketColumn.read b)

private theorem bucket_key_eq (a b : Bucket) : a.groupKey = b.groupKey ↔ a = b := by
  cases a; cases b
  simp [Bucket.groupKey, bucketColumns, BucketColumn.read, Bucket.mk.injEq]

private structure Sale where
  bucket : Bucket
  trimmedParcel : String

private def distinct : List String → List String
  | [] => []
  | x :: xs =>
    let rest := distinct xs
    if rest.contains x then rest else x :: rest

private theorem mem_distinct (x : String) (xs : List String) :
    x ∈ distinct xs ↔ x ∈ xs := by
  induction xs generalizing x with
  | nil => rfl
  | cons y ys ih =>
    simp only [distinct, List.contains_iff_mem]
    split
    · rename_i hy
      rw [ih, List.mem_cons]
      exact ⟨Or.inr, fun h => h.elim (fun hxy => hxy ▸ (ih y).mp hy) id⟩
    · simp only [List.mem_cons, ih]

private theorem distinct_nodup (xs : List String) : (distinct xs).Nodup := by
  induction xs with
  | nil => exact List.nodup_nil
  | cons x xs ih =>
    simp only [distinct, List.contains_iff_mem]
    split
    · exact ih
    · exact List.nodup_cons.mpr ⟨‹x ∉ distinct xs›, ih⟩

private def parcelIds (sales : List Sale) (bucket : Bucket) : List String :=
  distinct ((sales.filter fun s =>
    decide (s.bucket.groupKey = bucket.groupKey) && decide (s.trimmedParcel ≠ "")).map Sale.trimmedParcel)

private def fixedPolicy (k : Option Int) (grid : Option String) : Bool :=
  decide (k = some (Int.ofNat minK)) && decide (grid = some gridDegrees)

private structure Cell where
  bucket : Bucket
  count : Option Nat
  average : Option String

private structure SaleStat where
  cell : Cell
  suppressed : Bool

private inductive Threshold
  | meets | below

private def Threshold.holds (count : Nat) : Threshold → Bool
  | .meets => decide (count ≥ minK)
  | .below => decide (count < minK)

private def redact (count : Nat) (value : Option α) : Option α :=
  if Threshold.meets.holds count then value else none

private def projectStat (sales : List Sale) (bucket : Bucket) (roundedAverage : Option String) : SaleStat :=
  let count := (parcelIds sales bucket).length
  ⟨⟨bucket, redact count (some count), redact count roundedAverage⟩, Threshold.below.holds count⟩

private def publish (k : Option Int) (grid : Option String) (sales : List Sale)
    (groups : List (Bucket × Option String)) : Option (List SaleStat) :=
  if fixedPolicy k grid then some (groups.map fun (b, a) => projectStat sales b a) else none

private inductive SuppressionFilter
  | unsuppressedOnly

private def previewFilter := SuppressionFilter.unsuppressedOnly

private def SuppressionFilter.project (row : SaleStat) : SuppressionFilter → Option Cell
  | .unsuppressedOnly => if !row.suppressed then some row.cell else none

private def previewCells (stats : List SaleStat) : List Cell :=
  stats.filterMap (fun row => previewFilter.project row)

/-- `groups` supplies the output buckets and rounded scalar aggregates for the
    first SQL query. No lower-count row can survive preview aggregation. -/
theorem fabric_k_anonymity_refines_contract (sales : List Sale) (bucket : Bucket)
    (k : Option Int) (grid : Option String) (avg : Option String)
    (groups : List (Bucket × Option String)) :
    let n := (parcelIds sales bucket).length
    (publish k grid sales groups = if k = some 10 ∧ grid = some "0.01" then
      some (groups.map fun (b, a) => projectStat sales b a) else none) ∧
    (parcelIds sales bucket).Nodup ∧
    (∀ p, p ∈ parcelIds sales bucket ↔
      ∃ s ∈ sales, s.bucket = bucket ∧ s.trimmedParcel = p ∧ p ≠ "") ∧
    (n < 10 → projectStat sales bucket avg = ⟨⟨bucket, none, none⟩, true⟩) ∧
    (10 ≤ n → projectStat sales bucket avg = ⟨⟨bucket, some n, avg⟩, false⟩) ∧
    (∀ c, c ∈ previewCells ((publish (some (Int.ofNat minK)) (some gridDegrees) sales groups).getD []) ↔
      ∃ b a, (b, a) ∈ groups ∧ 10 ≤ (parcelIds sales b).length ∧
        c = ⟨b, some (parcelIds sales b).length, a⟩) := by
  dsimp only
  refine ⟨by simp [publish, fixedPolicy, minK, gridDegrees, Bool.and_eq_true], distinct_nodup _, ?_, ?_, ?_, ?_⟩
  · intro p
    simp only [parcelIds, mem_distinct, List.mem_map, List.mem_filter, Bool.and_eq_true,
      decide_eq_true_eq, bucket_key_eq]
    constructor
    · rintro ⟨s, ⟨hs, hk, hne⟩, rfl⟩
      exact ⟨s, hs, hk, rfl, hne⟩
    · rintro ⟨s, hs, hk, rfl, hne⟩
      exact ⟨s, ⟨hs, hk, hne⟩, rfl⟩
  · intro small
    have large : ¬10 ≤ (parcelIds sales bucket).length := Nat.not_le.mpr small
    simp [projectStat, redact, Threshold.holds, minK, small, large]
  · intro large
    have small : ¬(parcelIds sales bucket).length < 10 := Nat.not_lt.mpr large
    simp [projectStat, redact, Threshold.holds, minK, small, large]
  · intro c
    simp only [publish, fixedPolicy, decide_true, Bool.and_self, ↓reduceIte, Option.getD_some,
      previewCells, List.mem_filterMap, List.mem_map]
    have filtered (b : Bucket) (a : Option String) :
        previewFilter.project (projectStat sales b a) = some c ↔
        10 ≤ (parcelIds sales b).length ∧ c = ⟨b, some (parcelIds sales b).length, a⟩ := by
      by_cases h : 10 ≤ (parcelIds sales b).length
      · simp [previewFilter, SuppressionFilter.project, projectStat, redact, Threshold.holds,
          minK, h, Nat.not_lt.mpr h, eq_comm]
      · simp [previewFilter, SuppressionFilter.project, projectStat, Threshold.holds,
          minK, h, Nat.lt_of_not_le h]
    constructor
    · rintro ⟨_, ⟨⟨b, a⟩, hm, rfl⟩, hf⟩
      exact ⟨b, a, hm, (filtered b a).mp hf⟩
    · rintro ⟨b, a, hm, hf⟩
      exact ⟨projectStat sales b a, ⟨(b, a), hm, rfl⟩, (filtered b a).mpr hf⟩

private structure Scope where
  release : String
  region : String
  deriving DecidableEq

private inductive Purpose
  | export | query

private def previewPurpose := Purpose.export
private def materializePurpose := Purpose.export
private def stampMode : String := "DEPLOYMENT_STAMP"
private def exportKinds : List String := ["tenant_sales", "mlit_sales"]

private structure Stamp where
  tenant : String
  isolationMode : String
  mirrorEnabled : Bool

private def Stamp.enabled (s : Stamp) : Bool :=
  decide (s.isolationMode = stampMode) && s.mirrorEnabled

private structure ExportGrant where
  kind : String
  validFrom : Int
  publishedAt : Int

private structure Approval where
  digest : String
  reference : String

private inductive Claim
  | won | lost (winnerCount : Option Nat)

private structure Inputs where
  enrolled : Option Stamp
  today : Int
  grantAt : String → String → Option ExportGrant
  entitled : String → Scope → Purpose → Bool
  existing : Scope → Option Nat
  approvalAt : String → Scope → Option Approval
  claim : Scope → Claim
  previewEntitled : String → Scope → Purpose → Bool
  orderedStats : String → Scope → List SaleStat
  digest : List Cell → Option String

private def ExportGrant.allowed (g : ExportGrant) (today : Int) : Bool :=
  exportKinds.contains g.kind && decide (g.validFrom ≤ today) && decide (g.publishedAt ≤ today)

private def eligible (i : Inputs) (s : Stamp) (q : Scope) : Bool :=
  (i.grantAt s.tenant q.release).any (fun g => g.allowed i.today) &&
    i.entitled s.tenant q materializePurpose

private structure Candidate where
  cells : List Cell
  digest : Option String

private def preview (i : Inputs) (s : Stamp) (q : Scope) : Option Candidate :=
  if i.previewEntitled s.tenant q previewPurpose then
    let cells := previewCells (i.orderedStats s.tenant q)
    some ⟨cells, i.digest cells⟩
  else none

private structure Run where
  scope : Scope
  tenant : String
  digest : String
  reference : String
  count : Nat

private structure SnapshotRow where
  scope : Scope
  cell : Cell

private inductive Failure
  | noStamp | notEntitled | notApproved | missingWinner | stale | invalidPlan

private inductive Outcome
  | reject (why : Failure)
  | replay (count : Nat)
  | first (run : Run) (rows : List SnapshotRow)

private inductive Step
  | enroll | exportCheck | existing | approve | claim | candidate | compare | write

private def plan : List Step :=
  [.enroll, .exportCheck, .existing, .approve, .claim, .candidate, .compare, .write]

private structure Locals where
  stamp : Option Stamp := none
  approval : Option Approval := none
  candidate : Option Candidate := none

private def require (why : Failure) (next : α → Except Outcome Locals) : Option α → Except Outcome Locals
  | some found => next found
  | none => .error (.reject why)

private def Step.eval (i : Inputs) (q : Scope) (l : Locals) : Step → Except Outcome Locals
  | .enroll =>
    require .noStamp (fun s => .ok {l with stamp := some s}) (i.enrolled.filter Stamp.enabled)
  | .exportCheck =>
    require .invalidPlan (fun s => if eligible i s q then .ok l else .error (.reject .notEntitled)) l.stamp
  | .existing =>
    match i.existing q with
    | some n => .error (.replay n)
    | none => .ok l
  | .approve =>
    require .invalidPlan (fun s =>
      require .notApproved (fun a => .ok {l with approval := some a}) (i.approvalAt s.tenant q)) l.stamp
  | .claim =>
    match i.claim q with
    | .won => .ok l
    | .lost (some n) => .error (.replay n)
    | .lost none => .error (.reject .missingWinner)
  | .candidate =>
    require .invalidPlan (fun s =>
      require .notEntitled (fun c => .ok {l with candidate := some c}) (preview i s q)) l.stamp
  | .compare =>
    match l.approval, l.candidate with
    | some a, some c => if c.digest = some a.digest then .ok l else .error (.reject .stale)
    | _, _ => .error (.reject .invalidPlan)
  | .write =>
    match l.stamp, l.approval, l.candidate with
    | some s, some a, some c =>
      let rows := c.cells.map (SnapshotRow.mk q)
      .error (.first ⟨q, s.tenant, a.digest, a.reference, rows.length⟩ rows)
    | _, _, _ => .error (.reject .invalidPlan)

private def execute (i : Inputs) (q : Scope) (l : Locals) : List Step → Outcome
  | [] => .reject .invalidPlan
  | step :: rest =>
    match step.eval i q l with
    | .error endResult => endResult
    | .ok next => execute i q next rest

private def materialize (i : Inputs) (q : Scope) : Outcome := execute i q {} plan

private def allowed (i : Inputs) (q : Scope) (s : Stamp) : Prop :=
  i.enrolled = some s ∧ s.isolationMode = "DEPLOYMENT_STAMP" ∧ s.mirrorEnabled = true ∧
    (∃ g, i.grantAt s.tenant q.release = some g ∧
      (g.kind = "tenant_sales" ∨ g.kind = "mlit_sales") ∧ g.validFrom ≤ i.today ∧ g.publishedAt ≤ i.today) ∧
    i.entitled s.tenant q .export = true

private theorem eligible_iff (i : Inputs) (s : Stamp) (q : Scope) :
    eligible i s q = true ↔
      (∃ g, i.grantAt s.tenant q.release = some g ∧
        (g.kind = "tenant_sales" ∨ g.kind = "mlit_sales") ∧
        g.validFrom ≤ i.today ∧ g.publishedAt ≤ i.today) ∧ i.entitled s.tenant q .export = true := by
  cases h : i.grantAt s.tenant q.release <;>
    simp [eligible, h, ExportGrant.allowed, exportKinds, materializePurpose,
      List.contains_iff_mem, Bool.and_eq_true, and_assoc]

/-- A first disclosure requires a winning claim and an exact current preview;
    either replay branch returns only the previously materialized count. -/
theorem fabric_approval_refines_contract (i : Inputs) (q : Scope) :
    (∀ run rows, materialize i q = .first run rows ↔
      ∃ s a, allowed i q s ∧ i.existing q = none ∧
        i.approvalAt s.tenant q = some a ∧ i.claim q = .won ∧
        i.previewEntitled s.tenant q .export = true ∧
        let cells := previewCells (i.orderedStats s.tenant q)
        i.digest cells = some a.digest ∧
        run = ⟨q, s.tenant, a.digest, a.reference, cells.length⟩ ∧
        rows = cells.map (SnapshotRow.mk q)) ∧
    (∀ n, materialize i q = .replay n ↔
      ∃ s, allowed i q s ∧
        (i.existing q = some n ∨ (i.existing q = none ∧
          (i.approvalAt s.tenant q).isSome = true ∧ i.claim q = .lost (some n)))) := by
  have allowed_iff (s : Stamp) :
      allowed i q s ↔ i.enrolled = some s ∧ s.enabled = true ∧ eligible i s q = true := by
    simp [allowed, Stamp.enabled, stampMode, eligible_iff, Bool.and_eq_true, and_assoc]
  have specialize (s : Stamp) (h : i.enrolled = some s) :
      ∀ s', allowed i q s' ↔ s = s' ∧ s.enabled = true ∧ eligible i s q = true := by
    intro s'
    rw [allowed_iff, h]
    constructor
    · rintro ⟨he, hen, hel⟩
      have := Option.some.inj he
      subst s'
      exact ⟨rfl, hen, hel⟩
    · rintro ⟨rfl, hen, hel⟩
      exact ⟨rfl, hen, hel⟩
  constructor
  · intro run rows
    cases he : i.enrolled with
    | none => simp [materialize, execute, plan, Step.eval, require, he, allowed_iff]
    | some s =>
      by_cases hs : s.enabled = true <;> by_cases hg : eligible i s q = true <;>
        simp [materialize, execute, plan, Step.eval, require, Option.filter, he, hs, hg, specialize s he,
          preview, previewPurpose]
      cases hx : i.existing q with
      | some n => simp [hx]
      | none =>
        simp only [hx]
        cases ha : i.approvalAt s.tenant q with
        | none => simp
        | some a =>
          cases hc : i.claim q with
          | lost n => cases n <;> simp
          | won =>
            by_cases hp : i.previewEntitled s.tenant q .export = true
            · by_cases hd : i.digest (previewCells (i.orderedStats s.tenant q)) = some a.digest
              · simp [hp, hd, eq_comm]
              · simp [hp, hd]
            · simp [hp]
  · intro n
    cases he : i.enrolled with
    | none => simp [materialize, execute, plan, Step.eval, require, he, allowed_iff]
    | some s =>
      by_cases hs : s.enabled = true <;> by_cases hg : eligible i s q = true <;>
        simp [materialize, execute, plan, Step.eval, require, Option.filter, he, hs, hg, specialize s he,
          preview, previewPurpose]
      cases hx : i.existing q with
      | some old => simp [hx]
      | none =>
        simp only [hx]
        cases ha : i.approvalAt s.tenant q with
        | none => simp
        | some a =>
          cases hc : i.claim q with
          | lost winner => cases winner <;> simp
          | won =>
            by_cases hp : i.previewEntitled s.tenant q .export = true <;>
              by_cases hd : i.digest (previewCells (i.orderedStats s.tenant q)) = some a.digest <;>
              simp [hp, hd]

private def BucketColumn.sourceName : BucketColumn → String
  | .cell => "cell"
  | .zone => "zone_category"
  | .land => "land_type"

private def BucketColumn.publicName : BucketColumn → String
  | .cell => "snapped_cell_wkt"
  | col => col.sourceName

private def BucketColumn.parcelGroupSql : BucketColumn → String
  | .cell => "1"
  | col => "s." ++ col.sourceName

private def parcelKeySql := "btrim(s.parcel_pseudo_id)"
private def bucketKeySql := String.intercalate ", " (bucketColumns.map (fun col => "p." ++ col.sourceName))
private def suppressionFlag := "is_suppressed"
private def sampleCountName := "sample_count"
private def averageName := "avg_unit_man_yen"

private def Threshold.sql : Threshold → String
  | .meets => "COUNT(*) >= p_min_k"
  | .below => "COUNT(*) < p_min_k"

private def redactSql (value : String) : String :=
  s!"CASE WHEN {Threshold.meets.sql} THEN {value} END"

private def SuppressionFilter.sql : SuppressionFilter → String
  | .unsuppressedOnly => s!"        WHERE NOT s.{suppressionFlag}"

private def Purpose.sql : Purpose → String
  | .export => "'export'"
  | .query => "'query'"

private def verifyEntitlementSql (purpose : Purpose) : String :=
  s!"gis_core.verify_entitlement_scope(p_release_id, p_region_code, {purpose.sql})"

private def requestedColumns := ["release_id", "region_code"]
private def runKeySql := String.intercalate ", " requestedColumns
private def requestedValues := String.intercalate ", " (requestedColumns.map ("p_" ++ ·))
private def scopeSql (qualifier : String := "") : String :=
  String.intercalate " AND " (requestedColumns.map fun c => s!"{qualifier}{c} = p_{c}")

private def requireFoundSql (message : String) : List String := [
  "        IF NOT FOUND THEN",
  s!"            RAISE insufficient_privilege USING MESSAGE = '{message}';",
  "        END IF;"
]

private def notEntitledSql := "FABRIC_RELEASE_NOT_EXPORT_ENTITLED"
private def candidateVar := "v_candidate"
private def candidateDigestVar := "v_candidate_sha256"
private def approvalDigestVar := "v_approved_sha256"

private def cellFields : List (String × String) :=
  (bucketColumns.map fun col => (col.publicName, "TEXT")) ++
    [(sampleCountName, "INTEGER"), (averageName, "NUMERIC")]

private def Step.sql : Step → List String
  | .enroll => [
      "        SELECT t.tenant_id INTO v_tenant_id",
      "          FROM gis_core.fabric_snapshot_scope s JOIN gis_core.tenant_catalog t USING (tenant_id)",
      s!"         WHERE t.isolation_mode = '{stampMode}' AND t.fabric_mirror_enabled",
      "         FOR SHARE OF s, t;"
    ] ++ requireFoundSql "FABRIC_STAMP_NOT_ENROLLED" ++ [
      "        PERFORM set_config('app.current_tenant_id', v_tenant_id, TRUE);"
    ]
  | .exportCheck => [
      "        PERFORM 1",
      "          FROM gis_core.dataset_entitlement e JOIN gis_core.dataset_release r USING (release_id)",
      "         WHERE e.tenant_id = v_tenant_id AND e.release_id = p_release_id",
      s!"           AND r.dataset_kind IN ({String.intercalate ", " (exportKinds.map fun kind => s!"'{kind}'")})",
      "           AND r.valid_from <= CURRENT_DATE AND r.published_at <= CURRENT_DATE",
      s!"           AND {verifyEntitlementSql materializePurpose};"
    ] ++ requireFoundSql notEntitledSql ++ [""]
  | .existing => [
      "        SELECT cell_count INTO v_cells FROM gis_core.fabric_snapshot_run",
      s!"         WHERE {scopeSql};",
      "        IF FOUND THEN",
      "            EXIT publish;",
      "        END IF;",
      ""
    ]
  | .approve => [
      s!"        SELECT a.review_reference, a.content_sha256 INTO v_review_reference, {approvalDigestVar}",
      "          FROM gis_core.fabric_snapshot_approval a",
      s!"         WHERE a.tenant_id = v_tenant_id AND {scopeSql "a."}",
      "         FOR SHARE;"
    ] ++ requireFoundSql "FABRIC_SNAPSHOT_NOT_APPROVED" ++ [""]
  | .claim => [
      "        -- Seal each release/region once, even if no cells qualify. Replays cannot disclose deltas.",
      s!"        INSERT INTO gis_core.fabric_snapshot_run ({runKeySql}, tenant_id, content_sha256, review_reference)",
      s!"        VALUES ({requestedValues}, v_tenant_id, {approvalDigestVar}, v_review_reference)",
      s!"        ON CONFLICT ({runKeySql}) DO NOTHING;",
      "        IF NOT FOUND THEN",
      "            SELECT cell_count INTO STRICT v_cells FROM gis_core.fabric_snapshot_run",
      s!"             WHERE {scopeSql};",
      "            EXIT publish;",
      "        END IF;",
      ""
    ]
  | .candidate => [
      "        -- Check export and collect the exact cells in one statement snapshot.",
      s!"        SELECT c.cells, c.content_sha256 INTO {candidateVar}, {candidateDigestVar}",
      "          FROM gis_core.preview_fabric_sales_snapshot(p_release_id, p_region_code) c;"
    ] ++ requireFoundSql notEntitledSql
  | .compare => [
      s!"        IF {candidateDigestVar} IS DISTINCT FROM {approvalDigestVar} THEN",
      "            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_SNAPSHOT_REVIEW_STALE';",
      "        END IF;"
    ]
  | .write => [
      "        INSERT INTO gis_core.fabric_sales_snapshot (",
      s!"            {runKeySql}, {String.intercalate ", " (cellFields.map Prod.fst)}",
      "        )",
      s!"        SELECT {requestedValues}, {String.intercalate ", " (cellFields.map fun (n, _) => "s." ++ n)}",
      s!"          FROM jsonb_to_recordset({candidateVar}) AS s (",
      s!"              {String.intercalate ", " (cellFields.map fun (n, ty) => s!"{n} {ty}")}",
      "          );",
      "        GET DIAGNOSTICS v_cells = ROW_COUNT;",
      "        UPDATE gis_core.fabric_snapshot_run SET cell_count = v_cells",
      s!"         WHERE {scopeSql};"
    ]

private def program : String :=
  String.intercalate "\n" ([
    "CREATE OR REPLACE FUNCTION gis_core.publish_k_anonymous_sales_stats(",
    s!"    p_release_id TEXT, p_region_code TEXT, p_grid_deg DOUBLE PRECISION DEFAULT {gridDegrees},",
    s!"    p_min_k INTEGER DEFAULT {minK}",
    ")",
    "RETURNS TABLE (",
    s!"    {String.intercalate ", " (bucketColumns.map fun c => c.publicName ++ " TEXT")}, {sampleCountName} INTEGER,",
    s!"    {suppressionFlag} BOOLEAN, {averageName} NUMERIC(12, 4)",
    ") LANGUAGE plpgsql STABLE AS $$",
    "BEGIN",
    s!"    IF p_min_k IS DISTINCT FROM {minK} OR p_grid_deg IS DISTINCT FROM {gridDegrees}::DOUBLE PRECISION THEN",
    s!"        RAISE EXCEPTION 'FIXED_PUBLICATION_POLICY: requires k={minK} and grid_deg={gridDegrees}';",
    "    END IF;",
    "    RETURN QUERY",
    "    WITH parcel_prices AS (",
    "        SELECT public.ST_AsText(public.ST_SnapToGrid(s.geom, p_grid_deg)) AS cell,",
    "               s.zone_category, s.land_type, AVG(s.base_unit_man_yen * s.time_adj_factor) AS unit_price",
    "          FROM gis_core.sale_record s",
    "         WHERE s.tenant_id = gis_core.current_tenant_id() AND s.release_id = p_release_id",
    "           AND s.region_code = p_region_code AND gis_core.has_region_entitlement(s.release_id, s.region_code)",
    "           AND s.published_at <= CURRENT_DATE AND s.tx_end_date <= CURRENT_DATE",
    "           AND s.precision_level = 'verified_point' AND NOT public.ST_IsEmpty(s.geom)",
    s!"           AND {parcelKeySql} <> ''",
    s!"         GROUP BY {String.intercalate ", " (bucketColumns.map BucketColumn.parcelGroupSql)}, {parcelKeySql}",
    "    )",
    s!"    SELECT {bucketKeySql},",
    s!"           {redactSql "COUNT(*)::INTEGER"},",
    s!"           {Threshold.below.sql},",
    s!"           {redactSql s!"ROUND(AVG(p.unit_price), {priceScale})"}",
    "      FROM parcel_prices p",
    s!"     GROUP BY {bucketKeySql};",
    "END;",
    "$$;",
    "",
    "DO $$",
    "BEGIN",
    "    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_fabric_publisher_role') THEN",
    "        CREATE ROLE gis_fabric_publisher_role NOLOGIN NOBYPASSRLS;",
    "    END IF;",
    "END;",
    "$$;",
    "",
    "-- A database owner must enroll exactly one stamp tenant before any publication.",
    "CREATE TABLE gis_core.fabric_snapshot_scope (",
    "    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),",
    "    tenant_id TEXT NOT NULL UNIQUE REFERENCES gis_core.tenant_catalog(tenant_id)",
    ");",
    "",
    "CREATE TABLE gis_core.fabric_snapshot_approval (",
    "    tenant_id TEXT NOT NULL REFERENCES gis_core.fabric_snapshot_scope(tenant_id),",
    "    release_id TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),",
    "    region_code TEXT NOT NULL,",
    "    content_sha256 TEXT NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),",
    "    review_reference TEXT NOT NULL CHECK (review_reference ~ '[^[:space:]]'),",
    s!"    PRIMARY KEY (tenant_id, {runKeySql})",
    ");",
    "",
    "CREATE TABLE gis_core.fabric_snapshot_run (",
    "    release_id TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),",
    "    region_code TEXT NOT NULL,",
    "    tenant_id TEXT NOT NULL REFERENCES gis_core.fabric_snapshot_scope(tenant_id),",
    "    content_sha256 TEXT NOT NULL,",
    "    review_reference TEXT NOT NULL,",
    "    materialized_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),",
    "    cell_count BIGINT NOT NULL DEFAULT 0 CHECK (cell_count >= 0),",
    s!"    PRIMARY KEY ({runKeySql})",
    ");",
    "",
    "ALTER TABLE gis_core.fabric_sales_snapshot ADD CONSTRAINT fabric_sales_snapshot_run_fk",
    s!"FOREIGN KEY ({runKeySql}) REFERENCES gis_core.fabric_snapshot_run({runKeySql});",
    "",
    "REVOKE ALL ON gis_core.fabric_snapshot_scope, gis_core.fabric_snapshot_approval,",
    "gis_core.fabric_snapshot_run, gis_core.fabric_sales_snapshot",
    "FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_fabric_publisher_role;",
    "",
    "CREATE FUNCTION gis_core.preview_fabric_sales_snapshot(p_release_id TEXT, p_region_code TEXT)",
    "RETURNS TABLE (cells JSONB, content_sha256 TEXT) LANGUAGE sql STABLE",
    "SET search_path = pg_catalog, pg_temp",
    "AS $$",
    "    WITH snapshot AS (",
    "        SELECT COALESCE(jsonb_agg(",
    s!"            to_jsonb(s) - '{suppressionFlag}'",
    s!"            ORDER BY {String.intercalate ", " (bucketColumns.map fun c => s!"s.{c.publicName} COLLATE \"C\"")}",
    "        ), '[]'::JSONB) AS cells",
    "        FROM gis_core.publish_k_anonymous_sales_stats(p_release_id, p_region_code) s",
    previewFilter.sql,
    "    )",
    "    SELECT s.cells, encode(sha256(convert_to(s.cells::TEXT, 'UTF8')), 'hex')",
    "    FROM snapshot s",
    s!"    WHERE {verifyEntitlementSql previewPurpose};",
    "$$;",
    "",
    "REVOKE ALL ON FUNCTION gis_core.preview_fabric_sales_snapshot(TEXT, TEXT)",
    "FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_fabric_publisher_role;",
    "",
    "CREATE FUNCTION gis_core.materialize_fabric_sales_snapshot(p_release_id TEXT, p_region_code TEXT)",
    "RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER",
    "SET search_path = pg_catalog, gis_core, pg_temp",
    "AS $$",
    "DECLARE",
    "    v_caller_tenant_id TEXT := current_setting('app.current_tenant_id', TRUE);",
    "    v_tenant_id TEXT;",
    "    v_cells BIGINT;",
    "    v_review_reference TEXT;",
    s!"    {approvalDigestVar} TEXT;",
    s!"    {candidateDigestVar} TEXT;",
    s!"    {candidateVar} JSONB;",
    "BEGIN",
    "    -- Keep the custom GUC out of the function SET clause so no parameter grant is required.",
    "    PERFORM set_config('app.current_tenant_id', '', TRUE);",
    "    <<publish>>",
    "    BEGIN"
  ] ++ plan.flatMap Step.sql ++ [
    "    END publish;",
    "    PERFORM set_config('app.current_tenant_id', COALESCE(v_caller_tenant_id, ''), TRUE);",
    "    RETURN v_cells;",
    "END;",
    "$$;",
    "",
    "REVOKE ALL ON FUNCTION gis_core.materialize_fabric_sales_snapshot(TEXT, TEXT) FROM PUBLIC;",
    "GRANT USAGE ON SCHEMA gis_core TO gis_fabric_publisher_role;",
    "GRANT EXECUTE ON FUNCTION gis_core.materialize_fabric_sales_snapshot(TEXT, TEXT) TO gis_fabric_publisher_role;",
    ""
  ])

run_cmd do
  let proofs := [`fabric_k_anonymity_refines_contract, `fabric_approval_refines_contract]
  let proofAxioms ← proofs.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled Fabric theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Fabric proof {proof} depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  IO.println (Json.mkObj [
    ("proof_axioms", Json.mkObj proofAxioms),
    ("program", toJson program)]).compress
