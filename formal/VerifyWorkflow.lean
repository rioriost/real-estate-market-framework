import Lean

open Lean

namespace WorkflowProof

-- A release payload represents all columns other than is_frozen, including the JSONB
-- projection's PostgreSQL equality. IDs and kinds are non-null; stage_status is nullable.
private inductive StageStatus where
  | sealed
  | legacyUnverified
  deriving DecidableEq

private def StageStatus.sql : StageStatus → String
  | .sealed => "'sealed'"
  | .legacyUnverified => "'legacy_unverified'"

private structure Release where
  id : String
  kind : String
  frozen : Bool
  status : Option StageStatus
  metadata : String

private def payload (r : Release) := (r.id, r.kind, r.status, r.metadata)

private structure Stage where
  release : String
  tenant : String

private def roadKind := "road_graph"
private def meshKind := "estat_mesh"
private def supported (kind : String) : Bool := kind == roadKind || kind == meshKind
private def kindSql := s!"('{roadKind}', '{meshKind}')"

private inductive SealCheck where
  | matchingRelease | notRegistered | notFrozen | supportedKind

private def sealChecks : List SealCheck :=
  [.matchingRelease, .notRegistered, .notFrozen, .supportedKind]

private def SealCheck.holds (r : Release) (stage : Stage) : SealCheck → Bool
  | .matchingRelease => r.id == stage.release
  | .notRegistered => r.status.isNone
  | .notFrozen => !r.frozen
  | .supportedKind => supported r.kind

private def SealCheck.sql : SealCheck → String
  | .matchingRelease => "release_id = NEW.release_id"
  | .notRegistered => "stage_status IS NULL"
  | .notFrozen => "NOT is_frozen"
  | .supportedKind => s!"dataset_kind IN {kindSql}"

private def register (operation : String) (r : Release) (stage : Stage) : Option Release :=
  if operation == "INSERT" && sealChecks.all (SealCheck.holds r stage)
  then some { r with status := some .sealed } else none

-- Registration is the authority here, not a proof of geometry validation.
-- The already-frozen branch deliberately admits registered legacy releases.
private def ready (r : Release) : Bool := r.frozen || r.status == some .sealed

private def readySql := s!"(r.is_frozen OR r.stage_status = {StageStatus.sealed.sql})"

private def joined (r : Release) (s : Stage) (target tenant : String) : Bool :=
  r.id == s.release && r.id == target && s.tenant == tenant

private def publishReady (r : Release) (s : Stage) (target tenant : String) : Bool :=
  joined r s target tenant && ready r

private def releaseWriteAllowed (old : Release) (new : Option Release) : Bool :=
  if old.frozen then false
  else
    match new with
    | none => old.status.isNone
    | some n =>
      if old.status == some .sealed && n.frozen && payload n == payload old then true
      else old.status.isNone

private inductive FeatureWrite where
  | insert (newId : String)
  | delete (oldId : String)
  | update (oldId newId : String)
  | truncate

private inductive FeatureSlot where
  | old | new

private def FeatureSlot.sql : FeatureSlot → String
  | .old => "OLD.release_id"
  | .new => "NEW.release_id"

private def insertSlots : List FeatureSlot := [.new]
private def deleteSlots : List FeatureSlot := [.old]
private def updateSlots : List FeatureSlot := [.old, .new]

private def selectedFeatureIds (write : FeatureWrite) : Option (List String) :=
  let ids (old new : String) := List.map (fun
    | FeatureSlot.old => old
    | FeatureSlot.new => new)
  match write with
  | .insert id => some (ids "" id insertSlots)
  | .delete id => some (ids id "" deleteSlots)
  | .update old new => some (ids old new updateSlots)
  | .truncate => none

private def draft (lookup : String → Option Release) (id : String) : Bool :=
  match lookup id with
  | none => false
  | some r => !r.frozen && r.status.isNone

private def editFeatures (lookup : String → Option Release) (write : FeatureWrite) : Bool :=
  match selectedFeatureIds write with
  | none => false
  | some ids => ids.all (draft lookup)

private def writable (lookup : String → Option Release) (id : String) : Prop :=
  ∃ r, lookup id = some r ∧ r.frozen = false ∧ r.status = none

private theorem draft_iff (lookup : String → Option Release) (id : String) :
    draft lookup id = true ↔ writable lookup id := by
  cases h : lookup id <;> simp [draft, writable, h]

private inductive FeatureTable where
  | mesh | road

private def FeatureTable.kind : FeatureTable → String
  | .mesh => meshKind
  | .road => roadKind

private def FeatureTable.table : FeatureTable → String
  | .mesh => "mesh_stat"
  | .road => "road_edge"

private def validFeatureKey (table : FeatureTable) (id kind : String) (release : Release) : Bool :=
  kind == table.kind && id == release.id && kind == release.kind

private structure Pointer where
  tenant : String
  kind : String
  current : String
  previous : Option String

private def Pointer.key (p : Pointer) := (p.tenant, p.kind)
private def pointerColumns := "tenant_id, dataset_kind"
private abbrev Catalog := List (Release × Stage)

private def validTarget (catalog : Catalog) (p : Pointer) (target : String) : Bool :=
  catalog.any (fun (r, s) => joined r s target p.tenant && r.kind == p.kind && r.frozen)

private def validTargets (catalog : Catalog) (p : Pointer) : Bool :=
  supported p.kind &&
    some p.current != p.previous &&
    validTarget catalog p p.current &&
    (p.previous.map (validTarget catalog p)).getD true

private inductive TransitionCheck where
  | sameKey | sameCurrent | samePrevious | saveCurrent | restorePrevious

private def TransitionCheck.holds (old new : Pointer) : TransitionCheck → Bool
  | .sameKey => new.key == old.key
  | .sameCurrent => new.current == old.current
  | .samePrevious => new.previous == old.previous
  | .saveCurrent => new.previous == some old.current
  | .restorePrevious => some new.current == old.previous

private def TransitionCheck.sql : TransitionCheck → String
  | .sameKey => "NEW.tenant_id = OLD.tenant_id AND NEW.dataset_kind = OLD.dataset_kind"
  | .sameCurrent => "NEW.current_release = OLD.current_release"
  | .samePrevious => "NEW.previous_release IS NOT DISTINCT FROM OLD.previous_release"
  | .saveCurrent => "NEW.previous_release IS NOT DISTINCT FROM OLD.current_release"
  | .restorePrevious => "NEW.current_release IS NOT DISTINCT FROM OLD.previous_release"

private def noPreviousSql := "NEW.previous_release IS NULL"

private def transitionAllowed (old : Option Pointer) (new : Pointer) : Bool :=
  match old with
  | none => new.previous.isNone
  | some p =>
    let check := TransitionCheck.holds p new
    check .sameKey &&
    (if check .sameCurrent then check .samePrevious
     else check .saveCurrent || (check .restorePrevious && new.previous.isNone))

private def pointerWrite (catalog : Catalog) (old : Option Pointer) (new : Pointer) : Bool :=
  validTargets catalog new && transitionAllowed old new

private def publishPointer (tenant kind target : String) (old : Option Pointer) : Pointer :=
  match old with
  | none => ⟨tenant, kind, target, none⟩
  | some p => if p.current == target then p else ⟨tenant, kind, target, some p.current⟩

private def rollbackPointer (p : Pointer) (tenant kind expected : String) : Option Pointer :=
  if p.tenant == tenant && p.kind == kind && p.current == expected then
    p.previous.map (fun previous => { p with current := previous, previous := none })
  else none

-- The linked DDL supplies key and non-null constraints. We assume PostgreSQL
-- enforces them, runs enabled triggers and executes transactions atomically;
-- conflicting writers see the serialized state under the linked locks or abort.
-- SQL text/JSONB equality and the psycopg transaction context are trusted.
private def uniqueKeys (rows : List Pointer) : Prop :=
  rows.Pairwise (fun l r => l.key ≠ r.key)

private theorem unique_current (rows : List Pointer) (hUnique : uniqueKeys rows)
    (l r : Pointer) (hl : l ∈ rows) (hr : r ∈ rows) (hKey : l.key = r.key) :
    l.current = r.current := by
  induction rows with
  | nil => cases hl
  | cons p tail ih =>
    obtain ⟨head, rest⟩ := List.pairwise_cons.mp hUnique
    rcases List.mem_cons.mp hl with hl | hl
    · subst l
      rcases List.mem_cons.mp hr with hr | hr
      · subst r
        rfl
      · exact False.elim ((head r hr) hKey)
    · rcases List.mem_cons.mp hr with hr | hr
      · subst r
        exact False.elim ((head l hl) hKey.symm)
      · exact ih rest hl hr

private def targetContract (catalog : Catalog) (p : Pointer) (id : String) : Prop :=
  ∃ r s, (r, s) ∈ catalog ∧ r.id = id ∧ s.release = id ∧
    s.tenant = p.tenant ∧ r.kind = p.kind ∧ r.frozen = true

private theorem target_iff (catalog : Catalog) (p : Pointer) (id : String) :
    validTarget catalog p id = true ↔ targetContract catalog p id := by
  simp only [validTarget, List.any_eq_true, Prod.exists, joined, Bool.and_eq_true, beq_iff_eq, targetContract]
  constructor
  · rintro ⟨r, s, hm, ⟨⟨⟨hj, hi⟩, ht⟩, hk⟩, hf⟩
    exact ⟨r, s, hm, hi, hj.symm.trans hi, ht, hk, hf⟩
  · rintro ⟨r, s, hm, hi, hs, ht, hk, hf⟩
    exact ⟨r, s, hm, ⟨⟨⟨hi.trans hs.symm, hi⟩, ht⟩, hk⟩, hf⟩

private def transitionContract (old : Option Pointer) (new : Pointer) : Prop :=
  match old with
  | none => new.previous = none
  | some p =>
    new.key = p.key ∧
      ((new.current = p.current ∧ new.previous = p.previous) ∨
       (new.current ≠ p.current ∧
        (new.previous = some p.current ∨ (p.previous = some new.current ∧ new.previous = none))))

private theorem transition_iff (old : Option Pointer) (new : Pointer) :
    transitionAllowed old new = true ↔ transitionContract old new := by
  cases old with
  | none => simp [transitionAllowed, transitionContract]
  | some p =>
    have he : (some new.current = p.previous) ↔ p.previous = some new.current := eq_comm
    by_cases h : new.current = p.current <;>
      simp [transitionAllowed, TransitionCheck.holds, transitionContract, h, and_assoc, he]

private theorem rollback_iff (p : Pointer) (tenant kind expected : String) (next : Pointer) :
    rollbackPointer p tenant kind expected = some next ↔
      p.tenant = tenant ∧ p.kind = kind ∧ p.current = expected ∧
      ∃ id, p.previous = some id ∧ next = { p with current := id, previous := none } := by
  cases hp : p.previous <;> by_cases ht : p.tenant = tenant <;> by_cases hk : p.kind = kind <;>
    by_cases hc : p.current = expected <;> simp [rollbackPointer, hp, ht, hk, hc]
  exact eq_comm

private theorem rollback_preserves_write (catalog : Catalog) (p next : Pointer) (tenant kind expected : String)
    (valid : validTargets catalog p = true)
    (rolled : rollbackPointer p tenant kind expected = some next) :
    pointerWrite catalog (some p) next = true := by
  obtain ⟨_, _, _, prev, hp, rfl⟩ := (rollback_iff p tenant kind expected next).mp rolled
  simp [validTargets, hp] at valid
  obtain ⟨⟨⟨supports, different⟩, _⟩, prevValid⟩ := valid
  have sameTarget :
      validTarget catalog { p with current := prev, previous := none } prev = validTarget catalog p prev := rfl
  simp [pointerWrite, validTargets, supports, sameTarget, prevValid, transitionAllowed, TransitionCheck.holds, Pointer.key,
    Ne.symm different, hp]

private theorem publish_preserves_transition (tenant kind target : String) (old : Option Pointer)
    (h : ∀ p ∈ old, p.key = (tenant, kind)) :
    transitionAllowed old (publishPointer tenant kind target old) = true := by
  cases old with
  | none => rfl
  | some p =>
    have hk := h p (by simp)
    by_cases hc : p.current = target
    · simp [publishPointer, hc, transitionAllowed, TransitionCheck.holds]
    · have hd : target ≠ p.current := Ne.symm hc
      simp [publishPointer, hc, transitionAllowed, TransitionCheck.holds, Pointer.key, hd, ← hk]

end WorkflowProof

open WorkflowProof

theorem workflow_validated_stage_refines_contract (catalog : Catalog) (p : Pointer)
    (r : Release) (s : Stage) (release tenant : String) :
    (publishReady r s release tenant = true ↔
      r.id = release ∧ s.release = release ∧ s.tenant = tenant ∧ (r.frozen = true ∨ r.status = some .sealed)) ∧
    (publishReady r s release tenant = true ∧ r.frozen = false →
      releaseWriteAllowed r (some { r with frozen := true }) = true) ∧
    (validTargets catalog p = true →
      targetContract catalog p p.current ∧ ∀ id, p.previous = some id → targetContract catalog p id) := by
  have ready_iff : publishReady r s release tenant = true ↔
      r.id = release ∧ s.release = release ∧ s.tenant = tenant ∧ (r.frozen = true ∨ r.status = some .sealed) := by
    simp only [publishReady, joined, ready, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨⟨⟨hj, hi⟩, ht⟩, hr⟩
      exact ⟨hi, hj.symm.trans hi, ht, hr⟩
    · rintro ⟨hi, hs, ht, hr⟩
      exact ⟨⟨⟨hi.trans hs.symm, hi⟩, ht⟩, hr⟩
  refine ⟨ready_iff, ?_, ?_⟩
  · rintro ⟨allowed, hf⟩
    have hs : r.status = some .sealed := by simpa [hf] using (ready_iff.mp allowed).2.2.2
    simp [releaseWriteAllowed, hf, hs, payload]
  · rw [validTargets]
    simp only [Bool.and_eq_true, target_iff]
    rintro ⟨⟨_, hc⟩, hp⟩
    refine ⟨hc, ?_⟩
    intro id hid
    simp [hid, target_iff] at hp
    exact hp

theorem workflow_stage_seal_refines_contract (action : String) (r r' : Release) (s : Stage)
    (candidate : Option Release) (lookup : String → Option Release) (write : FeatureWrite)
    (table : FeatureTable) (id kind : String) :
    (register action r s = some r' ↔
      action = "INSERT" ∧ r.id = s.release ∧ r.status = none ∧ r.frozen = false ∧
        (r.kind = roadKind ∨ r.kind = meshKind) ∧ r' = { r with status := some .sealed }) ∧
    (r.frozen = true → releaseWriteAllowed r candidate = false) ∧
    (r.status ≠ none → (releaseWriteAllowed r candidate = true ↔
      r.frozen = false ∧ r.status = some .sealed ∧
        ∃ n, candidate = some n ∧ n.frozen = true ∧ payload n = payload r)) ∧
    (editFeatures lookup write = true ↔
      match write with
      | .insert new => writable lookup new
      | .delete old => writable lookup old
      | .update old new => writable lookup old ∧ writable lookup new
      | .truncate => False) ∧
    (validFeatureKey table id kind r = true ↔
      id = r.id ∧ kind = table.kind ∧ r.kind = table.kind) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · by_cases h : action = "INSERT" ∧ r.id = s.release ∧ r.status = none ∧
        r.frozen = false ∧ (r.kind = roadKind ∨ r.kind = meshKind)
    · obtain ⟨ha, hi, hs, hf, hk⟩ := h
      simpa [register, sealChecks, SealCheck.holds, supported, ha, hi, hs, hf, hk] using
        (eq_comm : { r with status := some .sealed } = r' ↔ r' = { r with status := some .sealed })
    · have noSeal : ¬ (action = "INSERT" ∧ (((r.id = s.release ∧ r.status = none) ∧ r.frozen = false) ∧
          (r.kind = roadKind ∨ r.kind = meshKind))) := by
        rintro ⟨ha, ⟨⟨hi, hs⟩, hf⟩, hk⟩
        exact h ⟨ha, hi, hs, hf, hk⟩
      simp [register, sealChecks, SealCheck.holds, supported, noSeal, ← and_assoc, h]
  · intro hf
    simp [releaseWriteAllowed, hf]
  · intro hs
    cases candidate <;> cases hf : r.frozen <;>
      simp [releaseWriteAllowed, hf, hs, and_assoc]
  · cases write <;> simp [editFeatures, selectedFeatureIds, insertSlots, deleteSlots, updateSlots, draft_iff]
  · simp only [validFeatureKey, Bool.and_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨⟨hk, hi⟩, hr⟩
      exact ⟨hi, hk, hr.symm.trans hk⟩
    · rintro ⟨hi, hk, hr⟩
      exact ⟨⟨hk, hi⟩, hk.trans hr.symm⟩

theorem workflow_active_release_refines_contract (catalog : Catalog) (rows : List Pointer)
    (old : Option Pointer) (new p next : Pointer) (tenant kind target : String) :
    (uniqueKeys rows → ∀ left right, left ∈ rows → right ∈ rows →
      left.key = right.key → left.current = right.current) ∧
    (pointerWrite catalog old new = true ↔
      (new.kind = roadKind ∨ new.kind = meshKind) ∧ new.previous ≠ some new.current ∧
      targetContract catalog new new.current ∧
      (∀ id, new.previous = some id → targetContract catalog new id) ∧ transitionContract old new) ∧
    ((∀ prior ∈ old, prior.key = (tenant, kind)) →
      transitionAllowed old (publishPointer tenant kind target old) = true) ∧
    (rollbackPointer p tenant kind target = some next ↔
      p.tenant = tenant ∧ p.kind = kind ∧ p.current = target ∧
      ∃ id, p.previous = some id ∧ next = { p with current := id, previous := none }) ∧
    (validTargets catalog p = true → rollbackPointer p tenant kind target = some next →
      pointerWrite catalog (some p) next = true) ∧
    (rollbackPointer p tenant kind target = some next →
      ∀ t k expected, rollbackPointer next t k expected = none) := by
  refine ⟨unique_current rows, ?_, publish_preserves_transition tenant kind target old,
    rollback_iff p tenant kind target next, rollback_preserves_write catalog p next tenant kind target, ?_⟩
  · cases h : new.previous with
    | none =>
      simp [pointerWrite, validTargets, supported, target_iff, transition_iff, h, and_assoc]
    | some prev =>
      simp [pointerWrite, validTargets, supported, target_iff, transition_iff, h, and_assoc, ne_comm]
  · intro hr t k expected
    obtain ⟨_, _, _, id, _, rfl⟩ := (rollback_iff p tenant kind target next).mp hr
    simp [rollbackPointer]

namespace WorkflowProof

private def publicationTable : String := r#"CREATE TABLE gis_core.dataset_publication (
    tenant_id TEXT NOT NULL REFERENCES gis_core.tenant_catalog(tenant_id),
    dataset_kind TEXT NOT NULL,
    current_release TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    previous_release TEXT REFERENCES gis_core.dataset_release(release_id),
"# ++ s!"    PRIMARY KEY ({pointerColumns})\n);\n"

private def releaseTrigger := r#"CREATE TRIGGER trg_dataset_release_immutability
BEFORE UPDATE OR DELETE ON gis_core.dataset_release
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_frozen_release_immutability();
"#

private def featureTrigger (name table event timing granularity : String) : String :=
  s!"CREATE TRIGGER {name} {timing} {event} ON gis_core.{table}\n" ++
    s!"FOR EACH {granularity} EXECUTE FUNCTION gis_core.guard_staged_features();\n"

private def rowFeatureTrigger (name table : String) :=
  featureTrigger name table "INSERT OR UPDATE OR DELETE" "BEFORE" "ROW"

private def truncateFeatureTrigger (name table : String) :=
  featureTrigger name table "TRUNCATE" "BEFORE" "STATEMENT"

private def registrationTable := r#"CREATE TABLE gis_core.dataset_stage (
    release_id TEXT PRIMARY KEY REFERENCES gis_core.dataset_release(release_id),
    tenant_id TEXT NOT NULL REFERENCES gis_core.tenant_catalog(tenant_id)
);
"#

private def sealSql : String :=
  s!"ALTER TABLE gis_core.dataset_release ADD COLUMN stage_status TEXT\n" ++
  s!"    CHECK (stage_status IN ({StageStatus.sealed.sql}, {StageStatus.legacyUnverified.sql}));\n" ++ r#"
LOCK TABLE gis_core.dataset_stage IN SHARE ROW EXCLUSIVE MODE;

-- A legacy registration has no evidence that its draft still matches validation.
UPDATE gis_core.dataset_release r
"# ++ s!"   SET stage_status = {StageStatus.legacyUnverified.sql}\n" ++ r#"  FROM gis_core.dataset_stage s
 WHERE r.release_id = s.release_id AND NOT r.is_frozen;

REVOKE INSERT, UPDATE ON gis_core.dataset_release FROM PUBLIC, gis_app_role, gis_platform_admin_role;
GRANT INSERT (release_id, source_provider, dataset_kind, srid, coord_transform_ver, raw_sha256,
              is_frozen, valid_from, published_at, license_summary, created_at),
      UPDATE (release_id, source_provider, dataset_kind, srid, coord_transform_ver, raw_sha256,
              is_frozen, valid_from, published_at, license_summary, created_at)
ON gis_core.dataset_release TO gis_platform_admin_role;

REVOKE UPDATE, DELETE, TRUNCATE ON gis_core.dataset_stage FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE FUNCTION gis_core.guard_dataset_stage()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'DATASET_STAGE_IMMUTABLE';
    END IF;

    -- Create a new row version so feature writers with older snapshots cannot miss the seal.
    UPDATE gis_core.dataset_release
"# ++ s!"       SET stage_status = {StageStatus.sealed.sql}\n" ++
  "     WHERE " ++ String.intercalate " AND " ((sealChecks.take 3).map SealCheck.sql) ++ "\n" ++
  "       AND " ++ String.intercalate " AND " ((sealChecks.drop 3).map SealCheck.sql) ++ ";\n" ++ r#"    IF NOT FOUND THEN
        RAISE EXCEPTION 'DATASET_STAGE_REQUIRES_DRAFT: %', NEW.release_id;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.guard_dataset_stage() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_seal_dataset_stage AFTER INSERT ON gis_core.dataset_stage
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_dataset_stage();

CREATE TRIGGER trg_dataset_stage_immutable BEFORE UPDATE OR DELETE ON gis_core.dataset_stage
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_dataset_stage();

CREATE TRIGGER trg_dataset_stage_no_truncate BEFORE TRUNCATE ON gis_core.dataset_stage
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_dataset_stage();

CREATE OR REPLACE FUNCTION gis_core.enforce_frozen_release_immutability()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.is_frozen THEN
        RAISE EXCEPTION 'FROZEN_RELEASE_IMMUTABLE: Dataset release % is frozen and cannot be modified or deleted.', OLD.release_id;
    END IF;
    IF TG_OP = 'UPDATE' THEN
"# ++ s!"        IF OLD.stage_status = {StageStatus.sealed.sql} AND NEW.is_frozen\n" ++
  r#"           AND to_jsonb(NEW) - 'is_frozen' = to_jsonb(OLD) - 'is_frozen' THEN
            RETURN NEW;
        END IF;
    END IF;
    IF OLD.stage_status IS NOT NULL THEN
        RAISE EXCEPTION 'STAGED_RELEASE_IMMUTABLE: %', OLD.release_id;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION gis_core.guard_staged_features()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_release TEXT;
    v_frozen BOOLEAN;
    v_stage_status TEXT;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'RELEASE_FEATURE_TRUNCATE_FORBIDDEN: %', TG_TABLE_NAME;
    END IF;

    -- Check both sides of a release change and serialize writes against sealing and freezing.
    FOR v_release IN SELECT DISTINCT unnest(CASE TG_OP
"# ++
  s!"        WHEN 'INSERT' THEN ARRAY[{String.intercalate ", " (insertSlots.map FeatureSlot.sql)}]\n" ++
  s!"        WHEN 'DELETE' THEN ARRAY[{String.intercalate ", " (deleteSlots.map FeatureSlot.sql)}]\n" ++
  s!"        ELSE ARRAY[{String.intercalate ", " (updateSlots.map FeatureSlot.sql)}]\n" ++
  r#"    END) ORDER BY 1
    LOOP
        SELECT r.is_frozen, r.stage_status INTO v_frozen, v_stage_status
          FROM gis_core.dataset_release r
         WHERE r.release_id = v_release
         FOR SHARE OF r;
        IF NOT FOUND THEN
            RAISE foreign_key_violation USING MESSAGE = format('FEATURE_RELEASE_NOT_FOUND: %s', v_release);
        END IF;
        IF v_frozen THEN
            RAISE EXCEPTION 'FROZEN_RELEASE_FEATURES_IMMUTABLE: %', v_release;
        END IF;
        IF v_stage_status IS NOT NULL THEN
            RAISE EXCEPTION 'STAGED_RELEASE_FEATURES_IMMUTABLE: %', v_release;
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
"#

private def publicationSql : String := r#"CREATE FUNCTION gis_core.valid_dataset_publication(
    p_tenant TEXT, p_kind TEXT, p_current TEXT, p_previous TEXT
)
RETURNS BOOLEAN LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
"# ++ s!"    SELECT p_kind IN {kindSql}\n" ++ r#"       AND p_current IS NOT NULL
       AND p_current IS DISTINCT FROM p_previous
       AND NOT EXISTS (
           SELECT FROM unnest(ARRAY[p_current, p_previous]) AS target(release_id)
            WHERE target.release_id IS NOT NULL AND NOT EXISTS (
                SELECT FROM gis_core.dataset_stage s JOIN gis_core.dataset_release r USING (release_id)
                 WHERE r.release_id = target.release_id AND s.tenant_id = p_tenant
                   AND r.dataset_kind = p_kind AND r.is_frozen
            )
       );
$$;

REVOKE ALL ON FUNCTION gis_core.valid_dataset_publication(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, gis_app_role;
GRANT EXECUTE ON FUNCTION gis_core.valid_dataset_publication(TEXT, TEXT, TEXT, TEXT) TO gis_platform_admin_role;

DO $$
DECLARE
    v_tenant TEXT;
    v_kind TEXT;
BEGIN
    -- Check every tenant even when the migration owner does not bypass RLS.
    ALTER TABLE gis_core.dataset_publication NO FORCE ROW LEVEL SECURITY;
    SELECT p.tenant_id, p.dataset_kind INTO v_tenant, v_kind
      FROM gis_core.dataset_publication p
     WHERE NOT gis_core.valid_dataset_publication(p.tenant_id, p.dataset_kind, p.current_release, p.previous_release)
     ORDER BY p.tenant_id, p.dataset_kind LIMIT 1;
    IF FOUND THEN
        RAISE check_violation USING MESSAGE = format('INVALID_EXISTING_DATASET_PUBLICATION: %s / %s', v_tenant, v_kind);
    END IF;
    ALTER TABLE gis_core.dataset_publication FORCE ROW LEVEL SECURITY;
END;
$$;

CREATE FUNCTION gis_core.guard_dataset_publication()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_valid_transition BOOLEAN;
BEGIN
    IF NOT gis_core.valid_dataset_publication(NEW.tenant_id, NEW.dataset_kind, NEW.current_release, NEW.previous_release) THEN
        RAISE check_violation USING MESSAGE = 'DATASET_PUBLICATION_TARGET_INVALID';
    END IF;

    IF TG_OP = 'INSERT' THEN
"# ++ s!"        v_valid_transition := {noPreviousSql};\n" ++
  "    ELSE\n" ++ s!"        v_valid_transition := {TransitionCheck.sameKey.sql}\n" ++
  s!"            AND CASE WHEN {TransitionCheck.sameCurrent.sql}\n" ++
  s!"                THEN {TransitionCheck.samePrevious.sql}\n" ++
  s!"                ELSE {TransitionCheck.saveCurrent.sql}\n" ++
  s!"                    OR ({TransitionCheck.restorePrevious.sql} AND {noPreviousSql})\n" ++ r#"            END;
    END IF;
    IF NOT v_valid_transition THEN
        RAISE check_violation USING MESSAGE = 'DATASET_PUBLICATION_TRANSITION_INVALID';
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.guard_dataset_publication() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_dataset_publication_integrity AFTER INSERT OR UPDATE ON gis_core.dataset_publication
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_dataset_publication();
"#

private def FeatureTable.kindDdl (f : FeatureTable) : String :=
  s!"    ALTER TABLE gis_core.{f.table}\n" ++
  s!"        ADD COLUMN dataset_kind TEXT NOT NULL DEFAULT '{f.kind}',\n" ++
  s!"        ADD CONSTRAINT {f.table}_dataset_kind_check CHECK (dataset_kind = '{f.kind}'),\n" ++
  s!"        ADD CONSTRAINT {f.table}_release_kind_fkey\n" ++
  "            FOREIGN KEY (release_id, dataset_kind) REFERENCES gis_core.dataset_release (release_id, dataset_kind),\n" ++
  s!"        DROP CONSTRAINT {f.table}_release_id_fkey;\n"

private def kindDdl := r#"DO $$
BEGIN
    -- Validate existing features across all regions even for a non-BYPASSRLS migration owner.
    ALTER TABLE gis_core.mesh_stat NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.road_edge NO FORCE ROW LEVEL SECURITY;

    ALTER TABLE gis_core.dataset_release ADD CONSTRAINT dataset_release_id_kind_key UNIQUE (release_id, dataset_kind);

"# ++ FeatureTable.mesh.kindDdl ++ "\n" ++ FeatureTable.road.kindDdl ++ r#"
    ALTER TABLE gis_core.mesh_stat FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.road_edge FORCE ROW LEVEL SECURITY;
END;
$$;
"#

private def selectReadySql := r#"SELECT r.dataset_kind, r.is_frozen FROM gis_core.dataset_release r
  JOIN gis_core.dataset_stage s USING (release_id)
 WHERE r.release_id = %s AND s.tenant_id = %s
"# ++ s!"   AND {readySql}\n" ++ r#" -- Allow rollback to take the release's foreign-key lock while we wait on its pointer.
 FOR NO KEY UPDATE OF r
"#

private def freezeSql := "UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = %s\n"

private def upsertSql := "INSERT INTO gis_core.dataset_publication (tenant_id, dataset_kind, current_release)\n" ++
  s!"VALUES (%s, %s, %s) ON CONFLICT ({pointerColumns}) DO UPDATE\n" ++ r#"   SET previous_release = gis_core.dataset_publication.current_release,
       current_release = EXCLUDED.current_release
 WHERE gis_core.dataset_publication.current_release <> EXCLUDED.current_release
"#

private def rollbackSql := r#"UPDATE gis_core.dataset_publication
   SET current_release = previous_release, previous_release = NULL
 WHERE tenant_id = %s AND dataset_kind = %s AND current_release = %s AND previous_release IS NOT NULL
RETURNING current_release
"#

private def bundle : List (String × String) := [
  ("005:release-trigger", releaseTrigger),
  ("007:publication-table", publicationTable),
  ("007:stage-table", registrationTable),
  ("007:road-rows", rowFeatureTrigger "trg_frozen_road_features" FeatureTable.road.table),
  ("007:mesh-rows", rowFeatureTrigger "trg_frozen_mesh_features" FeatureTable.mesh.table),
  ("011:sale-rows", rowFeatureTrigger "trg_frozen_sale_features" "sale_record"),
  ("011:sale-truncate", truncateFeatureTrigger "trg_sale_no_truncate" "sale_record"),
  ("011:road-truncate", truncateFeatureTrigger "trg_road_no_truncate" FeatureTable.road.table),
  ("011:mesh-truncate", truncateFeatureTrigger "trg_mesh_no_truncate" FeatureTable.mesh.table),
  ("015", sealSql),
  ("016", publicationSql),
  ("017", kindDdl),
  ("021:zone-rows", rowFeatureTrigger "trg_frozen_zone_features" "zone_polygon"),
  ("021:zone-part-rows", rowFeatureTrigger "trg_frozen_zone_parts" "zone_polygon_subdivided"),
  ("021:zone-truncate", truncateFeatureTrigger "trg_zone_no_truncate" "zone_polygon"),
  ("021:zone-part-truncate", truncateFeatureTrigger "trg_zone_parts_no_truncate" "zone_polygon_subdivided"),
  ("publish:select", selectReadySql),
  ("publish:freeze", freezeSql),
  ("publish:upsert", upsertSql),
  ("rollback:update", rollbackSql)
]

run_cmd do
  let checked := [ `workflow_validated_stage_refines_contract, `workflow_stage_seal_refines_contract,
    `workflow_active_release_refines_contract ]
  let proofs ← checked.mapM fun proof => do
    match (← getEnv).find? proof with
    | some (.thmInfo _) => pure ()
    | _ => throwError "Missing compiled workflow theorem {proof}"
    let axioms ← collectAxioms proof
    for dependency in axioms do
      unless dependency == `propext || dependency == `Quot.sound do
        throwError "Workflow proof depends on an unapproved axiom: {dependency}"
    pure (proof.toString, toJson (axioms.map Name.toString))
  let program := String.join (bundle.map fun (name, source) => s!"-- {name}\n{source}")
  IO.println (Json.mkObj [("proof_axioms", Json.mkObj proofs), ("program", toJson program)]).compress

end WorkflowProof
