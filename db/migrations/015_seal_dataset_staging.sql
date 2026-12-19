ALTER TABLE gis_core.dataset_release ADD COLUMN stage_status TEXT
    CHECK (stage_status IN ('sealed', 'legacy_unverified'));

LOCK TABLE gis_core.dataset_stage IN SHARE ROW EXCLUSIVE MODE;

-- A legacy registration has no evidence that its draft still matches validation.
UPDATE gis_core.dataset_release r
   SET stage_status = 'legacy_unverified'
  FROM gis_core.dataset_stage s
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
       SET stage_status = 'sealed'
     WHERE release_id = NEW.release_id AND stage_status IS NULL AND NOT is_frozen
       AND dataset_kind IN ('road_graph', 'estat_mesh');
    IF NOT FOUND THEN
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
        IF OLD.stage_status = 'sealed' AND NEW.is_frozen
           AND to_jsonb(NEW) - 'is_frozen' = to_jsonb(OLD) - 'is_frozen' THEN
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
        WHEN 'INSERT' THEN ARRAY[NEW.release_id]
        WHEN 'DELETE' THEN ARRAY[OLD.release_id]
        ELSE ARRAY[OLD.release_id, NEW.release_id]
    END) ORDER BY 1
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
