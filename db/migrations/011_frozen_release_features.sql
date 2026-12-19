REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON gis_core.sale_record FROM PUBLIC, gis_app_role;
REVOKE TRUNCATE ON gis_core.sale_record FROM gis_platform_admin_role;
REVOKE TRUNCATE ON gis_core.road_edge, gis_core.mesh_stat FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE OR REPLACE FUNCTION gis_core.guard_staged_features()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_release TEXT;
    v_frozen BOOLEAN;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'RELEASE_FEATURE_TRUNCATE_FORBIDDEN: %', TG_TABLE_NAME;
    END IF;

    -- Check both sides of a release change and serialize writes against freezing.
    FOR v_release IN SELECT DISTINCT unnest(CASE TG_OP
        WHEN 'INSERT' THEN ARRAY[NEW.release_id]
        WHEN 'DELETE' THEN ARRAY[OLD.release_id]
        ELSE ARRAY[OLD.release_id, NEW.release_id]
    END) ORDER BY 1
    LOOP
        SELECT r.is_frozen INTO v_frozen
          FROM gis_core.dataset_release r
         WHERE r.release_id = v_release
         FOR SHARE OF r;
        IF NOT FOUND THEN
            RAISE foreign_key_violation USING MESSAGE = format('FEATURE_RELEASE_NOT_FOUND: %s', v_release);
        END IF;
        IF v_frozen THEN
            RAISE EXCEPTION 'FROZEN_RELEASE_FEATURES_IMMUTABLE: %', v_release;
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.guard_staged_features() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_frozen_sale_features BEFORE INSERT OR UPDATE OR DELETE ON gis_core.sale_record
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_sale_no_truncate BEFORE TRUNCATE ON gis_core.sale_record
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_road_no_truncate BEFORE TRUNCATE ON gis_core.road_edge
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_mesh_no_truncate BEFORE TRUNCATE ON gis_core.mesh_stat
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_staged_features();
