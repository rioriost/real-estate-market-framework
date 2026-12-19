-- The definer needs UPDATE visibility for FOR SHARE under forced RLS, not permission to change entitlements.
CREATE POLICY p_dataset_entitlement_review_lock ON gis_core.dataset_entitlement
FOR UPDATE TO CURRENT_USER
USING (tenant_id = gis_core.current_tenant_id())
WITH CHECK (FALSE);

CREATE FUNCTION gis_core.require_review_entitlement()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_primary_release TEXT;
    v_road_release TEXT;
    v_region TEXT;
    v_kind TEXT;
    v_geometry_mode TEXT;
    v_release TEXT;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH';
    END IF;

    SELECT r.release_id, NULLIF(r.result_json ->> 'road_release_id', ''), NULLIF(r.result_json ->> 'region_code', ''),
           r.run_kind, r.result_json ->> 'geometry_mode'
      INTO v_primary_release, v_road_release, v_region, v_kind, v_geometry_mode
      FROM gis_core.analysis_run r
     WHERE r.tenant_id = NEW.tenant_id AND r.run_id = NEW.run_id;
    IF NOT FOUND OR v_region IS NULL OR (
        v_kind = 'catchment' AND (
            v_geometry_mode IS NULL OR v_geometry_mode NOT IN ('network', 'euclidean')
            OR (v_geometry_mode = 'network' AND v_road_release IS NULL)
        )
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'RUN_REVIEW_NOT_ENTITLED';
    END IF;

    -- Lock in release order and hold each grant until the decision and outbox write commit.
    FOR v_release IN
        SELECT DISTINCT release_id FROM unnest(ARRAY[v_primary_release, v_road_release]) AS scope(release_id)
        WHERE release_id IS NOT NULL ORDER BY release_id
    LOOP
        PERFORM 1 FROM gis_core.dataset_entitlement e
         WHERE e.tenant_id = NEW.tenant_id AND e.release_id = v_release
         FOR SHARE OF e;
        IF NOT FOUND OR NOT gis_core.verify_entitlement_scope(v_release, v_region) THEN
            RAISE insufficient_privilege USING MESSAGE = 'RUN_REVIEW_NOT_ENTITLED';
        END IF;
    END LOOP;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.require_review_entitlement() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_run_review_scope BEFORE INSERT ON gis_core.run_review
FOR EACH ROW EXECUTE FUNCTION gis_core.require_review_entitlement();
