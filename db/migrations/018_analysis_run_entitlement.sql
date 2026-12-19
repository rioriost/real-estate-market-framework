CREATE FUNCTION gis_core.lock_run_query_entitlements(p_kind TEXT, p_release_id TEXT, p_result JSONB)
RETURNS BOOLEAN LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_region TEXT := NULLIF(p_result ->> 'region_code', '');
    v_road_release TEXT := NULLIF(p_result ->> 'road_release_id', '');
    v_geometry_mode TEXT := p_result ->> 'geometry_mode';
    v_release TEXT;
BEGIN
    IF p_release_id IS NULL OR v_region IS NULL OR (
        p_kind = 'catchment' AND (
            v_geometry_mode IS NULL OR v_geometry_mode NOT IN ('network', 'euclidean')
            OR (v_geometry_mode = 'network' AND v_road_release IS NULL)
        )
    ) THEN
        RETURN FALSE;
    END IF;

    -- Hold every grant through commit, in the same order for saves and reviews.
    FOR v_release IN
        SELECT DISTINCT release_id FROM unnest(ARRAY[p_release_id, v_road_release]) AS scope(release_id)
        WHERE release_id IS NOT NULL ORDER BY release_id
    LOOP
        PERFORM 1 FROM gis_core.dataset_entitlement e
         WHERE e.tenant_id = gis_core.current_tenant_id() AND e.release_id = v_release
         FOR SHARE OF e;
        IF NOT FOUND OR NOT gis_core.verify_entitlement_scope(v_release, v_region) THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.lock_run_query_entitlements(TEXT, TEXT, JSONB)
FROM PUBLIC, gis_app_role, gis_platform_admin_role;

ALTER POLICY p_dataset_entitlement_review_lock ON gis_core.dataset_entitlement RENAME TO p_dataset_entitlement_run_lock;

CREATE OR REPLACE FUNCTION gis_core.require_review_entitlement()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_kind TEXT;
    v_release_id TEXT;
    v_result JSONB;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH';
    END IF;

    SELECT r.run_kind, r.release_id, r.result_json INTO v_kind, v_release_id, v_result
      FROM gis_core.analysis_run r
     WHERE r.tenant_id = NEW.tenant_id AND r.run_id = NEW.run_id;
    IF NOT FOUND OR NOT gis_core.lock_run_query_entitlements(v_kind, v_release_id, v_result) THEN
        RAISE insufficient_privilege USING MESSAGE = 'RUN_REVIEW_NOT_ENTITLED';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION gis_core.require_analysis_run_entitlement()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH';
    END IF;
    IF NOT gis_core.lock_run_query_entitlements(NEW.run_kind, NEW.release_id, NEW.result_json) THEN
        RAISE insufficient_privilege USING MESSAGE = 'ANALYSIS_RUN_NOT_ENTITLED';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.require_analysis_run_entitlement() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_analysis_run_entitlement BEFORE INSERT ON gis_core.analysis_run
FOR EACH ROW EXECUTE FUNCTION gis_core.require_analysis_run_entitlement();
