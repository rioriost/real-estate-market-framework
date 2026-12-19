CREATE FUNCTION gis_core.analysis_run_inputs(p_kind TEXT, p_release_id TEXT, p_result JSONB)
RETURNS TABLE (release_id TEXT, region_code TEXT)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH scope AS (
        SELECT NULLIF(p_result ->> 'region_code', '') AS region_code,
               NULLIF(p_result ->> 'road_release_id', '') AS road_release_id,
               p_result ->> 'geometry_mode' AS geometry_mode
    )
    SELECT DISTINCT input.release_id, scope.region_code
      FROM scope CROSS JOIN LATERAL unnest(ARRAY[p_release_id, scope.road_release_id]) AS input(release_id)
     WHERE p_release_id IS NOT NULL AND scope.region_code IS NOT NULL AND input.release_id IS NOT NULL
       AND (p_kind = 'valuation' OR (p_kind = 'catchment' AND (
           scope.geometry_mode = 'euclidean' OR (scope.geometry_mode = 'network' AND scope.road_release_id IS NOT NULL)
       )));
$$;

CREATE FUNCTION gis_core.analysis_run_is_entitled(
    p_kind TEXT, p_release_id TEXT, p_result JSONB, p_purpose TEXT DEFAULT 'query'
)
RETURNS BOOLEAN LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(bool_and(gis_core.verify_entitlement_scope(i.release_id, i.region_code, p_purpose)), FALSE)
      FROM gis_core.analysis_run_inputs(p_kind, p_release_id, p_result) i
     WHERE p_purpose IN ('query', 'export');
$$;

REVOKE ALL ON FUNCTION gis_core.analysis_run_inputs(TEXT, TEXT, JSONB),
                       gis_core.analysis_run_is_entitled(TEXT, TEXT, JSONB, TEXT)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gis_core.analysis_run_inputs(TEXT, TEXT, JSONB),
                          gis_core.analysis_run_is_entitled(TEXT, TEXT, JSONB, TEXT)
TO gis_app_role, gis_platform_admin_role;

CREATE OR REPLACE FUNCTION gis_core.lock_run_query_entitlements(p_kind TEXT, p_release_id TEXT, p_result JSONB)
RETURNS BOOLEAN LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_input RECORD;
BEGIN
    FOR v_input IN
        SELECT i.release_id, i.region_code FROM gis_core.analysis_run_inputs(p_kind, p_release_id, p_result) i
        ORDER BY i.release_id
    LOOP
        PERFORM 1 FROM gis_core.dataset_entitlement e
         WHERE e.tenant_id = gis_core.current_tenant_id() AND e.release_id = v_input.release_id
         FOR SHARE OF e;
        IF NOT FOUND OR NOT gis_core.verify_entitlement_scope(v_input.release_id, v_input.region_code) THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    RETURN FOUND;
END;
$$;

CREATE POLICY p_entitled_analysis_run ON gis_core.analysis_run
AS RESTRICTIVE FOR SELECT TO gis_app_role, gis_platform_admin_role
USING (gis_core.analysis_run_is_entitled(run_kind, release_id, result_json));

CREATE POLICY p_entitled_comparable_evidence ON gis_core.comparable_evidence
AS RESTRICTIVE FOR SELECT TO gis_app_role, gis_platform_admin_role
USING (EXISTS (
    SELECT FROM gis_core.analysis_run r
    WHERE r.tenant_id = comparable_evidence.tenant_id AND r.run_id = comparable_evidence.run_id
));

CREATE POLICY p_entitled_mesh_contribution ON gis_core.mesh_contribution
AS RESTRICTIVE FOR SELECT TO gis_app_role, gis_platform_admin_role
USING (EXISTS (
    SELECT FROM gis_core.analysis_run r
    WHERE r.tenant_id = mesh_contribution.tenant_id AND r.run_id = mesh_contribution.run_id
));
