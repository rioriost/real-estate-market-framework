CREATE FUNCTION gis_core.read_entitled_mesh(p_release_id TEXT, p_region_code TEXT)
RETURNS TABLE (mesh_code TEXT, grid_row INTEGER, grid_col INTEGER, population INTEGER, households INTEGER, geom geometry)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.mesh_code, m.grid_row, m.grid_col,
           CASE WHEN NOT m.is_confidential THEN m.population END,
           CASE WHEN NOT m.is_confidential THEN m.households END, m.geom
      FROM gis_core.mesh_stat m
     WHERE m.release_id = p_release_id AND m.region_code = p_region_code
       AND gis_core.has_region_entitlement(p_release_id, p_region_code);
$$;

REVOKE ALL ON FUNCTION gis_core.read_entitled_mesh(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gis_core.read_entitled_mesh(TEXT, TEXT) TO gis_app_role;

REVOKE SELECT ON gis_core.mesh_stat FROM PUBLIC, gis_app_role;
REVOKE SELECT (population, households, suppression_symbol) ON gis_core.mesh_stat FROM PUBLIC, gis_app_role;
GRANT SELECT (release_id, region_code, mesh_code, geom) ON gis_core.mesh_stat TO gis_app_role;
