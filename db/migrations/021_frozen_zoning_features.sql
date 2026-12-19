-- Freeze the tile source and its derived polygons with the rest of the release.
REVOKE TRUNCATE ON gis_core.zone_polygon, gis_core.zone_polygon_subdivided
FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_frozen_zone_features BEFORE INSERT OR UPDATE OR DELETE ON gis_core.zone_polygon
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_frozen_zone_parts BEFORE INSERT OR UPDATE OR DELETE ON gis_core.zone_polygon_subdivided
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_zone_no_truncate BEFORE TRUNCATE ON gis_core.zone_polygon
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE TRIGGER trg_zone_parts_no_truncate BEFORE TRUNCATE ON gis_core.zone_polygon_subdivided
FOR EACH STATEMENT EXECUTE FUNCTION gis_core.guard_staged_features();

CREATE OR REPLACE FUNCTION gis_core.refresh_subdivided_zones(p_release_id TEXT)
RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE
    v_count INTEGER;
BEGIN
    DELETE FROM gis_core.zone_polygon_subdivided WHERE release_id = p_release_id;

    -- Number the output pieces, including multiple pieces of the same polygon.
    INSERT INTO gis_core.zone_polygon_subdivided (release_id, zone_id, sub_idx, region_code, zone_category, geom)
    SELECT z.release_id, z.zone_id,
           ROW_NUMBER() OVER (PARTITION BY z.zone_id ORDER BY part.path, piece.idx),
           z.region_code, z.zone_category, piece.geom
      FROM gis_core.zone_polygon z
      CROSS JOIN LATERAL ST_Dump(z.geom) AS part
      CROSS JOIN LATERAL ST_Subdivide(part.geom, 256) WITH ORDINALITY AS piece(geom, idx)
     WHERE z.release_id = p_release_id;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;
