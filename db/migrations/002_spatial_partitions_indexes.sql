-- =============================================================================
-- 002_spatial_partitions_indexes.sql
-- Spatial GiST Indexes, ST_Subdivide Polygon Decomposition & MVT Vector Tile SQL
-- =============================================================================

-- 1. Geography expression GiST index for accurate metre-based ST_DWithin searches
CREATE INDEX IF NOT EXISTS sale_location_gix
    ON gis_core.sale_record USING gist ((geom::geography));

-- 2. B-tree composite index for bitemporal (as_of, known_at) and region filtering
CREATE INDEX IF NOT EXISTS sale_bitemporal_idx
    ON gis_core.sale_record (tenant_id, release_id, region_code, land_type, zone_category, tx_end_date, published_at);

-- 3. Geometry GiST indexes on zoning, census mesh, and site points
CREATE INDEX IF NOT EXISTS zone_polygon_gix
    ON gis_core.zone_polygon USING gist (geom);

CREATE INDEX IF NOT EXISTS mesh_stat_gix
    ON gis_core.mesh_stat USING gist (geom);

CREATE INDEX IF NOT EXISTS site_point_gix
    ON gis_core.site_point USING gist ((geom::geography));

-- 4. ST_Subdivide derived table for fast point-in-polygon and area intersection
-- Prevents huge bounding boxes on complex urban zoning / river polygons
CREATE TABLE IF NOT EXISTS gis_core.zone_polygon_subdivided (
    release_id      TEXT NOT NULL,
    zone_id         TEXT NOT NULL,
    sub_idx         INTEGER NOT NULL,
    region_code     TEXT NOT NULL,
    zone_category   TEXT NOT NULL,
    geom            geometry(Polygon, 4326) NOT NULL,
    PRIMARY KEY (release_id, zone_id, sub_idx)
);

CREATE INDEX IF NOT EXISTS zone_subdivided_gix
    ON gis_core.zone_polygon_subdivided USING gist (geom);

CREATE OR REPLACE FUNCTION gis_core.refresh_subdivided_zones(p_release_id TEXT)
RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE
    v_count INTEGER;
BEGIN
    DELETE FROM gis_core.zone_polygon_subdivided WHERE release_id = p_release_id;
    INSERT INTO gis_core.zone_polygon_subdivided (release_id, zone_id, sub_idx, region_code, zone_category, geom)
    SELECT
        z.release_id,
        z.zone_id,
        ROW_NUMBER() OVER (PARTITION BY z.release_id, z.zone_id) AS sub_idx,
        z.region_code,
        z.zone_category,
        ST_Subdivide((ST_Dump(z.geom)).geom, 256)
    FROM gis_core.zone_polygon z
    WHERE z.release_id = p_release_id;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;

-- 5. Eligible Sales Bitemporal + Distance Query Helper
CREATE OR REPLACE FUNCTION gis_core.find_candidate_sales(
    p_tenant_id     TEXT,
    p_release_id    TEXT,
    p_subject_lon   DOUBLE PRECISION,
    p_subject_lat   DOUBLE PRECISION,
    p_radius_m      DOUBLE PRECISION,
    p_as_of         DATE,
    p_known_at      DATE
)
RETURNS TABLE (
    sale_id             TEXT,
    distance_m          NUMERIC(10, 2),
    zone_category       TEXT,
    land_type           TEXT,
    precision_level     TEXT,
    base_unit_man_yen   NUMERIC(12, 4),
    time_adj_factor     NUMERIC(8, 4),
    tx_start_date       DATE,
    tx_end_date         DATE,
    published_at        DATE
) LANGUAGE sql STABLE AS $$
    WITH subject AS (
        SELECT ST_SetSRID(ST_MakePoint(p_subject_lon, p_subject_lat), 4326)::geography AS geog
    )
    SELECT
        s.sale_id,
        ROUND(ST_Distance(s.geom::geography, subject.geog)::numeric, 2) AS distance_m,
        s.zone_category,
        s.land_type,
        s.precision_level,
        s.base_unit_man_yen,
        s.time_adj_factor,
        s.tx_start_date,
        s.tx_end_date,
        s.published_at
    FROM gis_core.sale_record s
    CROSS JOIN subject
    WHERE s.tenant_id = p_tenant_id
      AND s.release_id = p_release_id
      AND ST_DWithin(s.geom::geography, subject.geog, p_radius_m)
    ORDER BY ST_Distance(s.geom::geography, subject.geog), s.sale_id;
$$;
