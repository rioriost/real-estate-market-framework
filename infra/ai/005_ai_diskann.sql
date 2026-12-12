-- =============================================================================
-- 005_ai_diskann.sql
-- Guardrailed AI Similarity Search using Azure HorizonDB `pg_diskann`
-- Principle: Spatial & Bitemporal Hard Filters (`ST_DWithin`, `as_of`, `known_at`)
-- are ALWAYS applied first; vector similarity is used only for candidate ranking.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS vector;
-- On Azure HorizonDB / PostgreSQL Flexible Server:
-- CREATE EXTENSION IF NOT EXISTS pg_diskann;

CREATE TABLE IF NOT EXISTS gis_core.property_feature_embedding (
    tenant_id           TEXT NOT NULL,
    release_id          TEXT NOT NULL,
    sale_id             TEXT NOT NULL,
    embedding_model     TEXT NOT NULL DEFAULT 'text-embedding-3-small',
    feature_summary     TEXT NOT NULL,
    embedding           vector(1536) NOT NULL,
    PRIMARY KEY (tenant_id, release_id, sale_id),
    FOREIGN KEY (tenant_id, release_id, sale_id)
        REFERENCES gis_core.sale_record(tenant_id, release_id, sale_id)
);

ALTER TABLE gis_core.property_feature_embedding ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.property_feature_embedding FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_tenant_embedding ON gis_core.property_feature_embedding;
CREATE POLICY p_tenant_embedding ON gis_core.property_feature_embedding
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

-- Hybrid PostGIS + Vector Similarity Query (Hard Bitemporal & Spatial Guardrail)
CREATE OR REPLACE FUNCTION gis_core.search_similar_comparables(
    p_tenant_id         TEXT,
    p_release_id        TEXT,
    p_subject_lon       DOUBLE PRECISION,
    p_subject_lat       DOUBLE PRECISION,
    p_radius_m          DOUBLE PRECISION,
    p_zone_category     TEXT,
    p_as_of             DATE,
    p_known_at          DATE,
    p_query_embedding   vector(1536),
    p_limit             INTEGER DEFAULT 10
)
RETURNS TABLE (
    sale_id             TEXT,
    distance_m          NUMERIC(10, 2),
    adjusted_unit_man   NUMERIC(12, 4),
    cosine_similarity   DOUBLE PRECISION
) LANGUAGE sql STABLE AS $$
    WITH subject AS (
        SELECT ST_SetSRID(ST_MakePoint(p_subject_lon, p_subject_lat), 4326)::geography AS geog
    )
    SELECT
        s.sale_id,
        ROUND(ST_Distance(s.geom::geography, subject.geog)::numeric, 2) AS distance_m,
        ROUND((s.base_unit_man_yen * s.time_adj_factor)::numeric, 4) AS adjusted_unit_man,
        1.0 - (e.embedding <=> p_query_embedding) AS cosine_similarity
    FROM gis_core.sale_record s
    JOIN gis_core.property_feature_embedding e
      ON e.tenant_id = s.tenant_id
     AND e.release_id = s.release_id
     AND e.sale_id = s.sale_id
    CROSS JOIN subject
    WHERE s.tenant_id = p_tenant_id
      AND s.release_id = p_release_id
      AND s.zone_category = p_zone_category
      AND s.tx_end_date <= p_as_of
      AND s.published_at <= p_known_at
      AND ST_DWithin(s.geom::geography, subject.geog, p_radius_m)
    ORDER BY (e.embedding <=> p_query_embedding) ASC, s.sale_id ASC
    LIMIT p_limit;
$$;
