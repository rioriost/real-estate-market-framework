CREATE OR REPLACE FUNCTION gis_core.publish_k_anonymous_sales_stats(
    p_release_id TEXT, p_region_code TEXT, p_grid_deg DOUBLE PRECISION DEFAULT 0.01,
    p_min_k INTEGER DEFAULT 10
)
RETURNS TABLE (
    snapped_cell_wkt TEXT, zone_category TEXT, land_type TEXT, sample_count INTEGER,
    is_suppressed BOOLEAN, avg_unit_man_yen NUMERIC(12, 4)
) LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF p_min_k IS DISTINCT FROM 10 OR p_grid_deg IS DISTINCT FROM 0.01::DOUBLE PRECISION THEN
        RAISE EXCEPTION 'FIXED_PUBLICATION_POLICY: requires k=10 and grid_deg=0.01';
    END IF;
    RETURN QUERY
    WITH parcel_prices AS (
        SELECT public.ST_AsText(public.ST_SnapToGrid(s.geom, p_grid_deg)) AS cell,
               s.zone_category, s.land_type, AVG(s.base_unit_man_yen * s.time_adj_factor) AS unit_price
          FROM gis_core.sale_record s
         WHERE s.tenant_id = gis_core.current_tenant_id() AND s.release_id = p_release_id
           AND s.region_code = p_region_code AND gis_core.has_region_entitlement(s.release_id, s.region_code)
           AND s.published_at <= CURRENT_DATE AND s.tx_end_date <= CURRENT_DATE
           AND s.precision_level = 'verified_point' AND NOT public.ST_IsEmpty(s.geom)
           AND btrim(s.parcel_pseudo_id) <> ''
         GROUP BY 1, s.zone_category, s.land_type, btrim(s.parcel_pseudo_id)
    )
    SELECT p.cell, p.zone_category, p.land_type,
           CASE WHEN COUNT(*) >= p_min_k THEN COUNT(*)::INTEGER END,
           COUNT(*) < p_min_k,
           CASE WHEN COUNT(*) >= p_min_k THEN ROUND(AVG(p.unit_price), 4) END
      FROM parcel_prices p
     GROUP BY p.cell, p.zone_category, p.land_type;
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_fabric_publisher_role') THEN
        CREATE ROLE gis_fabric_publisher_role NOLOGIN NOBYPASSRLS;
    END IF;
END;
$$;

-- A database owner must enroll exactly one stamp tenant before any publication.
CREATE TABLE gis_core.fabric_snapshot_scope (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    tenant_id TEXT NOT NULL UNIQUE REFERENCES gis_core.tenant_catalog(tenant_id)
);

CREATE TABLE gis_core.fabric_snapshot_approval (
    tenant_id TEXT NOT NULL REFERENCES gis_core.fabric_snapshot_scope(tenant_id),
    release_id TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    region_code TEXT NOT NULL,
    content_sha256 TEXT NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    review_reference TEXT NOT NULL CHECK (review_reference ~ '[^[:space:]]'),
    PRIMARY KEY (tenant_id, release_id, region_code)
);

CREATE TABLE gis_core.fabric_snapshot_run (
    release_id TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    region_code TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES gis_core.fabric_snapshot_scope(tenant_id),
    content_sha256 TEXT NOT NULL,
    review_reference TEXT NOT NULL,
    materialized_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    cell_count BIGINT NOT NULL DEFAULT 0 CHECK (cell_count >= 0),
    PRIMARY KEY (release_id, region_code)
);

ALTER TABLE gis_core.fabric_sales_snapshot ADD CONSTRAINT fabric_sales_snapshot_run_fk
FOREIGN KEY (release_id, region_code) REFERENCES gis_core.fabric_snapshot_run(release_id, region_code);

REVOKE ALL ON gis_core.fabric_snapshot_scope, gis_core.fabric_snapshot_approval,
gis_core.fabric_snapshot_run, gis_core.fabric_sales_snapshot
FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_fabric_publisher_role;

CREATE FUNCTION gis_core.preview_fabric_sales_snapshot(p_release_id TEXT, p_region_code TEXT)
RETURNS TABLE (cells JSONB, content_sha256 TEXT) LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    WITH snapshot AS (
        SELECT COALESCE(jsonb_agg(
            to_jsonb(s) - 'is_suppressed'
            ORDER BY s.snapped_cell_wkt COLLATE "C", s.zone_category COLLATE "C", s.land_type COLLATE "C"
        ), '[]'::JSONB) AS cells
        FROM gis_core.publish_k_anonymous_sales_stats(p_release_id, p_region_code) s
        WHERE NOT s.is_suppressed
    )
    SELECT s.cells, encode(sha256(convert_to(s.cells::TEXT, 'UTF8')), 'hex')
    FROM snapshot s
    WHERE gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'export');
$$;

REVOKE ALL ON FUNCTION gis_core.preview_fabric_sales_snapshot(TEXT, TEXT)
FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_fabric_publisher_role;

CREATE FUNCTION gis_core.materialize_fabric_sales_snapshot(p_release_id TEXT, p_region_code TEXT)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, gis_core, pg_temp
AS $$
DECLARE
    v_caller_tenant_id TEXT := current_setting('app.current_tenant_id', TRUE);
    v_tenant_id TEXT;
    v_cells BIGINT;
    v_review_reference TEXT;
    v_approved_sha256 TEXT;
    v_candidate_sha256 TEXT;
    v_candidate JSONB;
BEGIN
    -- Keep the custom GUC out of the function SET clause so no parameter grant is required.
    PERFORM set_config('app.current_tenant_id', '', TRUE);
    <<publish>>
    BEGIN
        SELECT t.tenant_id INTO v_tenant_id
          FROM gis_core.fabric_snapshot_scope s JOIN gis_core.tenant_catalog t USING (tenant_id)
         WHERE t.isolation_mode = 'DEPLOYMENT_STAMP' AND t.fabric_mirror_enabled
         FOR SHARE OF s, t;
        IF NOT FOUND THEN
            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_STAMP_NOT_ENROLLED';
        END IF;
        PERFORM set_config('app.current_tenant_id', v_tenant_id, TRUE);
        PERFORM 1
          FROM gis_core.dataset_entitlement e JOIN gis_core.dataset_release r USING (release_id)
         WHERE e.tenant_id = v_tenant_id AND e.release_id = p_release_id
           AND r.dataset_kind IN ('tenant_sales', 'mlit_sales')
           AND r.valid_from <= CURRENT_DATE AND r.published_at <= CURRENT_DATE
           AND gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'export');
        IF NOT FOUND THEN
            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_RELEASE_NOT_EXPORT_ENTITLED';
        END IF;

        SELECT cell_count INTO v_cells FROM gis_core.fabric_snapshot_run
         WHERE release_id = p_release_id AND region_code = p_region_code;
        IF FOUND THEN
            EXIT publish;
        END IF;

        SELECT a.review_reference, a.content_sha256 INTO v_review_reference, v_approved_sha256
          FROM gis_core.fabric_snapshot_approval a
         WHERE a.tenant_id = v_tenant_id AND a.release_id = p_release_id AND a.region_code = p_region_code
         FOR SHARE;
        IF NOT FOUND THEN
            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_SNAPSHOT_NOT_APPROVED';
        END IF;

        -- Seal each release/region once, even if no cells qualify. Replays cannot disclose deltas.
        INSERT INTO gis_core.fabric_snapshot_run (release_id, region_code, tenant_id, content_sha256, review_reference)
        VALUES (p_release_id, p_region_code, v_tenant_id, v_approved_sha256, v_review_reference)
        ON CONFLICT (release_id, region_code) DO NOTHING;
        IF NOT FOUND THEN
            SELECT cell_count INTO STRICT v_cells FROM gis_core.fabric_snapshot_run
             WHERE release_id = p_release_id AND region_code = p_region_code;
            EXIT publish;
        END IF;

        -- Check export and collect the exact cells in one statement snapshot.
        SELECT c.cells, c.content_sha256 INTO v_candidate, v_candidate_sha256
          FROM gis_core.preview_fabric_sales_snapshot(p_release_id, p_region_code) c;
        IF NOT FOUND THEN
            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_RELEASE_NOT_EXPORT_ENTITLED';
        END IF;
        IF v_candidate_sha256 IS DISTINCT FROM v_approved_sha256 THEN
            RAISE insufficient_privilege USING MESSAGE = 'FABRIC_SNAPSHOT_REVIEW_STALE';
        END IF;
        INSERT INTO gis_core.fabric_sales_snapshot (
            release_id, region_code, snapped_cell_wkt, zone_category, land_type, sample_count, avg_unit_man_yen
        )
        SELECT p_release_id, p_region_code, s.snapped_cell_wkt, s.zone_category, s.land_type, s.sample_count, s.avg_unit_man_yen
          FROM jsonb_to_recordset(v_candidate) AS s (
              snapped_cell_wkt TEXT, zone_category TEXT, land_type TEXT, sample_count INTEGER, avg_unit_man_yen NUMERIC
          );
        GET DIAGNOSTICS v_cells = ROW_COUNT;
        UPDATE gis_core.fabric_snapshot_run SET cell_count = v_cells
         WHERE release_id = p_release_id AND region_code = p_region_code;
    END publish;
    PERFORM set_config('app.current_tenant_id', COALESCE(v_caller_tenant_id, ''), TRUE);
    RETURN v_cells;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.materialize_fabric_sales_snapshot(TEXT, TEXT) FROM PUBLIC;
GRANT USAGE ON SCHEMA gis_core TO gis_fabric_publisher_role;
GRANT EXECUTE ON FUNCTION gis_core.materialize_fabric_sales_snapshot(TEXT, TEXT) TO gis_fabric_publisher_role;
