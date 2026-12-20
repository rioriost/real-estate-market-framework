-- Run only against the disposable database, as the migration owner.
BEGIN;

-- Exercise the definer under forced RLS even when the test database was migrated by a superuser.
CREATE ROLE fabric_fixture_snapshot_owner NOLOGIN NOBYPASSRLS;
GRANT USAGE, CREATE ON SCHEMA gis_core TO fabric_fixture_snapshot_owner;
GRANT SELECT, UPDATE ON gis_core.fabric_snapshot_scope, gis_core.tenant_catalog TO fabric_fixture_snapshot_owner;
GRANT SELECT, UPDATE ON gis_core.fabric_snapshot_approval TO fabric_fixture_snapshot_owner;
GRANT SELECT ON gis_core.dataset_entitlement, gis_core.dataset_release, gis_core.sale_record TO fabric_fixture_snapshot_owner;
GRANT SELECT, INSERT, UPDATE ON gis_core.fabric_snapshot_run TO fabric_fixture_snapshot_owner;
GRANT INSERT ON gis_core.fabric_sales_snapshot TO fabric_fixture_snapshot_owner;
GRANT EXECUTE ON FUNCTION gis_core.preview_fabric_sales_snapshot(TEXT, TEXT) TO fabric_fixture_snapshot_owner;
ALTER FUNCTION gis_core.materialize_fabric_sales_snapshot(TEXT, TEXT) OWNER TO fabric_fixture_snapshot_owner;

SET LOCAL ROLE fabric_fixture_snapshot_owner;
DO $$
BEGIN
    EXECUTE pg_get_functiondef('gis_core.materialize_fabric_sales_snapshot(text,text)'::regprocedure);
END;
$$;
RESET ROLE;

DO $$
BEGIN
    IF has_function_privilege('gis_app_role', 'gis_core.materialize_fabric_sales_snapshot(text,text)', 'EXECUTE')
       OR has_function_privilege('gis_platform_admin_role', 'gis_core.materialize_fabric_sales_snapshot(text,text)', 'EXECUTE')
       OR has_function_privilege('gis_fabric_publisher_role', 'gis_core.preview_fabric_sales_snapshot(text,text)', 'EXECUTE')
       OR has_table_privilege('gis_fabric_publisher_role', 'gis_core.sale_record', 'SELECT')
       OR has_table_privilege('gis_fabric_publisher_role', 'gis_core.fabric_snapshot_approval', 'INSERT, UPDATE, DELETE')
       OR has_table_privilege('gis_platform_admin_role', 'gis_core.fabric_snapshot_approval', 'INSERT, UPDATE, DELETE')
       OR has_table_privilege('gis_app_role', 'gis_core.fabric_snapshot_approval', 'INSERT, UPDATE, DELETE')
       OR has_table_privilege('gis_fabric_publisher_role', 'gis_core.fabric_sales_snapshot', 'INSERT') THEN
        RAISE EXCEPTION 'FABRIC_PUBLISHER_PRIVILEGE_LEAK';
    END IF;
END;
$$;

SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101');
    RAISE EXCEPTION 'FABRIC_UNENROLLED_PUBLISHED';
EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'FABRIC_STAMP_NOT_ENROLLED' THEN RAISE; END IF;
END;
$$;
RESET ROLE;

INSERT INTO gis_core.fabric_snapshot_scope (tenant_id) VALUES ('tenant-urban-rls');
SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101');
    RAISE EXCEPTION 'FABRIC_SHARED_DATABASE_PUBLISHED';
EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'FABRIC_STAMP_NOT_ENROLLED' THEN RAISE; END IF;
END;
$$;
RESET ROLE;
UPDATE gis_core.fabric_snapshot_scope SET tenant_id = 'tenant-mitsui-stamp';

INSERT INTO gis_core.dataset_release (
    release_id, source_provider, dataset_kind, srid, raw_sha256, is_frozen, valid_from, published_at, license_summary
) VALUES (
    'fabric-fixture', 'synthetic', 'tenant_sales', 4326, repeat('0', 64), FALSE,
    CURRENT_DATE - 2, CURRENT_DATE - 1, 'fixture'
), (
    'fabric-fixture-next', 'synthetic', 'tenant_sales', 4326, repeat('1', 64), TRUE,
    CURRENT_DATE - 2, CURRENT_DATE - 1, 'fixture'
), (
    'fabric-fixture-draft', 'synthetic', 'tenant_sales', 4326, repeat('2', 64), FALSE,
    CURRENT_DATE - 2, CURRENT_DATE - 1, 'fixture'
);
INSERT INTO gis_core.dataset_entitlement VALUES (
    'tenant-mitsui-stamp', 'fabric-fixture', ARRAY['13101', '13102'], 18, FALSE, CURRENT_DATE + 1, 'fixture'
), (
    'tenant-mitsui-stamp', 'fabric-fixture-next', ARRAY['13102'], 18, TRUE, CURRENT_DATE + 1, 'fixture-next'
);

WITH fixture (tenant_id, sale_id, parcel_id, lon, price, publication_day) AS (
    SELECT 'tenant-mitsui-stamp', 'public-' || i, 'parcel-public-' || i, 139.75, 20, CURRENT_DATE - 1
      FROM generate_series(1, 10) i
    UNION ALL
    SELECT 'tenant-mitsui-stamp', 'repeat-public', 'parcel-public-1', 139.75, 40, CURRENT_DATE - 1
    UNION ALL
    SELECT 'tenant-mitsui-stamp', 'hidden-' || i, 'parcel-hidden-' || i, 139.76, 80, CURRENT_DATE - 1
      FROM generate_series(1, 9) i
    UNION ALL
    SELECT 'tenant-mitsui-stamp', 'repeat-hidden', 'parcel-hidden-1', 139.76, 120, CURRENT_DATE - 1
    UNION ALL
    SELECT 'tenant-mitsui-stamp', 'future-hidden', 'parcel-hidden-10', 139.76, 80, CURRENT_DATE + 1
    UNION ALL
    SELECT 'tenant-urban-rls', 'other-tenant', 'parcel-other', 139.76, 80, CURRENT_DATE - 1
)
INSERT INTO gis_core.sale_record (
    tenant_id, release_id, sale_id, region_code, parcel_pseudo_id, land_type, zone_category, precision_level,
    price_yen, area_m2, base_unit_man_yen, tx_start_date, tx_end_date, published_at, geom
)
SELECT tenant_id, 'fabric-fixture', sale_id, '13101', parcel_id, 'vacant_land', 'residential', 'verified_point',
       10000000, 50, price, CURRENT_DATE - 2, CURRENT_DATE - 2, publication_day,
       ST_SetSRID(ST_MakePoint(lon, 35.68), 4326)
FROM fixture;

SET LOCAL ROLE gis_platform_admin_role;
SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';
INSERT INTO gis_core.sale_record (
    tenant_id, release_id, sale_id, region_code, parcel_pseudo_id, land_type, zone_category, precision_level,
    price_yen, area_m2, base_unit_man_yen, tx_start_date, tx_end_date, published_at, geom
) VALUES (
    'tenant-mitsui-stamp', 'fabric-fixture-draft', 'draft-sale', '13101', 'parcel-draft',
    'vacant_land', 'residential', 'verified_point', 10000000, 50, 20,
    CURRENT_DATE - 2, CURRENT_DATE - 2, CURRENT_DATE - 1, ST_SetSRID(ST_MakePoint(139.75, 35.68), 4326)
);
UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = 'fabric-fixture';
RESET ROLE;
RESET app.current_tenant_id;

SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101');
    RAISE EXCEPTION 'FABRIC_EXPORT_WITHOUT_LICENSE';
EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'FABRIC_RELEASE_NOT_EXPORT_ENTITLED' THEN RAISE; END IF;
END;
$$;
RESET ROLE;
UPDATE gis_core.dataset_entitlement SET allow_export = TRUE
WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture';

SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101');
    RAISE EXCEPTION 'FABRIC_EXPORT_WITHOUT_DISCLOSURE_REVIEW';
EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'FABRIC_SNAPSHOT_NOT_APPROVED' THEN RAISE; END IF;
END;
$$;
RESET ROLE;

-- A valid digest for a different candidate must not authorize publication.
SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';
INSERT INTO gis_core.fabric_snapshot_approval (tenant_id, release_id, region_code, content_sha256, review_reference)
SELECT 'tenant-mitsui-stamp', 'fabric-fixture', '13101', c.content_sha256, 'fixture-review-13101'
FROM gis_core.preview_fabric_sales_snapshot('fabric-fixture', '13102') c;
RESET app.current_tenant_id;

SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    BEGIN
        PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101');
        RAISE EXCEPTION 'FABRIC_PUBLISHED_STALE_REVIEW';
    EXCEPTION WHEN insufficient_privilege THEN
        IF SQLERRM <> 'FABRIC_SNAPSHOT_REVIEW_STALE' THEN RAISE; END IF;
    END;
    PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13102');
    RAISE EXCEPTION 'FABRIC_REVIEW_REUSED_IN_ANOTHER_REGION';
EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'FABRIC_SNAPSHOT_NOT_APPROVED' THEN RAISE; END IF;
END;
$$;
RESET ROLE;

SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';
UPDATE gis_core.fabric_snapshot_approval a SET content_sha256 = c.content_sha256
FROM gis_core.preview_fabric_sales_snapshot('fabric-fixture', '13101') c
WHERE a.tenant_id = 'tenant-mitsui-stamp' AND a.release_id = 'fabric-fixture' AND a.region_code = '13101';
INSERT INTO gis_core.fabric_snapshot_approval (tenant_id, release_id, region_code, content_sha256, review_reference)
SELECT 'tenant-mitsui-stamp', 'fabric-fixture', '13102', c.content_sha256, 'fixture-review-13102'
FROM gis_core.preview_fabric_sales_snapshot('fabric-fixture', '13102') c;
RESET app.current_tenant_id;

SET LOCAL ROLE gis_fabric_publisher_role;
SET LOCAL app.current_tenant_id = 'tenant-urban-rls';
DO $$
BEGIN
    IF gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101') <> 1
       OR gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13102') <> 0 THEN
        RAISE EXCEPTION 'FABRIC_MATERIALIZATION_OR_SCOPE_FAILED';
    END IF;
    IF gis_core.current_tenant_id() IS DISTINCT FROM 'tenant-urban-rls' THEN
        RAISE EXCEPTION 'FABRIC_MATERIALIZATION_CHANGED_CALLER_TENANT';
    END IF;
    BEGIN
        PERFORM gis_core.materialize_fabric_sales_snapshot('fabric-fixture-next', '13102');
        RAISE EXCEPTION 'FABRIC_REVIEW_REUSED_IN_ANOTHER_RELEASE';
    EXCEPTION WHEN insufficient_privilege THEN
        IF SQLERRM <> 'FABRIC_SNAPSHOT_NOT_APPROVED' THEN RAISE; END IF;
    END;
    IF gis_core.current_tenant_id() IS DISTINCT FROM 'tenant-urban-rls' THEN
        RAISE EXCEPTION 'FABRIC_DENIAL_CHANGED_CALLER_TENANT';
    END IF;
END;
$$;
RESET ROLE;

-- Even an authorized loader cannot change frozen rows on either side of a release move.
SET LOCAL ROLE gis_platform_admin_role;
SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';
DO $$
DECLARE
    mutation TEXT;
BEGIN
    FOR mutation IN SELECT unnest(ARRAY[
        $sql$INSERT INTO gis_core.sale_record
             SELECT tenant_id, release_id, 'late-sale', region_code, parcel_pseudo_id, land_type, zone_category,
                    precision_level, price_yen, area_m2, base_unit_man_yen, time_adj_factor,
                    tx_start_date, tx_end_date, published_at, geom
               FROM gis_core.sale_record
              WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture' AND sale_id = 'public-2'$sql$,
        $sql$UPDATE gis_core.sale_record SET base_unit_man_yen = 88
              WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture' AND sale_id = 'public-2'$sql$,
        $sql$DELETE FROM gis_core.sale_record
              WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture' AND sale_id = 'public-2'$sql$,
        $sql$UPDATE gis_core.sale_record SET release_id = 'fabric-fixture-draft'
              WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture' AND sale_id = 'public-2'$sql$
    ]) LOOP
        BEGIN
            EXECUTE mutation;
            RAISE EXCEPTION 'FROZEN_SALE_MUTATION_ALLOWED: %', mutation;
        EXCEPTION WHEN raise_exception THEN
            IF SQLERRM <> 'FROZEN_RELEASE_FEATURES_IMMUTABLE: fabric-fixture' THEN RAISE; END IF;
        END;
    END LOOP;
END;
$$;
RESET ROLE;

-- Forced RLS deliberately hides draft sales from the platform role.
DO $$
BEGIN
    BEGIN
        UPDATE gis_core.sale_record SET release_id = 'fabric-fixture'
        WHERE tenant_id = 'tenant-mitsui-stamp' AND release_id = 'fabric-fixture-draft' AND sale_id = 'draft-sale';
        RAISE EXCEPTION 'DRAFT_SALE_MOVED_TO_FROZEN_RELEASE';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'FROZEN_RELEASE_FEATURES_IMMUTABLE: fabric-fixture' THEN RAISE; END IF;
    END;
    TRUNCATE gis_core.sale_record;
    RAISE EXCEPTION 'FROZEN_SALES_TRUNCATED';
EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'RELEASE_FEATURE_TRUNCATE_FORBIDDEN: sale_record' THEN RAISE; END IF;
END;
$$;

RESET app.current_tenant_id;
SET LOCAL ROLE gis_fabric_publisher_role;
DO $$
BEGIN
    IF gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13101') <> 1
       OR gis_core.materialize_fabric_sales_snapshot('fabric-fixture', '13102') <> 0 THEN
        RAISE EXCEPTION 'FABRIC_REPLAY_COUNT_CHANGED';
    END IF;
    IF gis_core.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION 'FABRIC_REPLAY_SET_CALLER_TENANT';
    END IF;
END;
$$;
RESET ROLE;

DO $$
DECLARE
    v_row gis_core.fabric_sales_snapshot%ROWTYPE;
BEGIN
    IF gis_core.verify_fabric_publication_no_pii() IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'FABRIC_PUBLICATION_INCLUDES_UNREVIEWED_TABLE';
    END IF;
    SELECT * INTO STRICT v_row FROM gis_core.fabric_sales_snapshot WHERE release_id = 'fabric-fixture';
    IF v_row.region_code <> '13101' OR v_row.snapped_cell_wkt <> 'POINT(139.75 35.68)'
       OR v_row.sample_count <> 10 OR v_row.avg_unit_man_yen <> 21 THEN
        RAISE EXCEPTION 'FABRIC_SNAPSHOT_INCORRECT: %', v_row;
    END IF;
    IF NOT EXISTS (
        SELECT FROM gis_core.fabric_snapshot_run
        WHERE release_id = 'fabric-fixture' AND region_code = '13102' AND cell_count = 0
          AND review_reference = 'fixture-review-13102'
          AND content_sha256 = encode(sha256(convert_to('[]', 'UTF8')), 'hex')
    ) THEN
        RAISE EXCEPTION 'FABRIC_EMPTY_RELEASE_NOT_SEALED';
    END IF;
    IF NOT EXISTS (
        SELECT
        FROM gis_core.fabric_snapshot_run r JOIN gis_core.fabric_snapshot_approval a USING (tenant_id, release_id, region_code)
        WHERE r.release_id = 'fabric-fixture' AND r.region_code = '13101'
          AND r.review_reference = a.review_reference AND r.content_sha256 = a.content_sha256
    ) THEN
        RAISE EXCEPTION 'FABRIC_SNAPSHOT_APPROVAL_NOT_RECORDED';
    END IF;
END;
$$;

ROLLBACK;
