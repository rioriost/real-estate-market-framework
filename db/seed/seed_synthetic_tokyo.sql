-- =============================================================================
-- seed_synthetic_tokyo.sql
-- Seeds the reference valuation case (Fig. 1: 150 m2 residential land, sales A-E)
-- and the 40-cell synthetic catchment grid (Fig. 3: Store A, Candidate B, river/bridge)
-- =============================================================================

INSERT INTO gis_core.tenant_catalog (
    tenant_id, display_name, isolation_mode, stamp_horizondb_host, stamp_storage_account, stamp_key_vault_uri, fabric_mirror_enabled
) VALUES
    ('tenant-mitsui-stamp', '霞が関リアルティ鑑定（Deployment Stamp既定）', 'DEPLOYMENT_STAMP', 'hdb-stamp-mitsui.japaneast.horizondb.azure.com', 'ststampmitsuigis', 'https://kv-stamp-mitsui.vault.azure.net/', TRUE),
    ('tenant-urban-rls', 'アーバン開発リテール（共有クラスタ＋RLS選択）', 'SHARED_RLS', 'hdb-shared-pool.japaneast.horizondb.azure.com', 'stsharedpoolgis', 'https://kv-shared-pool.vault.azure.net/', TRUE)
ON CONFLICT (tenant_id) DO NOTHING;

INSERT INTO gis_core.dataset_release (
    release_id, source_provider, dataset_kind, srid, coord_transform_ver, raw_sha256, is_frozen, valid_from, published_at, license_summary
) VALUES
    ('rel-2026-q4', 'MLIT Reinfolib + Tenant Verified Closings', 'tenant_sales', 4326, 'PROJ-9.5-JGD2024', '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', FALSE, '2025-10-01', '2026-10-01', 'Commercial Appraisal & Internal Export Permitted'),
    ('estat-2025-r2', 'Synthetic census mesh fixture', 'estat_mesh', 4326, 'PROJ-9.5-JGD2024', '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a', FALSE, '2025-01-01', '2026-04-01', 'Catchment Aggregation Permitted; Preserve Confidential Cells'),
    ('roads-tokyo-fixture', 'Synthetic road topology fixture', 'road_graph', 4326, 'EPSG:6677', encode(digest('roads-tokyo-fixture-v1', 'sha256'), 'hex'), FALSE, '2025-01-01', '2026-04-01', 'Test data only')
ON CONFLICT (release_id) DO NOTHING;

INSERT INTO gis_core.dataset_entitlement (
    tenant_id, release_id, allowed_regions, max_zoom, allow_export, expires_at, entitlement_hash
) VALUES
    ('tenant-mitsui-stamp', 'rel-2026-q4', ARRAY['13101', '13102', '13103', '13104'], 18, TRUE, '2027-12-31', 'ent-mitsui-2026q4'),
    ('tenant-mitsui-stamp', 'estat-2025-r2', ARRAY['13101', '13102', '13103', '13104'], 18, TRUE, '2027-12-31', 'ent-mitsui-estat'),
    ('tenant-urban-rls', 'rel-2026-q4', ARRAY['13101', '13102'], 16, TRUE, '2027-12-31', 'ent-urban-2026q4'),
    ('tenant-urban-rls', 'estat-2025-r2', ARRAY['13101', '13102'], 16, TRUE, '2027-12-31', 'ent-urban-estat'),
    ('tenant-mitsui-stamp', 'roads-tokyo-fixture', ARRAY['13101'], 18, TRUE, '2027-12-31', 'ent-mitsui-road-fixture'),
    ('tenant-urban-rls', 'roads-tokyo-fixture', ARRAY['13101'], 16, TRUE, '2027-12-31', 'ent-urban-road-fixture')
ON CONFLICT (tenant_id, release_id) DO NOTHING;

-- Subject Property (150 m2 Residential Land in 13101)
INSERT INTO gis_core.site_point (
    tenant_id, site_id, site_role, site_name, region_code, zone_category, area_m2, grid_row, grid_col, geom
) VALUES
    ('tenant-mitsui-stamp', 'subj-101', 'valuation_subject', '対象地（千代田住宅街区・150m²更地）', '13101', 'residential', 150.00, NULL, NULL, ST_SetSRID(ST_MakePoint(139.750000, 35.680000), 4326)),
    ('tenant-mitsui-stamp', 'store-A', 'existing_store', '既存店A（西岸駅前店）', '13101', 'residential', 280.00, 3, 3, ST_SetSRID(ST_MakePoint(139.747800, 35.678200), 4326)),
    ('tenant-mitsui-stamp', 'store-B', 'candidate_store', '出店候補B（東岸橋詰候補地）', '13101', 'residential', 310.00, 1, 5, ST_SetSRID(ST_MakePoint(139.752200, 35.681800), 4326))
ON CONFLICT (tenant_id, site_id) DO NOTHING;

-- 5 Comparable Sales (A, B, C, D, E matching Section 04 of Design Spec)
DO $$
BEGIN
    PERFORM 1 FROM gis_core.dataset_release WHERE release_id = 'rel-2026-q4' AND NOT is_frozen FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO gis_core.sale_record (
        tenant_id, release_id, sale_id, region_code, parcel_pseudo_id, land_type, zone_category,
        precision_level, price_yen, area_m2, base_unit_man_yen, time_adj_factor,
        tx_start_date, tx_end_date, published_at, geom
    ) VALUES
        ('tenant-mitsui-stamp', 'rel-2026-q4', 'A', '13101', 'parcel-p-001', 'vacant_land', 'residential', 'verified_point', 25200000, 140.00, 18.0000, 1.0000, '2026-06-15', '2026-06-15', '2026-07-01', ST_SetSRID(ST_MakePoint(139.7466861, 35.6800000), 4326)),
        ('tenant-mitsui-stamp', 'rel-2026-q4', 'B', '13101', 'parcel-p-002', 'vacant_land', 'residential', 'verified_point', 28500000, 150.00, 19.0000, 1.0500, '2026-02-10', '2026-02-10', '2026-03-01', ST_SetSRID(ST_MakePoint(139.7500000, 35.6836051), 4326)),
        ('tenant-mitsui-stamp', 'rel-2026-q4', 'C', '13101', 'parcel-p-003', 'vacant_land', 'residential', 'verified_point', 35200000, 160.00, 22.0000, 1.0000, '2026-08-20', '2026-08-20', '2026-09-05', ST_SetSRID(ST_MakePoint(139.7539054, 35.6768134), 4326)),
        ('tenant-mitsui-stamp', 'rel-2026-q4', 'D', '13101', 'parcel-p-004', 'vacant_land', 'commercial',  'verified_point', 54000000, 180.00, 30.0000, 1.0000, '2026-07-12', '2026-07-12', '2026-08-01', ST_SetSRID(ST_MakePoint(139.7561860, 35.6799998), 4326)),
        ('tenant-mitsui-stamp', 'rel-2026-q4', 'E', '13101', 'parcel-p-005', 'vacant_land', 'residential', 'verified_point', 29250000, 150.00, 19.5000, 1.0000, '2026-09-18', '2026-09-18', '2026-10-15', ST_SetSRID(ST_MakePoint(139.7483755, 35.6763582), 4326)),
        ('tenant-urban-rls', 'rel-2026-q4', 'A', '13101', 'parcel-p-001', 'vacant_land', 'residential', 'verified_point', 25200000, 140.00, 18.0000, 1.0000, '2026-06-15', '2026-06-15', '2026-07-01', ST_SetSRID(ST_MakePoint(139.7466861, 35.6800000), 4326)),
        ('tenant-urban-rls', 'rel-2026-q4', 'B', '13101', 'parcel-p-002', 'vacant_land', 'residential', 'verified_point', 28500000, 150.00, 19.0000, 1.0500, '2026-02-10', '2026-02-10', '2026-03-01', ST_SetSRID(ST_MakePoint(139.7500000, 35.6836051), 4326)),
        ('tenant-urban-rls', 'rel-2026-q4', 'C', '13101', 'parcel-p-003', 'vacant_land', 'residential', 'verified_point', 35200000, 160.00, 22.0000, 1.0000, '2026-08-20', '2026-08-20', '2026-09-05', ST_SetSRID(ST_MakePoint(139.7539054, 35.6768134), 4326)),
        ('tenant-urban-rls', 'rel-2026-q4', 'D', '13101', 'parcel-p-004', 'vacant_land', 'commercial',  'verified_point', 54000000, 180.00, 30.0000, 1.0000, '2026-07-12', '2026-07-12', '2026-08-01', ST_SetSRID(ST_MakePoint(139.7561860, 35.6799998), 4326)),
        ('tenant-urban-rls', 'rel-2026-q4', 'E', '13101', 'parcel-p-005', 'vacant_land', 'residential', 'verified_point', 29250000, 150.00, 19.5000, 1.0000, '2026-09-18', '2026-09-18', '2026-10-15', ST_SetSRID(ST_MakePoint(139.7483755, 35.6763582), 4326));

    -- Seed Zoning Polygons (13101 Chiyoda & 13103 Minato) and run ST_Subdivide
    INSERT INTO gis_core.zone_polygon (
        release_id, zone_id, region_code, zone_category, zone_name, effective_from, published_at, geom
    ) VALUES
        (
            'rel-2026-q4', 'zone-13101-res', '13101', 'residential', '第一種住居地域（千代田区一番町・二番町）',
            '2025-04-01', '2025-04-01',
            ST_Multi(ST_SetSRID(ST_GeomFromText('POLYGON((139.744 35.674, 139.755 35.674, 139.755 35.686, 139.744 35.686, 139.744 35.674))'), 4326))
        ),
        (
            'rel-2026-q4', 'zone-13101-com', '13101', 'commercial', '商業地域（千代田区麹町大通り沿い）',
            '2025-04-01', '2025-04-01',
            ST_Multi(ST_SetSRID(ST_GeomFromText('POLYGON((139.755 35.674, 139.760 35.674, 139.760 35.686, 139.755 35.686, 139.755 35.674))'), 4326))
        ),
        (
            'rel-2026-q4', 'zone-13103-res', '13103', 'residential', '港区赤坂住居地域（tenant-urban-rls未契約リージョン）',
            '2025-04-01', '2025-04-01',
            ST_Multi(ST_SetSRID(ST_GeomFromText('POLYGON((139.730 35.665, 139.740 35.665, 139.740 35.673, 139.730 35.673, 139.730 35.665))'), 4326))
        );

    PERFORM gis_core.refresh_subdivided_zones('rel-2026-q4');

    UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = 'rel-2026-q4';
END;
$$;

-- Seed Census Mesh Statistics (Full 8x5 grid M-1-1..M-5-8 in 13101 + confidential cell in 13103)
DO $$
BEGIN
    PERFORM 1 FROM gis_core.dataset_release WHERE release_id = 'estat-2025-r2' AND NOT is_frozen FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO gis_core.mesh_stat (
        release_id, mesh_code, region_code, grid_row, grid_col, population, households, is_confidential, suppression_symbol, geom
    ) VALUES
        ('estat-2025-r2', 'M-1-1', '13101', 0, 0, 52, 28, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7420, 35.6830, 139.7440, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-2', '13101', 0, 1, 48, 26, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7440, 35.6830, 139.7460, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-3', '13101', 0, 2, 70, 38, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7460, 35.6830, 139.7480, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-4', '13101', 0, 3, 45, 25, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7480, 35.6830, 139.7500, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-5', '13101', 0, 4, 40, 22, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7500, 35.6830, 139.7520, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-6', '13101', 0, 5, 82, 45, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7520, 35.6830, 139.7540, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-7', '13101', 0, 6, 91, 50, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7540, 35.6830, 139.7560, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-1-8', '13101', 0, 7, 66, 36, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7560, 35.6830, 139.7580, 35.6850, 4326), 4326)),
        ('estat-2025-r2', 'M-2-1', '13101', 1, 0, 50, 27, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7420, 35.6810, 139.7440, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-2', '13101', 1, 1, 80, 44, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7440, 35.6810, 139.7460, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-3', '13101', 1, 2, 68, 37, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7460, 35.6810, 139.7480, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-4', '13101', 1, 3, 52, 28, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7480, 35.6810, 139.7500, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-5', '13101', 1, 4, 90, 51, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7500, 35.6810, 139.7520, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-6', '13101', 1, 5, 110, 60, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7520, 35.6810, 139.7540, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-7', '13101', 1, 6, 105, 58, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7540, 35.6810, 139.7560, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-2-8', '13101', 1, 7, 78, 43, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7560, 35.6810, 139.7580, 35.6830, 4326), 4326)),
        ('estat-2025-r2', 'M-3-1', '13101', 2, 0, 38, 21, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7420, 35.6790, 139.7440, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-2', '13101', 2, 1, 75, 41, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7440, 35.6790, 139.7460, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-3', '13101', 2, 2, 84, 46, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7460, 35.6790, 139.7480, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-4', '13101', 2, 3, 78, 43, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7480, 35.6790, 139.7500, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-5', '13101', 2, 4, 64, 35, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7500, 35.6790, 139.7520, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-6', '13101', 2, 5, 94, 52, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7520, 35.6790, 139.7540, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-7', '13101', 2, 6, 99, 54, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7540, 35.6790, 139.7560, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-3-8', '13101', 2, 7, 72, 40, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7560, 35.6790, 139.7580, 35.6810, 4326), 4326)),
        ('estat-2025-r2', 'M-4-1', '13101', 3, 0, 45, 25, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7420, 35.6770, 139.7440, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-2', '13101', 3, 1, 66, 36, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7440, 35.6770, 139.7460, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-3', '13101', 3, 2, 92, 50, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7460, 35.6770, 139.7480, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-4', '13101', 3, 3, 88, 49, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7480, 35.6770, 139.7500, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-5', '13101', 3, 4, 58, 32, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7500, 35.6770, 139.7520, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-6', '13101', 3, 5, 73, 40, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7520, 35.6770, 139.7540, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-7', '13101', 3, 6, 66, 36, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7540, 35.6770, 139.7560, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-4-8', '13101', 3, 7, 54, 30, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7560, 35.6770, 139.7580, 35.6790, 4326), 4326)),
        ('estat-2025-r2', 'M-5-1', '13101', 4, 0, 40, 22, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7420, 35.6750, 139.7440, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-2', '13101', 4, 1, 55, 30, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7440, 35.6750, 139.7460, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-3', '13101', 4, 2, 65, 36, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7460, 35.6750, 139.7480, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-4', '13101', 4, 3, 76, 42, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7480, 35.6750, 139.7500, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-5', '13101', 4, 4, 58, 32, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7500, 35.6750, 139.7520, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-6', '13101', 4, 5, 61, 34, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7520, 35.6750, 139.7540, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-7', '13101', 4, 6, 56, 31, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7540, 35.6750, 139.7560, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-5-8', '13101', 4, 7, 47, 26, FALSE, NULL, ST_SetSRID(ST_MakeEnvelope(139.7560, 35.6750, 139.7580, 35.6770, 4326), 4326)),
        ('estat-2025-r2', 'M-CONF-13103', '13103', 5, 0, 0, 0, TRUE, 'X', ST_SetSRID(ST_MakeEnvelope(139.7320, 35.6660, 139.7340, 35.6680, 4326), 4326));

    UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = 'estat-2025-r2';
END;
$$;

-- Persist fixture connectivity so the test exercises the same input path as imported roads.
DO $$
BEGIN
    PERFORM 1 FROM gis_core.dataset_release WHERE release_id = 'roads-tokyo-fixture' AND NOT is_frozen FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO gis_core.road_edge (release_id, edge_id, region_code, from_node, to_node, travel_minutes, is_bridge, geom)
    SELECT 'roads-tokyo-fixture', a.mesh_code || '-' || b.mesh_code, a.region_code, a.mesh_code, b.mesh_code,
               2.5, a.grid_col = 3 AND b.grid_col = 4,
               ST_MakeLine(ST_Centroid(a.geom), ST_Centroid(b.geom))
      FROM gis_core.mesh_stat a JOIN gis_core.mesh_stat b ON a.release_id = b.release_id AND a.region_code = b.region_code
     WHERE a.release_id = 'estat-2025-r2' AND a.region_code = '13101'
       AND ((a.grid_col = b.grid_col AND a.grid_row + 1 = b.grid_row)
                OR (a.grid_row = b.grid_row AND a.grid_col + 1 = b.grid_col AND (a.grid_col <> 3 OR a.grid_row = 1)));
    IF NOT FOUND THEN RAISE EXCEPTION 'SYNTHETIC_ROAD_FIXTURE_MISSING_SOURCE_MESH'; END IF;

    UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = 'roads-tokyo-fixture';
END;
$$;
