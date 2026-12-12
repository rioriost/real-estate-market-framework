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
    ('rel-2026-q4', 'MLIT Reinfolib + Tenant Verified Closings', 'tenant_sales', 4326, 'PROJ-9.5-JGD2024', '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', TRUE, '2025-10-01', '2026-10-01', 'Commercial Appraisal & Internal Export Permitted'),
    ('estat-2025-r2', 'e-Stat Census Mesh Statistics', 'estat_mesh', 4326, 'PROJ-9.5-JGD2024', '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a', TRUE, '2025-01-01', '2026-04-01', 'Catchment Aggregation Permitted; Preserve Confidential Cells')
ON CONFLICT (release_id) DO NOTHING;

INSERT INTO gis_core.dataset_entitlement (
    tenant_id, release_id, allowed_regions, max_zoom, allow_export, expires_at, entitlement_hash
) VALUES
    ('tenant-mitsui-stamp', 'rel-2026-q4', ARRAY['13101', '13102', '13103', '13104'], 18, TRUE, '2027-12-31', 'ent-mitsui-2026q4'),
    ('tenant-mitsui-stamp', 'estat-2025-r2', ARRAY['13101', '13102', '13103', '13104'], 18, TRUE, '2027-12-31', 'ent-mitsui-estat'),
    ('tenant-urban-rls', 'rel-2026-q4', ARRAY['13101', '13102'], 16, TRUE, '2027-12-31', 'ent-urban-2026q4'),
    ('tenant-urban-rls', 'estat-2025-r2', ARRAY['13101', '13102'], 16, TRUE, '2027-12-31', 'ent-urban-estat')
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
    ('tenant-urban-rls', 'rel-2026-q4', 'E', '13101', 'parcel-p-005', 'vacant_land', 'residential', 'verified_point', 29250000, 150.00, 19.5000, 1.0000, '2026-09-18', '2026-09-18', '2026-10-15', ST_SetSRID(ST_MakePoint(139.7483755, 35.6763582), 4326))
ON CONFLICT (tenant_id, release_id, sale_id) DO UPDATE
    SET geom = EXCLUDED.geom;

-- Isolated PII Vault entries for Sales A-E (Real pgcrypto AES-256 encryption + per-parcel DEK)
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-mitsui-stamp', 'parcel-p-001',
    '東京都千代田区一番町 12番4号', '山田 健太郎（個人）',
    '東京都千代田区一番町 12-*-*', '個人所有者（動的マスク済：山* *太郎）',
    'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-mitsui-001'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-mitsui-stamp', 'parcel-p-002',
    '東京都千代田区一番町 18番2号', '東京都市開発株式会社',
    '東京都千代田区一番町 18-*-*', '法人所有者（動的マスク済：東*都市開発）',
    'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-mitsui-002'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-mitsui-stamp', 'parcel-p-003',
    '東京都千代田区二番町 4番9号', '佐藤 美咲（個人）',
    '東京都千代田区二番町 4-*-*', '個人所有者（動的マスク済：佐* *子）',
    'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-mitsui-003'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-mitsui-stamp', 'parcel-p-004',
    '東京都千代田区麹町 3番1号', '中央商業ビルディング株式会社',
    '東京都千代田区麹町 3-*-*', '法人所有者（動的マスク済：中央*業ビル）',
    'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-mitsui-004'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-mitsui-stamp', 'parcel-p-005',
    '東京都千代田区二番町 9番7号', '鈴木 誠一（個人）',
    '東京都千代田区二番町 9-*-*', '個人所有者（動的マスク済：鈴* *一）',
    'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-mitsui-005'
);

SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-urban-rls', 'parcel-p-001',
    '東京都千代田区一番町 12番4号', '山田 健太郎（個人）',
    '東京都千代田区一番町 12-*-*', '個人所有者（動的マスク済：山* *太郎）',
    'https://kv-shared-pool.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-urban-001'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-urban-rls', 'parcel-p-002',
    '東京都千代田区一番町 18番2号', '東京都市開発株式会社',
    '東京都千代田区一番町 18-*-*', '法人所有者（動的マスク済：東*都市開発）',
    'https://kv-shared-pool.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-urban-002'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-urban-rls', 'parcel-p-003',
    '東京都千代田区二番町 4番9号', '佐藤 美咲（個人）',
    '東京都千代田区二番町 4-*-*', '個人所有者（動的マスク済：佐* *子）',
    'https://kv-shared-pool.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-urban-003'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-urban-rls', 'parcel-p-004',
    '東京都千代田区麹町 3番1号', '中央商業ビルディング株式会社',
    '東京都千代田区麹町 3-*-*', '法人所有者（動的マスク済：中央*業ビル）',
    'https://kv-shared-pool.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-urban-004'
);
SELECT owner_pii.upsert_encrypted_parcel_pii(
    'tenant-urban-rls', 'parcel-p-005',
    '東京都千代田区二番町 9番7号', '鈴木 誠一（個人）',
    '東京都千代田区二番町 9-*-*', '個人所有者（動的マスク済：鈴* *一）',
    'https://kv-shared-pool.vault.azure.net/keys/cmk-pii/v1', 'dek-secret-urban-005'
);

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
    )
ON CONFLICT (release_id, zone_id) DO NOTHING;

SELECT gis_core.refresh_subdivided_zones('rel-2026-q4');

-- Seed Census Mesh Statistics (Full 8x5 grid M-1-1..M-5-8 in 13101 + confidential cell in 13103)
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
    ('estat-2025-r2', 'M-CONF-13103', '13103', 5, 0, 0, 0, TRUE, 'X', ST_SetSRID(ST_MakeEnvelope(139.7320, 35.6660, 139.7340, 35.6680, 4326), 4326))
ON CONFLICT (release_id, mesh_code) DO UPDATE
    SET grid_row = EXCLUDED.grid_row,
        grid_col = EXCLUDED.grid_col,
        population = EXCLUDED.population,
        households = EXCLUDED.households,
        is_confidential = EXCLUDED.is_confidential,
        suppression_symbol = EXCLUDED.suppression_symbol,
        geom = EXCLUDED.geom;
