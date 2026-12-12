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
    ('tenant-mitsui-stamp', 'rel-2026-q4', 'A', '13101', 'parcel-p-001', 'vacant_land', 'residential', 'verified_point', 25200000, 140.00, 18.0000, 1.0000, '2026-06-15', '2026-06-15', '2026-07-01', ST_SetSRID(ST_MakePoint(139.746680, 35.680000), 4326)),
    ('tenant-mitsui-stamp', 'rel-2026-q4', 'B', '13101', 'parcel-p-002', 'vacant_land', 'residential', 'verified_point', 28500000, 150.00, 19.0000, 1.0500, '2026-02-10', '2026-02-10', '2026-03-01', ST_SetSRID(ST_MakePoint(139.750000, 35.683600), 4326)),
    ('tenant-mitsui-stamp', 'rel-2026-q4', 'C', '13101', 'parcel-p-003', 'vacant_land', 'residential', 'verified_point', 35200000, 160.00, 22.0000, 1.0000, '2026-08-20', '2026-08-20', '2026-09-05', ST_SetSRID(ST_MakePoint(139.753910, 35.676820), 4326)),
    ('tenant-mitsui-stamp', 'rel-2026-q4', 'D', '13101', 'parcel-p-004', 'vacant_land', 'commercial',  'verified_point', 54000000, 180.00, 30.0000, 1.0000, '2026-07-12', '2026-07-12', '2026-08-01', ST_SetSRID(ST_MakePoint(139.756200, 35.680100), 4326)),
    ('tenant-mitsui-stamp', 'rel-2026-q4', 'E', '13101', 'parcel-p-005', 'vacant_land', 'residential', 'verified_point', 29250000, 150.00, 19.5000, 1.0000, '2026-09-18', '2026-09-18', '2026-10-15', ST_SetSRID(ST_MakePoint(139.748430, 35.676380), 4326))
ON CONFLICT (tenant_id, release_id, sale_id) DO NOTHING;

-- Isolated PII Vault entries for Sales A-E
INSERT INTO owner_pii.parcel_owner_vault (
    tenant_id, parcel_pseudo_id, lot_number_hmac, lot_number_masked, owner_name_masked, aead_ciphertext_b64, key_vault_kid
) VALUES
    ('tenant-mitsui-stamp', 'parcel-p-001', 'a11ce0019f82b34c', '東京都千代田区一番町 12-*-*', '個人所有者（動的マスク済：山* *太郎）', 'AEAD_GCM_v1:a89f3c12e4b0...', 'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1'),
    ('tenant-mitsui-stamp', 'parcel-p-002', 'b22df0028a71c45d', '東京都千代田区一番町 18-*-*', '法人所有者（動的マスク済：東*都市開発）', 'AEAD_GCM_v1:b77d2a91c3e1...', 'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1'),
    ('tenant-mitsui-stamp', 'parcel-p-003', 'c33ef0037b60d56e', '東京都千代田区二番町 4-*-*', '個人所有者（動的マスク済：佐* *子）', 'AEAD_GCM_v1:c65e1f80d2f2...', 'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1'),
    ('tenant-mitsui-stamp', 'parcel-p-004', 'd44ff0046c59e67f', '東京都千代田区麹町 3-*-*', '法人所有者（動的マスク済：中央*業ビル）', 'AEAD_GCM_v1:d54f0e79e1a3...', 'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1'),
    ('tenant-mitsui-stamp', 'parcel-p-005', 'e55000055d48f780', '東京都千代田区二番町 9-*-*', '個人所有者（動的マスク済：鈴* *一）', 'AEAD_GCM_v1:e43a9d68f0b4...', 'https://kv-stamp-mitsui.vault.azure.net/keys/cmk-pii/v1')
ON CONFLICT (tenant_id, parcel_pseudo_id) DO NOTHING;
