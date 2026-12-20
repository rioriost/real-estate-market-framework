-- Keep the whole migration atomic even in autocommit.
DO $migration$
BEGIN
    -- Lock the legacy table and let its owner see active keys for every tenant.
    ALTER TABLE owner_pii.parcel_encryption_key NO FORCE ROW LEVEL SECURITY;

    IF EXISTS (SELECT 1 FROM owner_pii.parcel_encryption_key WHERE dek_secret IS NOT NULL) THEN
        RAISE EXCEPTION 'LEGACY_PII_REQUIRES_MIGRATION: re-import from a trusted source and retire legacy snapshots before enabling PII';
    END IF;

    -- Retire the known login provisioned by older installations.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_app_user') THEN
        ALTER ROLE gis_app_user NOLOGIN PASSWORD NULL;
    END IF;

    DROP FUNCTION owner_pii.upsert_encrypted_parcel_pii(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT);
    DROP FUNCTION owner_pii.decrypt_parcel_pii(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT);
    DROP FUNCTION owner_pii.crypto_shred_parcel_pii(TEXT, TEXT, TEXT, TEXT, TEXT);
    DROP TABLE owner_pii.parcel_encryption_key;
    ALTER TABLE owner_pii.pii_decryption_audit ALTER COLUMN ledger_receipt_id DROP NOT NULL;
    ALTER TABLE gis_core.run_review ALTER COLUMN ledger_receipt_id DROP NOT NULL;

    -- A control-plane login is distinct from the tenant query login.
    DROP FUNCTION gis_core.provision_tenant(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, INTEGER);

    CREATE OR REPLACE FUNCTION gis_core.require_review_principal()
    RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
        IF gis_core.current_actor_role() <> 'LICENSED_APPRAISER'
           OR NEW.reviewer_id IS DISTINCT FROM gis_core.current_actor_id() THEN
            RAISE EXCEPTION 'REVIEW_ROLE_FORBIDDEN: review requires the authenticated licensed appraiser';
        END IF;
        RETURN NEW;
    END;
    $$;

    CREATE TRIGGER trg_review_actor
    BEFORE INSERT ON gis_core.run_review
    FOR EACH ROW EXECUTE FUNCTION gis_core.require_review_principal();

    -- Fixed cells and fixed minimum; do not expose exact counts for suppressed cells.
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
        SELECT ST_AsText(gis_core.snap_point_k_anon(s.geom, p_grid_deg)), s.zone_category, s.land_type,
               CASE WHEN COUNT(*) >= p_min_k THEN COUNT(*)::INTEGER END,
               COUNT(*) < p_min_k,
               CASE WHEN COUNT(*) >= p_min_k THEN ROUND(AVG(s.base_unit_man_yen * s.time_adj_factor), 4) END
          FROM gis_core.sale_record s
         WHERE s.tenant_id = gis_core.current_tenant_id() AND s.release_id = p_release_id
           AND s.region_code = p_region_code AND gis_core.has_region_entitlement(s.release_id, s.region_code)
         GROUP BY 1, s.zone_category, s.land_type;
    END;
    $$;

    CREATE TABLE gis_core.fabric_sales_snapshot (
        release_id TEXT NOT NULL,
        region_code TEXT NOT NULL,
        snapped_cell_wkt TEXT NOT NULL,
        zone_category TEXT NOT NULL,
        land_type TEXT NOT NULL,
        sample_count INTEGER NOT NULL CHECK (sample_count >= 10),
        avg_unit_man_yen NUMERIC(12, 4) NOT NULL,
        PRIMARY KEY (release_id, region_code, snapped_cell_wkt, zone_category, land_type)
    );

    REVOKE ALL ON gis_core.fabric_sales_snapshot FROM PUBLIC, gis_app_role;

    -- Repair installations that applied the previous publication before this migration.
    IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'pub_fabric_onelake_gis') THEN
        DROP PUBLICATION pub_fabric_onelake_gis;
        CREATE PUBLICATION pub_fabric_onelake_gis FOR TABLE gis_core.fabric_sales_snapshot;
    END IF;
END;
$migration$;
