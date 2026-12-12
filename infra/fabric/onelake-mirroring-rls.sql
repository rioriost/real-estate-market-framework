-- =============================================================================
-- onelake-mirroring-rls.sql
-- Microsoft Fabric OneLake Zero-ETL CDC Mirroring Configuration
-- Strict Security Rule:
--   - ONLY PII-free analytical tables in `gis_core` are published to OneLake.
--   - `owner_pii.parcel_owner_vault` is NEVER included in CDC publication.
-- =============================================================================

-- 1. Ensure logical replication replica identity on mirrored analytical tables
ALTER TABLE gis_core.dataset_release REPLICA IDENTITY FULL;
ALTER TABLE gis_core.analysis_run REPLICA IDENTITY FULL;
ALTER TABLE gis_core.comparable_evidence REPLICA IDENTITY FULL;
ALTER TABLE gis_core.mesh_contribution REPLICA IDENTITY FULL;
ALTER TABLE gis_core.run_review REPLICA IDENTITY FULL;

-- 2. Create CDC Publication strictly scoped to PII-free `gis_core` tables
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'pub_fabric_onelake_gis') THEN
        CREATE PUBLICATION pub_fabric_onelake_gis FOR TABLE
            gis_core.dataset_release,
            gis_core.analysis_run,
            gis_core.comparable_evidence,
            gis_core.mesh_contribution,
            gis_core.run_review;
    END IF;
END
$$;

-- 3. Verification function ensuring `owner_pii` tables are never leaked to OneLake CDC
CREATE OR REPLACE FUNCTION gis_core.verify_fabric_publication_no_pii()
RETURNS BOOLEAN LANGUAGE plpgsql STABLE AS $$
DECLARE
    v_pii_leaked INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_pii_leaked
    FROM pg_publication_tables
    WHERE pubname = 'pub_fabric_onelake_gis'
      AND schemaname = 'owner_pii';

    IF v_pii_leaked > 0 THEN
        RAISE EXCEPTION 'FABRIC_PII_LEAK_VIOLATION: owner_pii tables found in pub_fabric_onelake_gis!';
    END IF;
    RETURN TRUE;
END;
$$;
