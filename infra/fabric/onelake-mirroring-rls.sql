-- Apply as the publication owner. Never mirror tenant-scoped raw rows or JSON.
-- Record the reviewed preview digest before materializing through migration 008's publisher function.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'pub_fabric_onelake_gis') THEN
        CREATE PUBLICATION pub_fabric_onelake_gis FOR TABLE gis_core.fabric_sales_snapshot;
    ELSE
        ALTER PUBLICATION pub_fabric_onelake_gis SET TABLE gis_core.fabric_sales_snapshot;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION gis_core.verify_fabric_publication_no_pii()
RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT count(*) = 1 AND bool_and(schemaname = 'gis_core' AND tablename = 'fabric_sales_snapshot')
    FROM pg_publication_tables WHERE pubname = 'pub_fabric_onelake_gis';
$$;
