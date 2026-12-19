\set ON_ERROR_STOP on
\if :{?fabric_publication}
SELECT EXISTS (
    SELECT FROM pg_catalog.pg_publication p
    WHERE p.pubname::text = :'fabric_publication'
      AND NOT p.puballtables
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_publication_namespace n WHERE n.pnpubid = p.oid)
      AND (
          SELECT count(*) = 1 AND bool_and(t.schemaname = 'gis_core' AND t.tablename = 'fabric_sales_snapshot')
          FROM pg_catalog.pg_publication_tables t
          WHERE t.pubname = p.pubname
      )
) AS fabric_snapshot_only
\gset
\else
\set fabric_snapshot_only false
\endif

\if :fabric_snapshot_only
SELECT 'PASS' AS fabric_publication_scope;
\else
DO $$ BEGIN RAISE EXCEPTION 'FABRIC_PUBLICATION_NOT_SNAPSHOT_ONLY'; END $$;
\endif
