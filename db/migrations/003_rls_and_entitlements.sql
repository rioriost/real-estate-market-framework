-- =============================================================================
-- 003_rls_and_entitlements.sql
-- Multi-Tenant Isolation:
--   1. DEPLOYMENT_STAMP (Default): Dedicated HorizonDB cluster per tenant
--   2. SHARED_RLS (Selectable): Shared cluster with FORCE ROW LEVEL SECURITY
--      and fail-closed session context + dataset entitlement checks.
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_app_role') THEN
        CREATE ROLE gis_app_role NOLOGIN NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA gis_core TO gis_app_role;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA gis_core TO gis_app_role;

-- Fail-closed tenant context accessor: returns NULL when unset or empty
CREATE OR REPLACE FUNCTION gis_core.current_tenant_id()
RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '');
$$;

-- Dataset region entitlement check
CREATE OR REPLACE FUNCTION gis_core.has_region_entitlement(
    p_release_id    TEXT,
    p_region_code   TEXT
)
RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM gis_core.dataset_entitlement e
        WHERE e.tenant_id = gis_core.current_tenant_id()
          AND e.release_id = p_release_id
          AND p_region_code = ANY(e.allowed_regions)
          AND e.expires_at >= CURRENT_DATE
    );
$$;

-- Enable & FORCE Row Level Security on all tenant-scoped tables
ALTER TABLE gis_core.dataset_entitlement ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.dataset_entitlement FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.sale_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.sale_record FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.site_point ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.site_point FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.analysis_run ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.analysis_run FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.comparable_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.comparable_evidence FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.mesh_contribution ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.mesh_contribution FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.run_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.run_review FORCE ROW LEVEL SECURITY;

ALTER TABLE gis_core.async_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.async_job FORCE ROW LEVEL SECURITY;

-- Policies (Fail-closed: NULL = tenant_id evaluates to UNKNOWN/FALSE)
DROP POLICY IF EXISTS p_tenant_entitlement ON gis_core.dataset_entitlement;
CREATE POLICY p_tenant_entitlement ON gis_core.dataset_entitlement
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_sale_record ON gis_core.sale_record;
CREATE POLICY p_tenant_sale_record ON gis_core.sale_record
    USING (
        tenant_id = gis_core.current_tenant_id()
        AND gis_core.has_region_entitlement(release_id, region_code)
    )
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_site_point ON gis_core.site_point;
CREATE POLICY p_tenant_site_point ON gis_core.site_point
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_analysis_run ON gis_core.analysis_run;
CREATE POLICY p_tenant_analysis_run ON gis_core.analysis_run
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_comparable_evidence ON gis_core.comparable_evidence;
CREATE POLICY p_tenant_comparable_evidence ON gis_core.comparable_evidence
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_mesh_contribution ON gis_core.mesh_contribution;
CREATE POLICY p_tenant_mesh_contribution ON gis_core.mesh_contribution
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_run_review ON gis_core.run_review;
CREATE POLICY p_tenant_run_review ON gis_core.run_review
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_async_job ON gis_core.async_job;
CREATE POLICY p_tenant_async_job ON gis_core.async_job
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());
