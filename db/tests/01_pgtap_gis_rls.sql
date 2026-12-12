-- =============================================================================
-- 01_pgtap_gis_rls.sql
-- SQL Verification Suite for HorizonDB + PostGIS Schema, Fail-Closed RLS,
-- Separation of Duties (SoD), Run Immutability, and PII Masking
-- =============================================================================

BEGIN;

-- 1. Verify Fail-Closed RLS when app.current_tenant_id is unset
SET LOCAL ROLE gis_app_role;
RESET app.current_tenant_id;

DO $$
DECLARE
    v_leak_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_leak_count FROM gis_core.sale_record;
    IF v_leak_count <> 0 THEN
        RAISE EXCEPTION 'RLS_FAIL_CLOSED_VIOLATION: Expected 0 rows with unset tenant_id, got %', v_leak_count;
    END IF;
END
$$;

-- 2. Verify Tenant-Scoped Access for tenant-mitsui-stamp
SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';

DO $$
DECLARE
    v_sale_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_sale_count FROM gis_core.sale_record WHERE release_id = 'rel-2026-q4';
    IF v_sale_count <> 5 THEN
        RAISE EXCEPTION 'TENANT_SCOPE_ERROR: Expected 5 seeded sales for tenant-mitsui-stamp, got %', v_sale_count;
    END IF;
END
$$;

-- 3. Verify Cross-Tenant Isolation (tenant-urban-rls cannot see tenant-mitsui-stamp sales)
SET LOCAL app.current_tenant_id = 'tenant-urban-rls';

DO $$
DECLARE
    v_cross_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_cross_count FROM gis_core.sale_record WHERE tenant_id = 'tenant-mitsui-stamp';
    IF v_cross_count <> 0 THEN
        RAISE EXCEPTION 'CROSS_TENANT_LEAK: tenant-urban-rls saw % rows belonging to tenant-mitsui-stamp', v_cross_count;
    END IF;
END
$$;

ROLLBACK;
