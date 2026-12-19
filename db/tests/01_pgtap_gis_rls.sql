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
    IF has_table_privilege('gis_core.sale_record', 'DELETE, TRUNCATE')
       OR has_any_column_privilege('gis_core.sale_record', 'INSERT, UPDATE') THEN
        RAISE EXCEPTION 'SALE_RUNTIME_WRITE_PRIVILEGE: gis_app_role must not write comparable sales';
    END IF;
END
$$;

-- 3. Verify Cross-Tenant Isolation (tenant-urban-rls cannot see tenant-mitsui-stamp sales)
SET LOCAL app.current_tenant_id = 'tenant-urban-rls';

DO $$
DECLARE
    v_cross_count INTEGER;
    v_zone_count  INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_cross_count FROM gis_core.sale_record WHERE tenant_id = 'tenant-mitsui-stamp';
    IF v_cross_count <> 0 THEN
        RAISE EXCEPTION 'CROSS_TENANT_LEAK: tenant-urban-rls saw % rows belonging to tenant-mitsui-stamp', v_cross_count;
    END IF;

    -- tenant-urban-rls is only entitled to ['13101', '13102'], NOT '13103' (GIS-06)
    SELECT COUNT(*) INTO v_zone_count FROM gis_core.zone_polygon WHERE region_code = '13103';
    IF v_zone_count <> 0 THEN
        RAISE EXCEPTION 'ENTITLEMENT_REGION_LEAK: tenant-urban-rls saw % rows in unentitled region 13103', v_zone_count;
    END IF;
    IF (SELECT array_agg(zone_id ORDER BY zone_id) FROM gis_core.zone_polygon_subdivided WHERE release_id = 'rel-2026-q4')
       IS DISTINCT FROM ARRAY['zone-13101-com', 'zone-13101-res'] THEN
        RAISE EXCEPTION 'ZONE_SUBDIVISION_SCOPE_ERROR: expected only the two seeded parts in region 13101';
    END IF;

    -- Verify gis_app_role cannot self-escalate dataset_entitlement (GIS-06)
    BEGIN
        UPDATE gis_core.dataset_entitlement SET max_zoom = 22 WHERE tenant_id = 'tenant-urban-rls';
        RAISE EXCEPTION 'PRIVILEGE_ESCALATION_ALLOWED: gis_app_role was able to update dataset_entitlement!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            NULL;
    END;
END
$$;

-- 4. Verify Bitemporal Filtering in find_candidate_sales (GIS-07)
SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp';

DO $$
DECLARE
    v_oct01_count INTEGER;
    v_oct20_count INTEGER;
BEGIN
    -- As of 2026-10-01 / known_at 2026-10-01: Case E (published 2026-10-15) must be excluded (4 rows: A, B, C, D within 600m)
    SELECT COUNT(*) INTO v_oct01_count
      FROM gis_core.find_candidate_sales('tenant-mitsui-stamp', 'rel-2026-q4', 139.750000, 35.680000, 600.0, DATE '2026-10-01', DATE '2026-10-01');
    IF v_oct01_count <> 4 THEN
        RAISE EXCEPTION 'BITEMPORAL_FILTER_ERROR: Expected 4 sales on known_at=2026-10-01, got %', v_oct01_count;
    END IF;

    -- When known_at = 2026-10-20, Case E is included (5 rows: A, B, C, D, E)
    SELECT COUNT(*) INTO v_oct20_count
      FROM gis_core.find_candidate_sales('tenant-mitsui-stamp', 'rel-2026-q4', 139.750000, 35.680000, 600.0, DATE '2026-10-01', DATE '2026-10-20');
    IF v_oct20_count <> 5 THEN
        RAISE EXCEPTION 'BITEMPORAL_FILTER_ERROR: Expected 5 sales on known_at=2026-10-20, got %', v_oct20_count;
    END IF;
END
$$;

-- 5. Verify Run Immutability, Review Creator Integrity & Separation of Duties (GIS-02, GIS-16)
DO $$
DECLARE
    v_constraint TEXT;
BEGIN
    IF has_any_column_privilege('gis_core.analysis_run', 'UPDATE')
       OR has_table_privilege('gis_core.analysis_run', 'DELETE, TRUNCATE') THEN
        RAISE EXCEPTION 'ANALYSIS_RUN_RUNTIME_WRITE_PRIVILEGE';
    END IF;
    IF EXISTS (
        SELECT FROM unnest(ARRAY['gis_core.comparable_evidence', 'gis_core.mesh_contribution']) AS r(relation)
        WHERE has_any_column_privilege(r.relation, 'INSERT, UPDATE') OR has_table_privilege(r.relation, 'DELETE, TRUNCATE')
    ) THEN
        RAISE EXCEPTION 'RUN_EVIDENCE_RUNTIME_WRITE_PRIVILEGE';
    END IF;
    INSERT INTO gis_core.analysis_run (
        tenant_id, run_id, run_kind, idempotency_key, input_hash, as_of, known_at, release_id, rule_version, status, created_by, result_json
    ) SELECT
        'tenant-mitsui-stamp', id, 'valuation', 'idem-' || id, 'hash-' || id,
        DATE '2026-10-01', DATE '2026-10-01', 'rel-2026-q4', 'val-rule-2026.1', 'completed', 'analyst-tanaka',
        '{"total_man_yen": 2992.5, "region_code": "13101"}'::jsonb
    FROM (VALUES ('run-test-sod-1'), ('run-test-sod-2')) AS runs(id);

    BEGIN
        INSERT INTO gis_core.analysis_run (
            tenant_id, run_id, run_kind, idempotency_key, input_hash, as_of, known_at, release_id, rule_version, status, created_by, result_json
        ) SELECT tenant_id, 'run-without-review', run_kind, 'idem-without-review', input_hash,
                 as_of, known_at, release_id, rule_version, 'approved', created_by, result_json
          FROM gis_core.analysis_run WHERE tenant_id = 'tenant-mitsui-stamp' AND run_id = 'run-test-sod-1';
        RAISE EXCEPTION 'ANALYSIS_RUN_FINALIZED_WITHOUT_REVIEW';
    EXCEPTION WHEN foreign_key_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        IF v_constraint <> 'analysis_run_requires_review' THEN RAISE; END IF;
    END;

    -- Attempt to spoof created_by in run_review must fail
    SET LOCAL app.current_actor_id = 'analyst-tanaka';
    SET LOCAL app.current_actor_role = 'LICENSED_APPRAISER';
    BEGIN
        INSERT INTO gis_core.run_review (
            tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id
        ) VALUES (
            'tenant-mitsui-stamp', 'rev-spoof', 'run-test-sod-1', 'spoofed-creator', 'analyst-tanaka', 'approved', 'spoof', 'acl-tx-spoof'
        );
        RAISE EXCEPTION 'REVIEW_SPOOF_ALLOWED: Spoofed created_by was accepted!';
    EXCEPTION
        WHEN raise_exception THEN
            IF SQLERRM NOT LIKE 'REVIEW_CREATOR_MISMATCH:%' THEN RAISE; END IF;
    END;

    -- Valid approval by distinct appraiser-sato
    SET LOCAL app.current_actor_id = 'appraiser-sato';
    INSERT INTO gis_core.run_review (
        tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id
    ) VALUES (
        'tenant-mitsui-stamp', 'rev-valid-1', 'run-test-sod-1', 'analyst-tanaka', 'appraiser-sato', 'approved', 'Approved after verification', NULL
    );

    -- An ignored insert with a duplicate review ID must not finalize a different run.
    INSERT INTO gis_core.run_review (
        tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment
    ) VALUES (
        'tenant-mitsui-stamp', 'rev-valid-1', 'run-test-sod-2', 'analyst-tanaka', 'appraiser-sato', 'approved', 'Duplicate review ID'
    ) ON CONFLICT (tenant_id, review_id) DO NOTHING;
    IF FOUND OR NOT EXISTS (
        SELECT FROM gis_core.analysis_run
        WHERE tenant_id = 'tenant-mitsui-stamp' AND run_id = 'run-test-sod-2' AND status = 'completed'
    ) THEN
        RAISE EXCEPTION 'ANALYSIS_RUN_FINALIZED_BY_SKIPPED_REVIEW';
    END IF;

    INSERT INTO gis_core.run_review (
        tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment
    ) VALUES (
        'tenant-mitsui-stamp', 'rev-valid-2', 'run-test-sod-2', 'analyst-tanaka', 'appraiser-sato', 'rejected', 'Rejected after verification'
    );
    IF (
        SELECT count(*) FROM gis_core.analysis_run r JOIN gis_core.run_review v USING (tenant_id, run_id)
        WHERE r.tenant_id = 'tenant-mitsui-stamp' AND r.run_id IN ('run-test-sod-1', 'run-test-sod-2') AND r.status = v.decision
    ) <> 2 THEN
        RAISE EXCEPTION 'ANALYSIS_RUN_REVIEW_DECISION_NOT_APPLIED';
    END IF;

    -- Finalized results cannot be edited by the API login.
    BEGIN
        UPDATE gis_core.analysis_run SET result_json = '{"total_man_yen": 9999}'::jsonb WHERE tenant_id = 'tenant-mitsui-stamp' AND run_id = 'run-test-sod-1';
        RAISE EXCEPTION 'IMMUTABLE_RUN_MUTATED: Approved run was updated!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            NULL;
    END;
END
$$;

-- 6. PII keys/legacy decryption must not exist in PostGIS. Round-trip and DB-restore
-- behavior are tested with the external key volume in tests/integration.
DO $$
BEGIN
    IF to_regclass('owner_pii.parcel_encryption_key') IS NOT NULL
       OR to_regprocedure('owner_pii.decrypt_parcel_pii(text,text,text,text,text,text)') IS NOT NULL THEN
        RAISE EXCEPTION 'LEGACY_PII_STORAGE_PRESENT';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM gis_core.publish_k_anonymous_sales_stats('rel-2026-q4', '13101')
        WHERE is_suppressed AND sample_count IS NULL AND avg_unit_man_yen IS NULL
    ) OR EXISTS (
        SELECT 1 FROM gis_core.publish_k_anonymous_sales_stats('rel-2026-q4', '13101')
        WHERE NOT is_suppressed OR sample_count IS NOT NULL OR avg_unit_man_yen IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'INVALID_SUPPRESSED_STATS';
    END IF;
    IF NOT gis_core.verify_fabric_publication_no_pii() THEN
        RAISE EXCEPTION 'FABRIC_PUBLICATION_OUTSIDE_ALLOWLIST';
    END IF;
END
$$;

ROLLBACK;
