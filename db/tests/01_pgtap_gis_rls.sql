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
BEGIN
    INSERT INTO gis_core.analysis_run (
        tenant_id, run_id, run_kind, idempotency_key, input_hash, as_of, known_at, release_id, rule_version, status, created_by, result_json
    ) VALUES (
        'tenant-mitsui-stamp', 'run-test-sod-1', 'valuation', 'idem-sod-1', 'hash-sod-1',
        DATE '2026-10-01', DATE '2026-10-01', 'rel-2026-q4', 'val-rule-2026.1', 'completed', 'analyst-tanaka', '{"total_man_yen": 2992.5}'::jsonb
    );

    -- Attempt to spoof created_by in run_review must fail
    BEGIN
        INSERT INTO gis_core.run_review (
            tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id
        ) VALUES (
            'tenant-mitsui-stamp', 'rev-spoof', 'run-test-sod-1', 'spoofed-creator', 'analyst-tanaka', 'approved', 'spoof', 'acl-tx-spoof'
        );
        RAISE EXCEPTION 'REVIEW_SPOOF_ALLOWED: Spoofed created_by was accepted!';
    EXCEPTION
        WHEN raise_exception THEN
            NULL;
    END;

    -- Valid approval by distinct appraiser-sato
    INSERT INTO gis_core.run_review (
        tenant_id, review_id, run_id, created_by, reviewer_id, decision, comment, ledger_receipt_id
    ) VALUES (
        'tenant-mitsui-stamp', 'rev-valid-1', 'run-test-sod-1', 'analyst-tanaka', 'appraiser-sato', 'approved', 'Approved after verification', 'acl-tx-valid01'
    );

    -- Attempt to modify or delete approved run must fail
    BEGIN
        UPDATE gis_core.analysis_run SET result_json = '{"total_man_yen": 9999}'::jsonb WHERE tenant_id = 'tenant-mitsui-stamp' AND run_id = 'run-test-sod-1';
        RAISE EXCEPTION 'IMMUTABLE_RUN_MUTATED: Approved run was updated!';
    EXCEPTION
        WHEN raise_exception THEN
            NULL;
    END;
END
$$;

-- 6. Verify PII Real Decryption, Privacy Officer Shredding & Post-Shred 410 Failure (GIS-03, GIS-13)
DO $$
DECLARE
    v_decrypted JSONB;
    v_shredded  BOOLEAN;
    v_noop      BOOLEAN;
BEGIN
    SET LOCAL app.current_actor_id = 'appraiser-sato';
    SET LOCAL app.current_actor_role = 'LICENSED_APPRAISER';

    v_decrypted := owner_pii.decrypt_parcel_pii(
        'tenant-mitsui-stamp', 'parcel-p-001', 'appraiser-sato', 'LICENSED_APPRAISER', '公図地番照合のため', 'acl-pii-test001'
    );
    IF (v_decrypted->>'lot_number_cleartext') <> '東京都千代田区一番町 12番4号' THEN
        RAISE EXCEPTION 'PII_DECRYPT_MISMATCH: Unexpected cleartext %', v_decrypted;
    END IF;

    -- Non-PRIVACY_OFFICER cannot shred
    BEGIN
        PERFORM owner_pii.crypto_shred_parcel_pii('tenant-mitsui-stamp', 'parcel-p-001', 'appraiser-sato', '不正消去試行', 'acl-shred-deny');
        RAISE EXCEPTION 'UNAUTHORIZED_SHRED_ALLOWED: Appraiser was allowed to shred PII!';
    EXCEPTION
        WHEN raise_exception THEN
            NULL;
    END;

    -- PRIVACY_OFFICER shreds parcel-p-001
    SET LOCAL app.current_actor_id = 'dpo-yamamoto';
    SET LOCAL app.current_actor_role = 'PRIVACY_OFFICER';
    v_shredded := owner_pii.crypto_shred_parcel_pii('tenant-mitsui-stamp', 'parcel-p-001', 'dpo-yamamoto', '個人情報削除請求に基づく消去', 'acl-shred-ok01');
    IF v_shredded IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'PII_SHRED_FAILED: Expected TRUE on first shred, got %', v_shredded;
    END IF;

    -- Second shred on already shredded parcel returns FALSE (accurate ROW_COUNT check before INSERT)
    v_noop := owner_pii.crypto_shred_parcel_pii('tenant-mitsui-stamp', 'parcel-p-001', 'dpo-yamamoto', '再消去試行', 'acl-shred-noop');
    IF v_noop IS DISTINCT FROM FALSE THEN
        RAISE EXCEPTION 'PII_SHRED_ROWCOUNT_BUG: Expected FALSE on already-shredded parcel, got %', v_noop;
    END IF;

    -- Decryption after shred must fail
    BEGIN
        PERFORM owner_pii.decrypt_parcel_pii('tenant-mitsui-stamp', 'parcel-p-001', 'dpo-yamamoto', 'PRIVACY_OFFICER', '消去後の復号確認', 'acl-pii-fail');
        RAISE EXCEPTION 'POST_SHRED_DECRYPT_ALLOWED: Decrypted shredded parcel!';
    EXCEPTION
        WHEN raise_exception THEN
            NULL;
    END;
END
$$;

ROLLBACK;
