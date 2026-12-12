-- =============================================================================
-- reconcile_spatial_runs.sql
-- Parallel-Run Reconciliation Query between Legacy Oracle Spatial Results
-- and Azure HorizonDB + PostGIS Results.
-- Acceptance Tolerances (Section 07 of Design Spec):
--   - Geodetic distance diff: <= 0.01 m
--   - Area intersection ratio diff: <= 1e-6
--   - Reference valuation price diff: = 0 yen
-- =============================================================================

CREATE TEMP TABLE IF NOT EXISTS migration_reconciliation_sample (
    case_id                 TEXT PRIMARY KEY,
    oracle_distance_m       NUMERIC(12, 4),
    postgis_distance_m      NUMERIC(12, 4),
    oracle_area_ratio       NUMERIC(12, 8),
    postgis_area_ratio      NUMERIC(12, 8),
    oracle_ref_price_yen    BIGINT,
    postgis_ref_price_yen   BIGINT
);

SELECT
    case_id,
    ABS(oracle_distance_m - postgis_distance_m) AS distance_diff_m,
    ABS(oracle_area_ratio - postgis_area_ratio) AS area_ratio_diff,
    ABS(oracle_ref_price_yen - postgis_ref_price_yen) AS price_diff_yen,
    CASE
        WHEN ABS(oracle_distance_m - postgis_distance_m) <= 0.01
         AND ABS(oracle_area_ratio - postgis_area_ratio) <= 0.000001
         AND oracle_ref_price_yen = postgis_ref_price_yen
        THEN 'PASS'
        ELSE 'INVESTIGATE_DIFF'
    END AS reconciliation_status
FROM migration_reconciliation_sample;
