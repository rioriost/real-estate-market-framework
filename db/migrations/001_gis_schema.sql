-- =============================================================================
-- 001_gis_schema.sql
-- Azure HorizonDB (PostgreSQL 17 + PostGIS) Core Schema for Real Estate GIS
-- Supports DEPLOYMENT_STAMP (default) and SHARED_RLS (selectable)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS gis_core;
CREATE SCHEMA IF NOT EXISTS owner_pii;

-- Tenant catalog (used in Control Plane and Shared RLS validation)
CREATE TABLE IF NOT EXISTS gis_core.tenant_catalog (
    tenant_id               TEXT PRIMARY KEY,
    display_name            TEXT NOT NULL,
    isolation_mode          TEXT NOT NULL DEFAULT 'DEPLOYMENT_STAMP'
                            CHECK (isolation_mode IN ('DEPLOYMENT_STAMP', 'SHARED_RLS')),
    stamp_horizondb_host    TEXT,
    stamp_storage_account   TEXT,
    stamp_key_vault_uri     TEXT,
    fabric_mirror_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Dataset Release & Provenance Manifest
CREATE TABLE IF NOT EXISTS gis_core.dataset_release (
    release_id          TEXT PRIMARY KEY,
    source_provider     TEXT NOT NULL,
    dataset_kind        TEXT NOT NULL CHECK (dataset_kind IN ('mlit_sales', 'zoning', 'estat_mesh', 'road_graph', 'tenant_sales')),
    srid                INTEGER NOT NULL CHECK (srid IN (4326, 6668, 6677, 3857)),
    coord_transform_ver TEXT NOT NULL DEFAULT 'PROJ-9.5-JGD2024',
    raw_sha256          TEXT NOT NULL,
    is_frozen           BOOLEAN NOT NULL DEFAULT TRUE,
    valid_from          DATE NOT NULL,
    published_at        DATE NOT NULL,
    license_Summary     TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Per-Tenant Dataset License Entitlement
CREATE TABLE IF NOT EXISTS gis_core.dataset_entitlement (
    tenant_id           TEXT NOT NULL REFERENCES gis_core.tenant_catalog(tenant_id),
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    allowed_regions     TEXT[] NOT NULL,
    max_zoom            INTEGER NOT NULL DEFAULT 18 CHECK (max_zoom BETWEEN 0 AND 22),
    allow_export        BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at          DATE NOT NULL,
    entitlement_hash    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, release_id)
);

-- Zoning Layer
CREATE TABLE IF NOT EXISTS gis_core.zone_polygon (
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    zone_id             TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    zone_category       TEXT NOT NULL CHECK (zone_category IN ('residential', 'commercial', 'industrial')),
    zone_name           TEXT NOT NULL,
    effective_from      DATE NOT NULL,
    published_at        DATE NOT NULL,
    geom                geometry(MultiPolygon, 4326) NOT NULL,
    PRIMARY KEY (release_id, zone_id)
);

-- Comparable Sales Records (PII-free: uses parcel_pseudo_id)
CREATE TABLE IF NOT EXISTS gis_core.sale_record (
    tenant_id           TEXT NOT NULL,
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    sale_id             TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    parcel_pseudo_id    TEXT NOT NULL,
    land_type           TEXT NOT NULL CHECK (land_type IN ('vacant_land', 'land_with_building')),
    zone_category       TEXT NOT NULL CHECK (zone_category IN ('residential', 'commercial', 'industrial')),
    precision_level     TEXT NOT NULL CHECK (precision_level IN ('verified_point', 'block', 'district', 'unknown')),
    price_yen           BIGINT NOT NULL CHECK (price_yen > 0),
    area_m2             NUMERIC(12, 2) NOT NULL CHECK (area_m2 > 0),
    base_unit_man_yen   NUMERIC(12, 4) NOT NULL CHECK (base_unit_man_yen > 0),
    time_adj_factor     NUMERIC(8, 4) NOT NULL DEFAULT 1.0000 CHECK (time_adj_factor > 0),
    tx_start_date       DATE NOT NULL,
    tx_end_date         DATE NOT NULL CHECK (tx_end_date >= tx_start_date),
    published_at        DATE NOT NULL,
    geom                geometry(Point, 4326) NOT NULL,
    PRIMARY KEY (tenant_id, release_id, sale_id)
);

-- Statistical Census Mesh (preserves confidential cells without zero-filling)
CREATE TABLE IF NOT EXISTS gis_core.mesh_stat (
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    mesh_code           TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    grid_row            INTEGER NOT NULL,
    grid_col            INTEGER NOT NULL,
    population          INTEGER NOT NULL CHECK (population >= 0),
    households          INTEGER NOT NULL DEFAULT 0 CHECK (households >= 0),
    is_confidential     BOOLEAN NOT NULL DEFAULT FALSE,
    suppression_symbol  TEXT,
    geom                geometry(Polygon, 4326) NOT NULL,
    PRIMARY KEY (release_id, mesh_code)
);

-- Tenant Subject Properties & Store Sites
CREATE TABLE IF NOT EXISTS gis_core.site_point (
    tenant_id           TEXT NOT NULL,
    site_id             TEXT NOT NULL,
    site_role           TEXT NOT NULL CHECK (site_role IN ('valuation_subject', 'existing_store', 'candidate_store', 'competitor_store')),
    site_name           TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    zone_category       TEXT NOT NULL CHECK (zone_category IN ('residential', 'commercial', 'industrial')),
    area_m2             NUMERIC(12, 2),
    grid_row            INTEGER,
    grid_col            INTEGER,
    geom                geometry(Point, 4326) NOT NULL,
    PRIMARY KEY (tenant_id, site_id)
);

-- Immutable Analysis Run
CREATE TABLE IF NOT EXISTS gis_core.analysis_run (
    tenant_id           TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    run_kind            TEXT NOT NULL CHECK (run_kind IN ('valuation', 'catchment')),
    idempotency_key     TEXT NOT NULL,
    input_hash          TEXT NOT NULL,
    as_of               DATE NOT NULL,
    known_at            DATE NOT NULL,
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    rule_version        TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('completed', 'insufficient_evidence', 'unreachable_road', 'approved', 'rejected')),
    created_by          TEXT NOT NULL,
    result_json         JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, run_id),
    UNIQUE (tenant_id, idempotency_key)
);

-- Comparable Sales Evidence per Valuation Run
CREATE TABLE IF NOT EXISTS gis_core.comparable_evidence (
    tenant_id           TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    sale_id             TEXT NOT NULL,
    distance_m          NUMERIC(10, 2) NOT NULL CHECK (distance_m >= 0),
    adopted             BOOLEAN NOT NULL,
    reason_code         TEXT NOT NULL,
    reason              TEXT NOT NULL,
    adjusted_unit_man   NUMERIC(12, 4),
    PRIMARY KEY (tenant_id, run_id, sale_id),
    FOREIGN KEY (tenant_id, run_id) REFERENCES gis_core.analysis_run(tenant_id, run_id)
);

-- Mesh Contributions per Catchment Run
CREATE TABLE IF NOT EXISTS gis_core.mesh_contribution (
    tenant_id           TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    mesh_code           TEXT NOT NULL,
    population          INTEGER NOT NULL,
    weight_a            NUMERIC(6, 4) NOT NULL CHECK (weight_a BETWEEN 0 AND 1),
    weight_b            NUMERIC(6, 4) NOT NULL CHECK (weight_b BETWEEN 0 AND 1),
    added_pop           INTEGER NOT NULL CHECK (added_pop >= 0),
    category            TEXT NOT NULL CHECK (category IN ('A_ONLY', 'B_ONLY', 'OVERLAP', 'OUTSIDE', 'CONFIDENTIAL')),
    PRIMARY KEY (tenant_id, run_id, mesh_code),
    FOREIGN KEY (tenant_id, run_id) REFERENCES gis_core.analysis_run(tenant_id, run_id)
);

-- Appraisal & Catchment Review (Enforces Separation of Duties: reviewer_id <> created_by)
CREATE TABLE IF NOT EXISTS gis_core.run_review (
    tenant_id           TEXT NOT NULL,
    review_id           TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    created_by          TEXT NOT NULL,
    reviewer_id         TEXT NOT NULL CHECK (reviewer_id <> created_by),
    decision            TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    comment             TEXT NOT NULL,
    ledger_receipt_id   TEXT NOT NULL,
    reviewed_at         TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, review_id),
    FOREIGN KEY (tenant_id, run_id) REFERENCES gis_core.analysis_run(tenant_id, run_id)
);

-- Async Worker Queue with Lease & Fencing Attempt Token
CREATE TABLE IF NOT EXISTS gis_core.async_job (
    tenant_id           TEXT NOT NULL,
    job_id              TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL,
    job_kind            TEXT NOT NULL CHECK (job_kind IN ('valuation', 'catchment', 'dataset_ingest')),
    payload_json        JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'quarantined')),
    attempt_number      INTEGER NOT NULL DEFAULT 0,
    attempt_token       TEXT,
    lease_until         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, job_id),
    UNIQUE (tenant_id, idempotency_key)
);

-- Trigger preventing modification of input_hash, as_of, known_at, or result_json on approved runs
CREATE OR REPLACE FUNCTION gis_core.enforce_run_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'approved' THEN
        RAISE EXCEPTION 'IMMUTABLE_RUN_VIOLATION: Approved analysis_run % cannot be modified; create a new run_id instead.', OLD.run_id;
    END IF;
    IF NEW.input_hash <> OLD.input_hash OR NEW.as_of <> OLD.as_of OR NEW.known_at <> OLD.known_at OR NEW.release_id <> OLD.release_id THEN
        RAISE EXCEPTION 'IMMUTABLE_RUN_VIOLATION: Core provenance fields of analysis_run % are immutable.', OLD.run_id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_analysis_run_immutability ON gis_core.analysis_run;
CREATE TRIGGER trg_analysis_run_immutability
BEFORE UPDATE OR DELETE ON gis_core.analysis_run
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_run_immutability();
