-- =============================================================================
-- Real Estate Market GIS — HorizonDB (PostgreSQL 17 + PostGIS) SQL Contract
-- Contract: contracts/sql-contract.sql
-- Supports both DEPLOYMENT_STAMP (default) and SHARED_RLS (selectable) modes.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS gis_core;
CREATE SCHEMA IF NOT EXISTS owner_pii;

-- 1. Dataset Release & License Entitlement
CREATE TABLE IF NOT EXISTS gis_core.dataset_release (
    release_id          TEXT PRIMARY KEY,
    source_provider     TEXT NOT NULL,
    dataset_kind        TEXT NOT NULL CHECK (dataset_kind IN ('mlit_sales', 'zoning', 'estat_mesh', 'road_graph', 'tenant_sales')),
    srid                INTEGER NOT NULL CHECK (srid IN (4326, 6668, 6677, 3857)),
    raw_sha256          TEXT NOT NULL,
    is_frozen           BOOLEAN NOT NULL DEFAULT TRUE,
    valid_from          DATE NOT NULL,
    published_at        DATE NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS gis_core.dataset_entitlement (
    tenant_id           TEXT NOT NULL,
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    allowed_regions     TEXT[] NOT NULL,
    max_zoom            INTEGER NOT NULL DEFAULT 18 CHECK (max_zoom BETWEEN 0 AND 22),
    allow_export        BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at          DATE NOT NULL,
    PRIMARY KEY (tenant_id, release_id)
);

-- 2. Spatial Features (Zoning, Sales, Census Mesh, Road Graph)
CREATE TABLE IF NOT EXISTS gis_core.zone_polygon (
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    zone_id             TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    zone_category       TEXT NOT NULL CHECK (zone_category IN ('residential', 'commercial', 'industrial')),
    zone_name           TEXT NOT NULL,
    effective_from      DATE NOT NULL,
    geom                 geometry(MultiPolygon, 4326) NOT NULL,
    PRIMARY KEY (release_id, zone_id)
);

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

CREATE TABLE IF NOT EXISTS gis_core.mesh_stat (
    release_id          TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    mesh_code           TEXT NOT NULL,
    region_code         TEXT NOT NULL,
    grid_row            INTEGER NOT NULL,
    grid_col            INTEGER NOT NULL,
    population          INTEGER NOT NULL CHECK (population >= 0),
    households          INTEGER NOT NULL DEFAULT 0 CHECK (households >= 0),
    is_confidential     BOOLEAN NOT NULL DEFAULT FALSE,
    geom                geometry(Polygon, 4326) NOT NULL,
    PRIMARY KEY (release_id, mesh_code)
);

-- 3. Immutable Analysis Run, Comparable Evidence, Catchment Contributions & Reviews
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

-- 4. Isolated Owner & Parcel PII Vault (AEAD Encrypted + HMAC Blind Index)
CREATE TABLE IF NOT EXISTS owner_pii.parcel_owner_vault (
    tenant_id               TEXT NOT NULL,
    parcel_pseudo_id        TEXT NOT NULL,
    lot_number_hmac         TEXT NOT NULL,
    lot_number_masked       TEXT NOT NULL,
    owner_name_masked       TEXT NOT NULL,
    aead_ciphertext_b64     TEXT NOT NULL,
    key_vault_kid           TEXT NOT NULL,
    shredded_at             TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, parcel_pseudo_id)
);
