-- =============================================================================
-- 005_quality_hardening.sql
-- Quality Plan v2.0 Database Hardening Migration
-- Addresses:
--   GIS-02 / GIS-16 : Run/Evidence/Release immutability (safe DELETE) & Review SoD trigger
--   GIS-03 / GIS-13 : Real pgcrypto AEAD key destruction, accurate ROW_COUNT & k-Anonymity cell suppression
--   GIS-05 / GIS-07 : Bitemporal SQL enforcement in find_candidate_sales & entitled evidence evaluation
--   GIS-06          : Least-privilege DB roles, RLS on zone_polygon/mesh_stat, granular entitlement checks
--   GIS-10          : Async job payload_hash conflict detection & atomic lease/fencing completion
-- =============================================================================

-- 1. Least-Privilege Roles (GIS-06)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_platform_admin_role') THEN
        CREATE ROLE gis_platform_admin_role NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_app_role') THEN
        CREATE ROLE gis_app_role NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_app_user') THEN
        CREATE ROLE gis_app_user LOGIN PASSWORD 'gis_app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
        GRANT gis_app_role TO gis_app_user;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA gis_core TO gis_platform_admin_role, gis_app_role;
GRANT USAGE ON SCHEMA owner_pii TO gis_platform_admin_role, gis_app_role;

-- Revoke excessive write privileges on catalog, release, entitlement, and shared reference layers from gis_app_role
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON
    gis_core.tenant_catalog,
    gis_core.dataset_release,
    gis_core.dataset_entitlement,
    gis_core.zone_polygon,
    gis_core.zone_polygon_subdivided,
    gis_core.mesh_stat
FROM gis_app_role;

GRANT SELECT ON
    gis_core.tenant_catalog,
    gis_core.dataset_release,
    gis_core.dataset_entitlement,
    gis_core.zone_polygon,
    gis_core.zone_polygon_subdivided,
    gis_core.mesh_stat
TO gis_app_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA gis_core TO gis_platform_admin_role;

-- Session context accessors
CREATE OR REPLACE FUNCTION gis_core.current_actor_id()
RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_actor_id', true), '');
$$;

CREATE OR REPLACE FUNCTION gis_core.current_actor_role()
RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT COALESCE(NULLIF(current_setting('app.current_actor_role', true), ''), 'VIEWER');
$$;

-- Granular Entitlement Verification (Region, Frozen Release, Expiration, Zoom, Export Purpose)
CREATE OR REPLACE FUNCTION gis_core.verify_entitlement_scope(
    p_release_id        TEXT,
    p_region_code       TEXT,
    p_purpose           TEXT DEFAULT 'query',
    p_requested_zoom    INTEGER DEFAULT NULL
)
RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM gis_core.dataset_entitlement e
        JOIN gis_core.dataset_release r
          ON r.release_id = e.release_id
        WHERE e.tenant_id = gis_core.current_tenant_id()
          AND e.release_id = p_release_id
          AND r.is_frozen = TRUE
          AND p_region_code = ANY(e.allowed_regions)
          AND e.expires_at >= CURRENT_DATE
          AND (p_requested_zoom IS NULL OR p_requested_zoom <= e.max_zoom)
          AND (p_purpose <> 'export' OR e.allow_export = TRUE)
    );
$$;

CREATE OR REPLACE FUNCTION gis_core.has_region_entitlement(
    p_release_id    TEXT,
    p_region_code   TEXT
)
RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT gis_core.verify_entitlement_scope(p_release_id, p_region_code, 'query', NULL);
$$;

-- Tighten RLS on dataset_entitlement (SELECT only for app role; admin role manages entitlements)
DROP POLICY IF EXISTS p_tenant_entitlement ON gis_core.dataset_entitlement;
DROP POLICY IF EXISTS p_tenant_entitlement_select ON gis_core.dataset_entitlement;
CREATE POLICY p_tenant_entitlement_select ON gis_core.dataset_entitlement
    FOR SELECT
    USING (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_entitlement_admin_write ON gis_core.dataset_entitlement;
CREATE POLICY p_tenant_entitlement_admin_write ON gis_core.dataset_entitlement
    FOR ALL
    TO gis_platform_admin_role
    USING (TRUE)
    WITH CHECK (TRUE);

-- Enable & FORCE RLS on shared spatial reference layers (zone_polygon, zone_polygon_subdivided, mesh_stat)
ALTER TABLE gis_core.zone_polygon ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.zone_polygon FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_zone_polygon_entitlement ON gis_core.zone_polygon;
CREATE POLICY p_zone_polygon_entitlement ON gis_core.zone_polygon
    FOR SELECT
    USING (gis_core.has_region_entitlement(release_id, region_code));

ALTER TABLE gis_core.zone_polygon_subdivided ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.zone_polygon_subdivided FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_zone_subdivided_entitlement ON gis_core.zone_polygon_subdivided;
CREATE POLICY p_zone_subdivided_entitlement ON gis_core.zone_polygon_subdivided
    FOR SELECT
    USING (gis_core.has_region_entitlement(release_id, region_code));

ALTER TABLE gis_core.mesh_stat ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.mesh_stat FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_mesh_stat_entitlement ON gis_core.mesh_stat;
CREATE POLICY p_mesh_stat_entitlement ON gis_core.mesh_stat
    FOR SELECT
    USING (gis_core.has_region_entitlement(release_id, region_code));

-- 2. Bitemporal + Spatial Candidate Sales Query & Evidence Evaluation (GIS-05, GIS-07)
CREATE OR REPLACE FUNCTION gis_core.find_candidate_sales(
    p_tenant_id     TEXT,
    p_release_id    TEXT,
    p_subject_lon   DOUBLE PRECISION,
    p_subject_lat   DOUBLE PRECISION,
    p_radius_m      DOUBLE PRECISION,
    p_as_of         DATE,
    p_known_at      DATE
)
RETURNS TABLE (
    sale_id             TEXT,
    distance_m          NUMERIC(10, 2),
    zone_category       TEXT,
    land_type           TEXT,
    precision_level     TEXT,
    base_unit_man_yen   NUMERIC(12, 4),
    time_adj_factor     NUMERIC(8, 4),
    tx_start_date       DATE,
    tx_end_date         DATE,
    published_at        DATE
) LANGUAGE sql STABLE AS $$
    WITH subject AS (
        SELECT ST_SetSRID(ST_MakePoint(p_subject_lon, p_subject_lat), 4326)::geography AS geog
    )
    SELECT
        s.sale_id,
        ROUND(ST_Distance(s.geom::geography, subject.geog)::numeric, 2) AS distance_m,
        s.zone_category,
        s.land_type,
        s.precision_level,
        s.base_unit_man_yen,
        s.time_adj_factor,
        s.tx_start_date,
        s.tx_end_date,
        s.published_at
    FROM gis_core.sale_record s
    CROSS JOIN subject
    WHERE s.tenant_id = p_tenant_id
      AND s.tenant_id = gis_core.current_tenant_id()
      AND s.release_id = p_release_id
      AND gis_core.has_region_entitlement(s.release_id, s.region_code)
      AND s.tx_end_date <= p_as_of
      AND s.published_at <= p_known_at
      AND NOT (s.tx_start_date <= p_as_of AND p_as_of < s.tx_end_date)
      AND s.precision_level = 'verified_point'
      AND ST_DWithin(s.geom::geography, subject.geog, p_radius_m)
    ORDER BY ST_Distance(s.geom::geography, subject.geog), s.sale_id;
$$;

-- Audit/Evidence Decomposition Query (evaluates all entitled sales in release and returns explicit reason_code)
DROP FUNCTION IF EXISTS gis_core.evaluate_sales_evidence(TEXT, TEXT, DOUBLE PRECISION, DOUBLE PRECISION, DOUBLE PRECISION, TEXT, TEXT, DATE, DATE);

CREATE OR REPLACE FUNCTION gis_core.evaluate_sales_evidence(
    p_tenant_id     TEXT,
    p_release_id    TEXT,
    p_subject_lon   DOUBLE PRECISION,
    p_subject_lat   DOUBLE PRECISION,
    p_radius_m      DOUBLE PRECISION,
    p_zone_category TEXT,
    p_land_type     TEXT,
    p_as_of         DATE,
    p_known_at      DATE
)
RETURNS TABLE (
    sale_id                 TEXT,
    parcel_pseudo_id        TEXT,
    distance_m              NUMERIC(10, 2),
    zone_category           TEXT,
    land_type               TEXT,
    precision_level         TEXT,
    tx_start_date           DATE,
    tx_end_date             DATE,
    published_at            DATE,
    base_unit_man_yen       NUMERIC(12, 4),
    time_adj_factor         NUMERIC(8, 4),
    adjusted_unit_man_yen   NUMERIC(12, 4),
    lot_number_masked       TEXT,
    owner_name_masked       TEXT,
    adopted                 BOOLEAN,
    reason_code             TEXT
) LANGUAGE sql STABLE AS $$
    WITH subject AS (
        SELECT ST_SetSRID(ST_MakePoint(p_subject_lon, p_subject_lat), 4326)::geography AS geog
    )
    SELECT
        s.sale_id,
        s.parcel_pseudo_id,
        ROUND(ST_Distance(s.geom::geography, subject.geog)::numeric, 2) AS distance_m,
        s.zone_category,
        s.land_type,
        s.precision_level,
        s.tx_start_date,
        s.tx_end_date,
        s.published_at,
        s.base_unit_man_yen,
        s.time_adj_factor,
        ROUND((s.base_unit_man_yen * s.time_adj_factor)::numeric, 4) AS adjusted_unit_man_yen,
        COALESCE(p.lot_number_display, 'MASKED') AS lot_number_masked,
        COALESCE(p.owner_name_display, 'MASKED') AS owner_name_masked,
        (
            ST_DWithin(s.geom::geography, subject.geog, p_radius_m)
            AND s.zone_category = p_zone_category
            AND s.land_type = p_land_type
            AND s.tx_end_date <= p_as_of
            AND s.published_at <= p_known_at
            AND NOT (s.tx_start_date <= p_as_of AND p_as_of < s.tx_end_date)
            AND s.precision_level = 'verified_point'
        ) AS adopted,
        CASE
            WHEN NOT ST_DWithin(s.geom::geography, subject.geog, p_radius_m) THEN 'EXCLUDED_OUTSIDE_RADIUS'
            WHEN s.zone_category <> p_zone_category THEN 'EXCLUDED_ZONE_MISMATCH'
            WHEN s.land_type <> p_land_type THEN 'EXCLUDED_LAND_TYPE_MISMATCH'
            WHEN s.tx_end_date > p_as_of THEN 'EXCLUDED_TX_AFTER_AS_OF'
            WHEN s.published_at > p_known_at THEN 'EXCLUDED_PUBLISHED_AFTER_KNOWN_AT'
            WHEN (s.tx_start_date <= p_as_of AND p_as_of < s.tx_end_date) THEN 'EXCLUDED_MID_TRANSACTION'
            WHEN s.precision_level <> 'verified_point' THEN 'EXCLUDED_LOW_PRECISION'
            ELSE 'ADOPTED'
        END AS reason_code
    FROM gis_core.sale_record s
    CROSS JOIN subject
    LEFT JOIN gis_core.v_parcel_owner_masked p
      ON p.tenant_id = s.tenant_id AND p.parcel_pseudo_id = s.parcel_pseudo_id
    WHERE s.tenant_id = p_tenant_id
      AND s.tenant_id = gis_core.current_tenant_id()
      AND s.release_id = p_release_id
      AND gis_core.has_region_entitlement(s.release_id, s.region_code)
    ORDER BY s.sale_id;
$$;

-- 3. Immutability & Separation-of-Duties (SoD) Triggers (GIS-02, GIS-16)
CREATE OR REPLACE FUNCTION gis_core.enforce_run_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'IMMUTABLE_RUN_VIOLATION: Deleting analysis_run % is prohibited.', OLD.run_id;
    END IF;

    IF OLD.status IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'IMMUTABLE_RUN_VIOLATION: Finalized analysis_run % (status=%) cannot be modified; create a new run_id instead.', OLD.run_id, OLD.status;
    END IF;

    IF NEW.input_hash <> OLD.input_hash
       OR NEW.as_of <> OLD.as_of
       OR NEW.known_at <> OLD.known_at
       OR NEW.release_id <> OLD.release_id
       OR NEW.created_by <> OLD.created_by
       OR NEW.result_json <> OLD.result_json THEN
        RAISE EXCEPTION 'IMMUTABLE_RUN_VIOLATION: Core provenance and result fields of analysis_run % are immutable.', OLD.run_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION gis_core.enforce_child_evidence_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'IMMUTABLE_EVIDENCE_VIOLATION: Evidence rows for run % cannot be updated or deleted.', OLD.run_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_comparable_evidence_immutability ON gis_core.comparable_evidence;
CREATE TRIGGER trg_comparable_evidence_immutability
BEFORE UPDATE OR DELETE ON gis_core.comparable_evidence
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_child_evidence_immutability();

DROP TRIGGER IF EXISTS trg_mesh_contribution_immutability ON gis_core.mesh_contribution;
CREATE TRIGGER trg_mesh_contribution_immutability
BEFORE UPDATE OR DELETE ON gis_core.mesh_contribution
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_child_evidence_immutability();

CREATE OR REPLACE FUNCTION gis_core.enforce_frozen_release_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.is_frozen = TRUE THEN
        RAISE EXCEPTION 'FROZEN_RELEASE_IMMUTABLE: Dataset release % is frozen and cannot be modified or deleted.', OLD.release_id;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_dataset_release_immutability ON gis_core.dataset_release;
CREATE TRIGGER trg_dataset_release_immutability
BEFORE UPDATE OR DELETE ON gis_core.dataset_release
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_frozen_release_immutability();

-- Enforce one review per run and verify created_by matches stored analysis_run.created_by
CREATE UNIQUE INDEX IF NOT EXISTS run_review_unique_run_idx
    ON gis_core.run_review (tenant_id, run_id);

CREATE OR REPLACE FUNCTION gis_core.enforce_review_integrity()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    v_run_creator   TEXT;
    v_run_status    TEXT;
    v_release_id    TEXT;
    v_is_frozen     BOOLEAN;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'IMMUTABLE_REVIEW_VIOLATION: Review record % cannot be modified or deleted.', OLD.review_id;
    END IF;

    SELECT r.created_by, r.status, r.release_id
      INTO v_run_creator, v_run_status, v_release_id
      FROM gis_core.analysis_run r
     WHERE r.tenant_id = NEW.tenant_id
       AND r.run_id = NEW.run_id
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'RUN_NOT_FOUND: analysis_run % does not exist for tenant %.', NEW.run_id, NEW.tenant_id;
    END IF;

    IF v_run_status IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'RUN_ALREADY_REVIEWED: analysis_run % is already %.', NEW.run_id, v_run_status;
    END IF;

    SELECT d.is_frozen INTO v_is_frozen
      FROM gis_core.dataset_release d
     WHERE d.release_id = v_release_id;

    IF COALESCE(v_is_frozen, FALSE) = FALSE THEN
        RAISE EXCEPTION 'UNFROZEN_RELEASE_REVIEW_FORBIDDEN: dataset_release % is not frozen.', v_release_id;
    END IF;

    IF NEW.created_by <> v_run_creator THEN
        RAISE EXCEPTION 'REVIEW_CREATOR_MISMATCH: review created_by (%) does not match run created_by (%).', NEW.created_by, v_run_creator;
    END IF;

    IF NEW.reviewer_id = v_run_creator THEN
        RAISE EXCEPTION 'SOD_SELF_APPROVAL_FORBIDDEN: reviewer_id (%) cannot equal run creator (%).', NEW.reviewer_id, v_run_creator;
    END IF;

    UPDATE gis_core.analysis_run
       SET status = NEW.decision
     WHERE tenant_id = NEW.tenant_id
       AND run_id = NEW.run_id;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_run_review_integrity ON gis_core.run_review;
CREATE TRIGGER trg_run_review_integrity
BEFORE INSERT OR UPDATE OR DELETE ON gis_core.run_review
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_review_integrity();

-- 4. PII Encryption Key Hierarchy, Crypto-Shredding & True Spatial k-Anonymity (GIS-03, GIS-13)
CREATE TABLE IF NOT EXISTS owner_pii.parcel_encryption_key (
    tenant_id           TEXT NOT NULL,
    parcel_pseudo_id    TEXT NOT NULL,
    key_vault_kid       TEXT NOT NULL,
    dek_secret          TEXT,
    destroyed_at        TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, parcel_pseudo_id)
);

ALTER TABLE owner_pii.parcel_encryption_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_pii.parcel_encryption_key FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_tenant_parcel_key ON owner_pii.parcel_encryption_key;
CREATE POLICY p_tenant_parcel_key ON owner_pii.parcel_encryption_key
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

ALTER TABLE owner_pii.pii_decryption_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_pii.pii_decryption_audit FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_tenant_pii_audit ON owner_pii.pii_decryption_audit;
CREATE POLICY p_tenant_pii_audit ON owner_pii.pii_decryption_audit
    FOR SELECT
    USING (tenant_id = gis_core.current_tenant_id());

DROP POLICY IF EXISTS p_tenant_pii_audit_insert ON owner_pii.pii_decryption_audit;
CREATE POLICY p_tenant_pii_audit_insert ON owner_pii.pii_decryption_audit
    FOR INSERT
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

GRANT SELECT, INSERT, UPDATE ON owner_pii.parcel_owner_vault TO gis_app_role;
GRANT SELECT, INSERT, UPDATE ON owner_pii.parcel_encryption_key TO gis_app_role;
GRANT SELECT, INSERT ON owner_pii.pii_decryption_audit TO gis_app_role;

-- Helper to store encrypted PII payload using pgcrypto symmetric AEAD/PGP encryption
CREATE OR REPLACE FUNCTION owner_pii.upsert_encrypted_parcel_pii(
    p_tenant_id             TEXT,
    p_parcel_pseudo_id      TEXT,
    p_lot_number_cleartext  TEXT,
    p_owner_name_cleartext  TEXT,
    p_lot_number_masked     TEXT,
    p_owner_name_masked     TEXT,
    p_key_vault_kid         TEXT,
    p_dek_secret            TEXT
)
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE
    v_payload_json  TEXT;
    v_cipher_b64    TEXT;
    v_hmac_hex      TEXT;
BEGIN
    v_payload_json := json_build_object(
        'lot_number_cleartext', p_lot_number_cleartext,
        'owner_name_cleartext', p_owner_name_cleartext
    )::text;
    v_cipher_b64 := encode(pgp_sym_encrypt(v_payload_json, p_dek_secret, 'cipher-algo=aes256'), 'base64');
    v_hmac_hex := encode(hmac(p_lot_number_cleartext, p_dek_secret, 'sha256'), 'hex');

    INSERT INTO owner_pii.parcel_encryption_key (
        tenant_id, parcel_pseudo_id, key_vault_kid, dek_secret, destroyed_at
    ) VALUES (
        p_tenant_id, p_parcel_pseudo_id, p_key_vault_kid, p_dek_secret, NULL
    )
    ON CONFLICT (tenant_id, parcel_pseudo_id) DO UPDATE
        SET key_vault_kid = EXCLUDED.key_vault_kid,
            dek_secret = EXCLUDED.dek_secret,
            destroyed_at = NULL;

    INSERT INTO owner_pii.parcel_owner_vault (
        tenant_id, parcel_pseudo_id, lot_number_hmac, lot_number_masked, owner_name_masked, aead_ciphertext_b64, key_vault_kid, shredded_at
    ) VALUES (
        p_tenant_id, p_parcel_pseudo_id, v_hmac_hex, p_lot_number_masked, p_owner_name_masked, v_cipher_b64, p_key_vault_kid, NULL
    )
    ON CONFLICT (tenant_id, parcel_pseudo_id) DO UPDATE
        SET lot_number_hmac = EXCLUDED.lot_number_hmac,
            lot_number_masked = EXCLUDED.lot_number_masked,
            owner_name_masked = EXCLUDED.owner_name_masked,
            aead_ciphertext_b64 = EXCLUDED.aead_ciphertext_b64,
            key_vault_kid = EXCLUDED.key_vault_kid,
            shredded_at = NULL;
END;
$$;

-- Authorized PII Decryption with Audit Trail
CREATE OR REPLACE FUNCTION owner_pii.decrypt_parcel_pii(
    p_tenant_id         TEXT,
    p_parcel_pseudo_id  TEXT,
    p_actor_id          TEXT,
    p_actor_role        TEXT,
    p_reason            TEXT,
    p_ledger_receipt_id TEXT
)
RETURNS JSONB LANGUAGE plpgsql AS $$
DECLARE
    v_vault         owner_pii.parcel_owner_vault%ROWTYPE;
    v_key           owner_pii.parcel_encryption_key%ROWTYPE;
    v_cleartext     JSONB;
    v_audit_id      TEXT;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    IF p_actor_role NOT IN ('LICENSED_APPRAISER', 'PRIVACY_OFFICER') OR length(trim(COALESCE(p_reason, ''))) < 5 THEN
        RAISE EXCEPTION 'PII_DECRYPT_FORBIDDEN: requires LICENSED_APPRAISER or PRIVACY_OFFICER and >= 5 char reason.';
    END IF;

    SELECT * INTO v_vault
      FROM owner_pii.parcel_owner_vault
     WHERE tenant_id = p_tenant_id
       AND parcel_pseudo_id = p_parcel_pseudo_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'PARCEL_NOT_FOUND: parcel % not found for tenant %.', p_parcel_pseudo_id, p_tenant_id;
    END IF;

    SELECT * INTO v_key
      FROM owner_pii.parcel_encryption_key
     WHERE tenant_id = p_tenant_id
       AND parcel_pseudo_id = p_parcel_pseudo_id;

    IF v_vault.shredded_at IS NOT NULL OR v_key.destroyed_at IS NOT NULL OR v_key.dek_secret IS NULL OR v_vault.aead_ciphertext_b64 = 'SHREDDED' THEN
        RAISE EXCEPTION 'PII_CRYPTO_SHREDDED: encryption key and ciphertext for % have been permanently shredded.', p_parcel_pseudo_id;
    END IF;

    v_cleartext := pgp_sym_decrypt(decode(v_vault.aead_ciphertext_b64, 'base64'), v_key.dek_secret)::jsonb;
    v_audit_id := 'aud-' || encode(gen_random_bytes(6), 'hex');

    INSERT INTO owner_pii.pii_decryption_audit (
        audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason, ledger_receipt_id
    ) VALUES (
        v_audit_id, p_tenant_id, p_parcel_pseudo_id, p_actor_id, p_actor_role, trim(p_reason), p_ledger_receipt_id
    );

    RETURN jsonb_build_object(
        'audit_id', v_audit_id,
        'parcel_pseudo_id', p_parcel_pseudo_id,
        'lot_number_cleartext', v_cleartext->>'lot_number_cleartext',
        'owner_name_cleartext', v_cleartext->>'owner_name_cleartext',
        'key_vault_kid', v_vault.key_vault_kid,
        'ledger_receipt_id', p_ledger_receipt_id
    );
END;
$$;

-- Hardened Crypto-Shredding: destroys DEK, wipes ciphertext, captures exact UPDATE row count before INSERT (GIS-13)
CREATE OR REPLACE FUNCTION owner_pii.crypto_shred_parcel_pii(
    p_tenant_id         TEXT,
    p_parcel_pseudo_id  TEXT,
    p_actor_id          TEXT,
    p_reason            TEXT,
    p_ledger_receipt_id TEXT
)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE
    v_updated_rows  INTEGER := 0;
    v_actor_role    TEXT;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    v_actor_role := gis_core.current_actor_role();
    IF v_actor_role <> 'PRIVACY_OFFICER' THEN
        RAISE EXCEPTION 'PII_SHRED_FORBIDDEN: only PRIVACY_OFFICER can execute crypto-shredding (got %).', v_actor_role;
    END IF;

    IF length(trim(COALESCE(p_reason, ''))) < 5 THEN
        RAISE EXCEPTION 'PII_SHRED_REASON_TOO_SHORT: erasure reason must be at least 5 characters.';
    END IF;

    UPDATE owner_pii.parcel_encryption_key
       SET dek_secret = NULL,
           destroyed_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND parcel_pseudo_id = p_parcel_pseudo_id
       AND destroyed_at IS NULL;

    UPDATE owner_pii.parcel_owner_vault
       SET aead_ciphertext_b64 = 'SHREDDED',
           lot_number_hmac = encode(digest(p_parcel_pseudo_id || ':SHREDDED', 'sha256'), 'hex'),
           shredded_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND parcel_pseudo_id = p_parcel_pseudo_id
       AND shredded_at IS NULL;

    GET DIAGNOSTICS v_updated_rows = ROW_COUNT;

    IF v_updated_rows = 0 THEN
        RETURN FALSE;
    END IF;

    INSERT INTO owner_pii.pii_decryption_audit (
        audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason, ledger_receipt_id
    ) VALUES (
        'shred-' || encode(gen_random_bytes(6), 'hex'),
        p_tenant_id,
        p_parcel_pseudo_id,
        p_actor_id,
        'PRIVACY_OFFICER',
        'CRYPTO_SHRED: ' || trim(p_reason),
        p_ledger_receipt_id
    );

    RETURN TRUE;
END;
$$;

-- True Spatial k-Anonymity Aggregation: suppresses cells with count < p_min_k (GIS-13)
CREATE OR REPLACE FUNCTION gis_core.publish_k_anonymous_sales_stats(
    p_release_id    TEXT,
    p_region_code   TEXT,
    p_grid_deg      DOUBLE PRECISION DEFAULT 0.01,
    p_min_k         INTEGER DEFAULT 5
)
RETURNS TABLE (
    snapped_cell_wkt    TEXT,
    zone_category       TEXT,
    land_type           TEXT,
    sample_count        INTEGER,
    is_suppressed       BOOLEAN,
    avg_unit_man_yen    NUMERIC(12, 4)
) LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF p_min_k < 2 THEN
        RAISE EXCEPTION 'INVALID_K_ANONYMITY_THRESHOLD: p_min_k (%) must be >= 2.', p_min_k;
    END IF;

    RETURN QUERY
    SELECT
        ST_AsText(gis_core.snap_point_k_anon(s.geom, p_grid_deg)) AS snapped_cell_wkt,
        s.zone_category,
        s.land_type,
        COUNT(*)::INTEGER AS sample_count,
        (COUNT(*) < p_min_k) AS is_suppressed,
        CASE
            WHEN COUNT(*) >= p_min_k THEN ROUND(AVG(s.base_unit_man_yen * s.time_adj_factor)::numeric, 4)
            ELSE NULL
        END AS avg_unit_man_yen
    FROM gis_core.sale_record s
    WHERE s.tenant_id = gis_core.current_tenant_id()
      AND s.release_id = p_release_id
      AND s.region_code = p_region_code
      AND gis_core.has_region_entitlement(s.release_id, s.region_code)
    GROUP BY ST_AsText(gis_core.snap_point_k_anon(s.geom, p_grid_deg)), s.zone_category, s.land_type
    ORDER BY snapped_cell_wkt, s.zone_category, s.land_type;
END;
$$;

-- 5. Async Job Queue Payload Hash & Atomic Lease Fencing (GIS-10)
ALTER TABLE gis_core.async_job
    ADD COLUMN IF NOT EXISTS payload_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE gis_core.async_job
    ADD COLUMN IF NOT EXISTS result_json JSONB;

ALTER TABLE gis_core.async_job
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp();

CREATE OR REPLACE FUNCTION gis_core.enqueue_async_job(
    p_tenant_id         TEXT,
    p_job_id            TEXT,
    p_idempotency_key   TEXT,
    p_job_kind          TEXT,
    p_payload_json      JSONB,
    p_payload_hash      TEXT
)
RETURNS gis_core.async_job LANGUAGE plpgsql AS $$
DECLARE
    v_job gis_core.async_job%ROWTYPE;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    SELECT * INTO v_job
      FROM gis_core.async_job
     WHERE tenant_id = p_tenant_id
       AND idempotency_key = p_idempotency_key
       FOR UPDATE;

    IF FOUND THEN
        IF v_job.payload_hash <> p_payload_hash THEN
            RAISE EXCEPTION 'IDEMPOTENCY_PAYLOAD_MISMATCH: idempotency_key % already exists with a different payload hash.', p_idempotency_key;
        END IF;
        RETURN v_job;
    END IF;

    INSERT INTO gis_core.async_job (
        tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash, status, attempt_number
    ) VALUES (
        p_tenant_id, p_job_id, p_idempotency_key, p_job_kind, p_payload_json, p_payload_hash, 'queued', 0
    )
    RETURNING * INTO v_job;

    RETURN v_job;
END;
$$;

CREATE OR REPLACE FUNCTION gis_core.claim_async_job(
    p_tenant_id     TEXT,
    p_job_id        TEXT,
    p_lease_seconds INTEGER DEFAULT 30
)
RETURNS gis_core.async_job LANGUAGE plpgsql AS $$
DECLARE
    v_job   gis_core.async_job%ROWTYPE;
    v_token TEXT;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    SELECT * INTO v_job
      FROM gis_core.async_job
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'JOB_NOT_FOUND: job % not found.', p_job_id;
    END IF;

    IF v_job.status = 'completed' THEN
        RAISE EXCEPTION 'JOB_ALREADY_COMPLETED: job % is already completed.', p_job_id;
    END IF;

    IF v_job.status = 'running' AND v_job.lease_until IS NOT NULL AND v_job.lease_until > clock_timestamp() THEN
        RAISE EXCEPTION 'JOB_LEASE_ACTIVE: job % lease is active until %.', p_job_id, v_job.lease_until;
    END IF;

    v_token := 'tok-' || (v_job.attempt_number + 1)::text || '-' || encode(gen_random_bytes(4), 'hex');

    UPDATE gis_core.async_job
       SET status = 'running',
           attempt_number = attempt_number + 1,
           attempt_token = v_token,
           lease_until = clock_timestamp() + make_interval(secs => p_lease_seconds),
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
     RETURNING * INTO v_job;

    RETURN v_job;
END;
$$;

CREATE OR REPLACE FUNCTION gis_core.complete_async_job(
    p_tenant_id     TEXT,
    p_job_id        TEXT,
    p_attempt_token TEXT,
    p_result_json   JSONB
)
RETURNS gis_core.async_job LANGUAGE plpgsql AS $$
DECLARE
    v_job gis_core.async_job%ROWTYPE;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;

    SELECT * INTO v_job
      FROM gis_core.async_job
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'JOB_NOT_FOUND: job % not found.', p_job_id;
    END IF;

    IF v_job.status = 'completed' THEN
        RAISE EXCEPTION 'JOB_ALREADY_COMPLETED: job % is already completed.', p_job_id;
    END IF;

    IF v_job.status <> 'running' THEN
        RAISE EXCEPTION 'JOB_NOT_RUNNING: job % is in status %.', p_job_id, v_job.status;
    END IF;

    IF v_job.attempt_token IS DISTINCT FROM p_attempt_token THEN
        RAISE EXCEPTION 'FENCING_TOKEN_REJECTED: stale attempt_token % != current %.', p_attempt_token, v_job.attempt_token;
    END IF;

    IF v_job.lease_until IS NULL OR v_job.lease_until <= clock_timestamp() THEN
        RAISE EXCEPTION 'JOB_LEASE_EXPIRED: lease for job % expired at %.', p_job_id, v_job.lease_until;
    END IF;

    UPDATE gis_core.async_job
       SET status = 'completed',
           result_json = p_result_json,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND job_id = p_job_id
       AND status = 'running'
       AND attempt_token = p_attempt_token
       AND lease_until > clock_timestamp()
     RETURNING * INTO v_job;

    RETURN v_job;
END;
$$;

-- Control Plane Tenant Provisioning Function (SECURITY DEFINER so gis_app_role cannot arbitrarily mutate dataset_entitlement)
CREATE OR REPLACE FUNCTION gis_core.provision_tenant(
    p_tenant_id             TEXT,
    p_display_name          TEXT,
    p_isolation_mode        TEXT DEFAULT 'DEPLOYMENT_STAMP',
    p_horizondb_host        TEXT DEFAULT 'hdb-stamp-default.japaneast.horizondb.azure.com',
    p_storage_account       TEXT DEFAULT 'ststampdefault',
    p_key_vault_uri         TEXT DEFAULT 'https://kv-stamp-default.vault.azure.net/',
    p_fabric_mirror_enabled BOOLEAN DEFAULT TRUE,
    p_max_zoom              INTEGER DEFAULT 18
)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = gis_core, public AS $$
BEGIN
    IF p_isolation_mode NOT IN ('DEPLOYMENT_STAMP', 'SHARED_RLS') THEN
        RAISE EXCEPTION 'INVALID_ISOLATION_MODE: %', p_isolation_mode;
    END IF;

    INSERT INTO gis_core.tenant_catalog (
        tenant_id, display_name, isolation_mode,
        stamp_horizondb_host, stamp_storage_account,
        stamp_key_vault_uri, fabric_mirror_enabled
    ) VALUES (
        p_tenant_id, p_display_name, p_isolation_mode,
        p_horizondb_host, p_storage_account,
        p_key_vault_uri, p_fabric_mirror_enabled
    )
    ON CONFLICT (tenant_id) DO UPDATE
        SET display_name = EXCLUDED.display_name,
            isolation_mode = EXCLUDED.isolation_mode,
            stamp_horizondb_host = EXCLUDED.stamp_horizondb_host,
            stamp_storage_account = EXCLUDED.stamp_storage_account,
            stamp_key_vault_uri = EXCLUDED.stamp_key_vault_uri,
            fabric_mirror_enabled = EXCLUDED.fabric_mirror_enabled;

    INSERT INTO gis_core.dataset_entitlement (
        tenant_id, release_id, allowed_regions, max_zoom, allow_export, expires_at, entitlement_hash
    ) VALUES (
        p_tenant_id, 'rel-2026-q4', ARRAY['13101', '13102'], p_max_zoom, TRUE, DATE '2027-12-31', 'ent-' || p_tenant_id
    )
    ON CONFLICT (tenant_id, release_id) DO NOTHING;
END;
$$;

GRANT EXECUTE ON FUNCTION gis_core.provision_tenant(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, INTEGER) TO gis_app_role;
