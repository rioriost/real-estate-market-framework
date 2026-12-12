-- =============================================================================
-- 004_pii_and_anonymizer.sql
-- Geospatial PII Protection:
--   1. Isolated schema `owner_pii` with Azure Key Vault CMK AEAD Ciphertext
--      and HMAC-SHA256 Blind Index
--   2. PostgreSQL Anonymizer (`anon`) compatible dynamic masking view
--   3. Spatial k-Anonymity coordinate snapping (`ST_SnapToGrid`)
--   4. Crypto-shredding procedure with Azure Confidential Ledger audit receipt
-- =============================================================================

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

CREATE TABLE IF NOT EXISTS owner_pii.pii_decryption_audit (
    audit_id                TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL,
    parcel_pseudo_id        TEXT NOT NULL,
    actor_id                TEXT NOT NULL,
    actor_role              TEXT NOT NULL,
    access_reason           TEXT NOT NULL CHECK (length(trim(access_reason)) >= 5),
    ledger_receipt_id       TEXT NOT NULL,
    accessed_at             TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE owner_pii.parcel_owner_vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_pii.parcel_owner_vault FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_tenant_owner_vault ON owner_pii.parcel_owner_vault;
CREATE POLICY p_tenant_owner_vault ON owner_pii.parcel_owner_vault
    USING (tenant_id = gis_core.current_tenant_id())
    WITH CHECK (tenant_id = gis_core.current_tenant_id());

-- Dynamic Masking View (PostgreSQL Anonymizer compatible) for general operators
CREATE OR REPLACE VIEW gis_core.v_parcel_owner_masked AS
SELECT
    v.tenant_id,
    v.parcel_pseudo_id,
    CASE
        WHEN v.shredded_at IS NOT NULL THEN '[CRYPTO-SHREDDED]'
        ELSE v.lot_number_masked
    END AS lot_number_display,
    CASE
        WHEN v.shredded_at IS NOT NULL THEN '[CRYPTO-SHREDDED]'
        ELSE v.owner_name_masked
    END AS owner_name_display,
    v.key_vault_kid,
    (v.shredded_at IS NOT NULL) AS is_shredded
FROM owner_pii.parcel_owner_vault v
WHERE v.tenant_id = gis_core.current_tenant_id();

GRANT SELECT ON gis_core.v_parcel_owner_masked TO gis_app_role;

-- Spatial k-Anonymity helper: snaps exact coordinates to ~100m block grid
CREATE OR REPLACE FUNCTION gis_core.snap_point_k_anon(
    p_geom      geometry(Point, 4326),
    p_grid_deg  DOUBLE PRECISION DEFAULT 0.001
)
RETURNS geometry(Point, 4326) LANGUAGE sql IMMUTABLE AS $$
    SELECT ST_SetSRID(ST_SnapToGrid(p_geom, p_grid_deg), 4326);
$$;

-- Crypto-shredding procedure for erasure requests / license termination
CREATE OR REPLACE FUNCTION owner_pii.crypto_shred_parcel_pii(
    p_tenant_id         TEXT,
    p_parcel_pseudo_id  TEXT,
    p_actor_id          TEXT,
    p_reason            TEXT,
    p_ledger_receipt_id TEXT
)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    UPDATE owner_pii.parcel_owner_vault
    SET aead_ciphertext_b64 = 'SHREDDED',
        lot_number_hmac = encode(digest(p_parcel_pseudo_id || ':SHREDDED', 'sha256'), 'hex'),
        shredded_at = clock_timestamp()
    WHERE tenant_id = p_tenant_id
      AND parcel_pseudo_id = p_parcel_pseudo_id;

    INSERT INTO owner_pii.pii_decryption_audit (
        audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason, ledger_receipt_id
    ) VALUES (
        'shred-' || encode(gen_random_bytes(6), 'hex'),
        p_tenant_id,
        p_parcel_pseudo_id,
        p_actor_id,
        'PRIVACY_OFFICER',
        'CRYPTO_SHRED: ' || p_reason,
        p_ledger_receipt_id
    );
    RETURN FOUND;
END;
$$;
