ALTER TABLE owner_pii.parcel_owner_vault
    ADD COLUMN shred_request_audit_id TEXT REFERENCES owner_pii.pii_decryption_audit (audit_id);

CREATE FUNCTION owner_pii.guard_parcel_erasure()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF OLD.shred_request_audit_id IS NOT NULL AND
       (NEW.tenant_id, NEW.parcel_pseudo_id, NEW.key_vault_kid, NEW.shred_request_audit_id)
       IS DISTINCT FROM (OLD.tenant_id, OLD.parcel_pseudo_id, OLD.key_vault_kid, OLD.shred_request_audit_id) THEN
        RAISE EXCEPTION 'PII_ERASURE_INTENT_IMMUTABLE';
    END IF;

    IF NEW.shred_request_audit_id IS DISTINCT FROM OLD.shred_request_audit_id AND NOT EXISTS (
        SELECT 1
        FROM owner_pii.pii_decryption_audit AS audit
        WHERE audit.audit_id = NEW.shred_request_audit_id
          AND audit.tenant_id = OLD.tenant_id
          AND audit.parcel_pseudo_id = OLD.parcel_pseudo_id
          AND audit.actor_id = gis_core.current_actor_id()
          AND audit.actor_role = 'PRIVACY_OFFICER'
          AND gis_core.current_actor_role() = 'PRIVACY_OFFICER'
          AND starts_with(audit.access_reason, 'CRYPTO_SHRED_REQUEST: ')
    ) THEN
        RAISE EXCEPTION 'PII_ERASURE_INTENT_REQUIRES_AUDIT';
    END IF;

    IF NEW.shredded_at IS DISTINCT FROM OLD.shredded_at AND
       (OLD.shredded_at IS NOT NULL OR OLD.shred_request_audit_id IS NULL
        OR gis_core.current_actor_role() <> 'PRIVACY_OFFICER'
        OR NEW.aead_ciphertext_b64 <> 'SHREDDED' OR NEW.lot_number_hmac <> 'SHREDDED'
        OR NEW.lot_number_masked <> 'SHREDDED' OR NEW.owner_name_masked <> 'SHREDDED') THEN
        RAISE EXCEPTION 'PII_ERASURE_COMPLETION_INVALID';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_parcel_erasure
BEFORE UPDATE ON owner_pii.parcel_owner_vault
FOR EACH ROW EXECUTE FUNCTION owner_pii.guard_parcel_erasure();

CREATE OR REPLACE VIEW gis_core.v_parcel_owner_masked AS
SELECT
    v.tenant_id,
    v.parcel_pseudo_id,
    CASE
        WHEN v.shredded_at IS NOT NULL THEN '[CRYPTO-SHREDDED]'
        WHEN v.shred_request_audit_id IS NOT NULL THEN '[ERASURE-PENDING]'
        ELSE v.lot_number_masked
    END AS lot_number_display,
    CASE
        WHEN v.shredded_at IS NOT NULL THEN '[CRYPTO-SHREDDED]'
        WHEN v.shred_request_audit_id IS NOT NULL THEN '[ERASURE-PENDING]'
        ELSE v.owner_name_masked
    END AS owner_name_display,
    v.key_vault_kid,
    (v.shredded_at IS NOT NULL) AS is_shredded
FROM owner_pii.parcel_owner_vault AS v
WHERE v.tenant_id = gis_core.current_tenant_id();
