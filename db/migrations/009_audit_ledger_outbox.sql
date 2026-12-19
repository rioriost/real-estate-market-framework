CREATE SCHEMA gis_audit;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gis_ledger_worker_role') THEN
        CREATE ROLE gis_ledger_worker_role NOLOGIN NOBYPASSRLS;
    END IF;
END;
$$;

CREATE TABLE gis_audit.ledger_destination (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    endpoint TEXT NOT NULL UNIQUE CHECK (endpoint ~ '^https://[a-z0-9][a-z0-9-]*\.confidential-ledger\.azure\.com$'),
    service_certificate_sha256 TEXT NOT NULL CHECK (service_certificate_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TABLE gis_audit.ledger_outbox (
    outbox_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('review', 'pii_access')),
    event_id TEXT NOT NULL,
    salt BYTEA NOT NULL CHECK (octet_length(salt) = 32),
    commitment BYTEA NOT NULL CHECK (octet_length(commitment) = 32),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    ledger_endpoint TEXT REFERENCES gis_audit.ledger_destination(endpoint),
    transaction_id TEXT CHECK (transaction_id ~ '^[0-9]+\.[0-9]+$'),
    receipt JSONB,
    verified_at TIMESTAMPTZ,
    UNIQUE (tenant_id, event_type, event_id),
    CHECK ((transaction_id IS NULL) = (ledger_endpoint IS NULL)),
    CHECK ((receipt IS NULL) = (verified_at IS NULL)),
    CHECK (receipt IS NULL OR transaction_id IS NOT NULL)
);

CREATE INDEX ledger_outbox_due ON gis_audit.ledger_outbox (next_attempt_at, outbox_id) WHERE verified_at IS NULL;

-- The owner is the only enqueuer; runtime logins are subject to RLS.
ALTER TABLE gis_audit.ledger_outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_tenant_read ON gis_audit.ledger_outbox FOR SELECT TO gis_app_role
USING (tenant_id = gis_core.current_tenant_id());
CREATE POLICY audit_worker_read ON gis_audit.ledger_outbox FOR SELECT TO gis_ledger_worker_role USING (TRUE);
CREATE POLICY audit_worker_write ON gis_audit.ledger_outbox FOR UPDATE TO gis_ledger_worker_role
USING (verified_at IS NULL) WITH CHECK (TRUE);

REVOKE ALL ON SCHEMA gis_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA gis_audit TO gis_app_role, gis_ledger_worker_role;
REVOKE ALL ON gis_audit.ledger_destination FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_ledger_worker_role;
GRANT SELECT (tenant_id, event_type, event_id, transaction_id, verified_at)
ON gis_audit.ledger_outbox TO gis_app_role;
GRANT SELECT (outbox_id, commitment, next_attempt_at, ledger_endpoint, transaction_id, verified_at),
UPDATE (next_attempt_at, ledger_endpoint, transaction_id, receipt, verified_at)
ON gis_audit.ledger_outbox TO gis_ledger_worker_role;

CREATE FUNCTION gis_audit.require_ledger_destination(p_endpoint TEXT, p_service_certificate_sha256 TEXT)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    -- Keep the approved pin stable until this append or receipt transaction ends.
    PERFORM 1 FROM gis_audit.ledger_destination d
    WHERE d.endpoint = p_endpoint AND d.service_certificate_sha256 = p_service_certificate_sha256
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE insufficient_privilege USING MESSAGE = 'LEDGER_DESTINATION_NOT_APPROVED';
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION gis_audit.require_ledger_destination(TEXT, TEXT)
FROM PUBLIC, gis_app_role, gis_platform_admin_role;
GRANT EXECUTE ON FUNCTION gis_audit.require_ledger_destination(TEXT, TEXT) TO gis_ledger_worker_role;

CREATE FUNCTION gis_audit.enqueue_audit_commitment()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    event_salt BYTEA := public.gen_random_bytes(32);
    event_data JSONB := to_jsonb(NEW) - 'ledger_receipt_id';
BEGIN
    INSERT INTO gis_audit.ledger_outbox (tenant_id, event_type, event_id, salt, commitment)
    VALUES (
        NEW.tenant_id, TG_ARGV[0], event_data ->> TG_ARGV[1], event_salt,
        sha256(event_salt || convert_to(jsonb_build_array('gis-audit-v1', TG_ARGV[0], event_data)::text, 'UTF8'))
    );
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_audit.enqueue_audit_commitment() FROM PUBLIC;

CREATE TRIGGER trg_enqueue_review_commitment
AFTER INSERT ON gis_core.run_review
FOR EACH ROW EXECUTE FUNCTION gis_audit.enqueue_audit_commitment('review', 'review_id');

CREATE TRIGGER trg_enqueue_pii_commitment
AFTER INSERT ON owner_pii.pii_decryption_audit
FOR EACH ROW EXECUTE FUNCTION gis_audit.enqueue_audit_commitment('pii_access', 'audit_id');
