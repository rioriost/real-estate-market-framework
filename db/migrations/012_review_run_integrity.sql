DO $$
BEGIN
    -- The DDL locks both tables while FK validation must see every tenant, even for a non-BYPASSRLS owner.
    ALTER TABLE gis_core.run_review NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.analysis_run NO FORCE ROW LEVEL SECURITY;

    ALTER TABLE gis_core.run_review ADD CONSTRAINT run_review_outcome_key UNIQUE (tenant_id, run_id, decision);
    ALTER TABLE gis_core.analysis_run
        ADD COLUMN review_outcome TEXT GENERATED ALWAYS AS (
            CASE WHEN status IN ('approved', 'rejected') THEN status END
        ) STORED,
        ADD CONSTRAINT analysis_run_requires_review
            FOREIGN KEY (tenant_id, run_id, review_outcome) REFERENCES gis_core.run_review (tenant_id, run_id, decision);

    ALTER TABLE gis_core.analysis_run FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.run_review FORCE ROW LEVEL SECURITY;
END;
$$;

REVOKE UPDATE, DELETE, TRUNCATE ON gis_core.analysis_run, gis_core.run_review
FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE OR REPLACE FUNCTION gis_core.enforce_review_integrity()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_run_creator TEXT;
    v_run_status TEXT;
    v_release_id TEXT;
    v_is_frozen BOOLEAN;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'IMMUTABLE_REVIEW_VIOLATION: Review record % cannot be modified or deleted.', OLD.review_id;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH';
    END IF;

    -- In particular, a row skipped by ON CONFLICT DO NOTHING must not finalize a run.
    IF TG_WHEN = 'AFTER' THEN
        UPDATE gis_core.analysis_run
           SET status = NEW.decision
         WHERE tenant_id = NEW.tenant_id AND run_id = NEW.run_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'RUN_NOT_FOUND: %', NEW.run_id;
        END IF;
        RETURN NEW;
    END IF;

    SELECT r.created_by, r.status, r.release_id
      INTO v_run_creator, v_run_status, v_release_id
      FROM gis_core.analysis_run r
     WHERE r.tenant_id = NEW.tenant_id AND r.run_id = NEW.run_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'RUN_NOT_FOUND: analysis_run % does not exist for tenant %.', NEW.run_id, NEW.tenant_id;
    END IF;
    IF v_run_status IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'RUN_ALREADY_REVIEWED: analysis_run % is already %.', NEW.run_id, v_run_status;
    END IF;

    SELECT is_frozen INTO v_is_frozen FROM gis_core.dataset_release WHERE release_id = v_release_id;
    IF v_is_frozen IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'UNFROZEN_RELEASE_REVIEW_FORBIDDEN: dataset_release % is not frozen.', v_release_id;
    END IF;
    IF NEW.created_by <> v_run_creator THEN
        RAISE EXCEPTION 'REVIEW_CREATOR_MISMATCH: review created_by (%) does not match run created_by (%).', NEW.created_by, v_run_creator;
    END IF;
    IF NEW.reviewer_id = v_run_creator THEN
        RAISE EXCEPTION 'SOD_SELF_APPROVAL_FORBIDDEN: reviewer_id (%) cannot equal run creator (%).', NEW.reviewer_id, v_run_creator;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.enforce_review_integrity() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_finalize_reviewed_run AFTER INSERT ON gis_core.run_review
FOR EACH ROW EXECUTE FUNCTION gis_core.enforce_review_integrity();
