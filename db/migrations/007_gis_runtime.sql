CREATE TABLE gis_core.road_edge (
    release_id TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    edge_id TEXT NOT NULL,
    region_code TEXT NOT NULL,
    from_node TEXT NOT NULL,
    to_node TEXT NOT NULL,
    travel_minutes NUMERIC(10, 4) NOT NULL CHECK (travel_minutes > 0),
    bidirectional BOOLEAN NOT NULL DEFAULT TRUE,
    is_bridge BOOLEAN NOT NULL DEFAULT FALSE,
    geom geometry(LineString, 4326) NOT NULL CHECK (NOT ST_IsEmpty(geom) AND ST_NPoints(geom) >= 2),
    PRIMARY KEY (release_id, edge_id),
    CHECK (from_node <> to_node)
);

CREATE INDEX idx_road_edge_geom ON gis_core.road_edge USING GIST (geom);

ALTER TABLE gis_core.road_edge ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.road_edge FORCE ROW LEVEL SECURITY;
CREATE POLICY p_road_query ON gis_core.road_edge FOR SELECT TO gis_app_role
    USING (gis_core.has_region_entitlement(release_id, region_code));
CREATE POLICY p_road_ingest ON gis_core.road_edge TO gis_platform_admin_role
    USING (TRUE) WITH CHECK (TRUE);
GRANT SELECT ON gis_core.road_edge TO gis_app_role;
GRANT SELECT, INSERT ON gis_core.road_edge TO gis_platform_admin_role;
GRANT SELECT, INSERT ON gis_core.mesh_stat TO gis_platform_admin_role;
CREATE POLICY p_mesh_ingest ON gis_core.mesh_stat TO gis_platform_admin_role
    USING (TRUE) WITH CHECK (TRUE);

ALTER TABLE gis_core.mesh_contribution ALTER COLUMN population DROP NOT NULL;
ALTER TABLE gis_core.mesh_contribution ALTER COLUMN added_pop DROP NOT NULL;

-- A per-tenant, per-kind pointer permits serial publication and one-step rollback.
CREATE TABLE gis_core.dataset_publication (
    tenant_id TEXT NOT NULL REFERENCES gis_core.tenant_catalog(tenant_id),
    dataset_kind TEXT NOT NULL,
    current_release TEXT NOT NULL REFERENCES gis_core.dataset_release(release_id),
    previous_release TEXT REFERENCES gis_core.dataset_release(release_id),
    PRIMARY KEY (tenant_id, dataset_kind)
);

GRANT SELECT, INSERT, UPDATE ON gis_core.dataset_publication TO gis_platform_admin_role;
GRANT SELECT ON gis_core.dataset_publication TO gis_app_role;
ALTER TABLE gis_core.dataset_publication ENABLE ROW LEVEL SECURITY;
ALTER TABLE gis_core.dataset_publication FORCE ROW LEVEL SECURITY;
CREATE POLICY p_dataset_publication_query ON gis_core.dataset_publication FOR SELECT TO gis_app_role
    USING (tenant_id = gis_core.current_tenant_id());
CREATE POLICY p_dataset_publication_manage ON gis_core.dataset_publication TO gis_platform_admin_role
    USING (TRUE) WITH CHECK (TRUE);

CREATE TABLE gis_core.dataset_stage (
    release_id TEXT PRIMARY KEY REFERENCES gis_core.dataset_release(release_id),
    tenant_id TEXT NOT NULL REFERENCES gis_core.tenant_catalog(tenant_id)
);

GRANT SELECT, INSERT, UPDATE ON gis_core.dataset_stage TO gis_platform_admin_role;

CREATE FUNCTION gis_core.guard_staged_features()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gis_core AS $$
DECLARE
    v_release TEXT;
    v_frozen BOOLEAN;
BEGIN
    FOR v_release IN SELECT unnest(CASE TG_OP
        WHEN 'INSERT' THEN ARRAY[NEW.release_id]
        WHEN 'DELETE' THEN ARRAY[OLD.release_id]
        ELSE ARRAY[OLD.release_id, NEW.release_id]
    END) ORDER BY 1
    LOOP
        SELECT r.is_frozen INTO v_frozen
          FROM gis_core.dataset_release r JOIN gis_core.dataset_stage s USING (release_id)
         WHERE r.release_id = v_release FOR SHARE OF r;
        IF v_frozen THEN
            RAISE EXCEPTION 'FROZEN_RELEASE_FEATURES_IMMUTABLE: %', v_release;
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_frozen_road_features BEFORE INSERT OR UPDATE OR DELETE ON gis_core.road_edge
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_staged_features();
CREATE TRIGGER trg_frozen_mesh_features BEFORE INSERT OR UPDATE OR DELETE ON gis_core.mesh_stat
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_staged_features();

-- A row that previously recorded the same hash may still be an unreleased legacy
-- job. Insert first to make concurrent first submissions retry transparently.
CREATE OR REPLACE FUNCTION gis_core.enqueue_async_job(
    p_tenant_id TEXT, p_job_id TEXT, p_idempotency_key TEXT, p_job_kind TEXT,
    p_payload_json JSONB, p_payload_hash TEXT
)
RETURNS gis_core.async_job LANGUAGE plpgsql AS $$
DECLARE
    v_job gis_core.async_job%ROWTYPE;
BEGIN
    IF p_tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: session tenant does not match p_tenant_id.';
    END IF;
    INSERT INTO gis_core.async_job (
        tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash, status, attempt_number
    ) VALUES (
        p_tenant_id, p_job_id, p_idempotency_key, p_job_kind, p_payload_json, p_payload_hash, 'queued', 0
    ) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
    RETURNING * INTO v_job;
    IF NOT FOUND THEN
        SELECT * INTO STRICT v_job FROM gis_core.async_job
         WHERE tenant_id = p_tenant_id AND idempotency_key = p_idempotency_key;
        IF v_job.payload_json IS DISTINCT FROM p_payload_json OR v_job.job_kind IS DISTINCT FROM p_job_kind THEN
            RAISE EXCEPTION 'IDEMPOTENCY_PAYLOAD_MISMATCH: key already exists for a different request';
        END IF;
    END IF;
    RETURN v_job;
END;
$$;
