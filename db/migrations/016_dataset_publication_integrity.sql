CREATE FUNCTION gis_core.valid_dataset_publication(
    p_tenant TEXT, p_kind TEXT, p_current TEXT, p_previous TEXT
)
RETURNS BOOLEAN LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT p_kind IN ('road_graph', 'estat_mesh')
       AND p_current IS NOT NULL
       AND p_current IS DISTINCT FROM p_previous
       AND NOT EXISTS (
           SELECT FROM unnest(ARRAY[p_current, p_previous]) AS target(release_id)
            WHERE target.release_id IS NOT NULL AND NOT EXISTS (
                SELECT FROM gis_core.dataset_stage s JOIN gis_core.dataset_release r USING (release_id)
                 WHERE r.release_id = target.release_id AND s.tenant_id = p_tenant
                   AND r.dataset_kind = p_kind AND r.is_frozen
            )
       );
$$;

REVOKE ALL ON FUNCTION gis_core.valid_dataset_publication(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, gis_app_role;
GRANT EXECUTE ON FUNCTION gis_core.valid_dataset_publication(TEXT, TEXT, TEXT, TEXT) TO gis_platform_admin_role;

DO $$
DECLARE
    v_tenant TEXT;
    v_kind TEXT;
BEGIN
    -- Check every tenant even when the migration owner does not bypass RLS.
    ALTER TABLE gis_core.dataset_publication NO FORCE ROW LEVEL SECURITY;
    SELECT p.tenant_id, p.dataset_kind INTO v_tenant, v_kind
      FROM gis_core.dataset_publication p
     WHERE NOT gis_core.valid_dataset_publication(p.tenant_id, p.dataset_kind, p.current_release, p.previous_release)
     ORDER BY p.tenant_id, p.dataset_kind LIMIT 1;
    IF FOUND THEN
        RAISE check_violation USING MESSAGE = format('INVALID_EXISTING_DATASET_PUBLICATION: %s / %s', v_tenant, v_kind);
    END IF;
    ALTER TABLE gis_core.dataset_publication FORCE ROW LEVEL SECURITY;
END;
$$;

CREATE FUNCTION gis_core.guard_dataset_publication()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_valid_transition BOOLEAN;
BEGIN
    IF NOT gis_core.valid_dataset_publication(NEW.tenant_id, NEW.dataset_kind, NEW.current_release, NEW.previous_release) THEN
        RAISE check_violation USING MESSAGE = 'DATASET_PUBLICATION_TARGET_INVALID';
    END IF;

    IF TG_OP = 'INSERT' THEN
        v_valid_transition := NEW.previous_release IS NULL;
    ELSE
        v_valid_transition := NEW.tenant_id = OLD.tenant_id AND NEW.dataset_kind = OLD.dataset_kind
            AND CASE WHEN NEW.current_release = OLD.current_release
                THEN NEW.previous_release IS NOT DISTINCT FROM OLD.previous_release
                ELSE NEW.previous_release IS NOT DISTINCT FROM OLD.current_release
                    OR (NEW.current_release IS NOT DISTINCT FROM OLD.previous_release AND NEW.previous_release IS NULL)
            END;
    END IF;
    IF NOT v_valid_transition THEN
        RAISE check_violation USING MESSAGE = 'DATASET_PUBLICATION_TRANSITION_INVALID';
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.guard_dataset_publication() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_dataset_publication_integrity AFTER INSERT OR UPDATE ON gis_core.dataset_publication
FOR EACH ROW EXECUTE FUNCTION gis_core.guard_dataset_publication();
