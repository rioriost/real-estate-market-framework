CREATE FUNCTION gis_core.valuation_evidence_rows(p_run gis_core.analysis_run)
RETURNS SETOF gis_core.comparable_evidence
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT (p_run).tenant_id, (p_run).run_id, e.sale_id, e.distance_m::NUMERIC(10, 2), e.adopted, e.reason_code,
           CASE WHEN item ? 'reason' THEN e.reason ELSE e.reason_code END, e.adjusted_unit_man_yen::NUMERIC(12, 4)
      FROM jsonb_array_elements((p_run).result_json -> 'evidence') AS source(item)
      CROSS JOIN LATERAL jsonb_to_record(item) e(
          sale_id TEXT, distance_m DOUBLE PRECISION, adopted BOOLEAN,
          reason_code TEXT, reason TEXT, adjusted_unit_man_yen DOUBLE PRECISION
      );
$$;

CREATE FUNCTION gis_core.catchment_evidence_rows(p_run gis_core.analysis_run)
RETURNS SETOF gis_core.mesh_contribution
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT (p_run).tenant_id, (p_run).run_id, c.mesh_code, c.population, c.weight_a::NUMERIC(6, 4),
           c.weight_b::NUMERIC(6, 4), c.added_pop, CASE WHEN item ? 'category' THEN c.category ELSE 'OUTSIDE' END
      FROM jsonb_array_elements((p_run).result_json -> 'cells') AS source(item)
      CROSS JOIN LATERAL jsonb_to_record(item) c(
          mesh_code TEXT, population INTEGER, weight_a DOUBLE PRECISION, weight_b DOUBLE PRECISION,
          added_pop INTEGER, category TEXT
      );
$$;

REVOKE ALL ON FUNCTION gis_core.valuation_evidence_rows(gis_core.analysis_run),
                       gis_core.catchment_evidence_rows(gis_core.analysis_run)
FROM PUBLIC, gis_app_role, gis_platform_admin_role;

DO $$
BEGIN
    -- DDL locks keep the owner-only all-tenant validation isolated until RLS is restored.
    ALTER TABLE gis_core.analysis_run NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.comparable_evidence NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.mesh_contribution NO FORCE ROW LEVEL SECURITY;

    IF EXISTS (
        WITH expected AS (
            SELECT e.* FROM gis_core.analysis_run r CROSS JOIN LATERAL gis_core.valuation_evidence_rows(r) e
            WHERE r.run_kind = 'valuation'
        )
        (SELECT * FROM expected EXCEPT ALL SELECT * FROM gis_core.comparable_evidence)
        UNION ALL
        (SELECT * FROM gis_core.comparable_evidence EXCEPT ALL SELECT * FROM expected)
    ) THEN
        RAISE EXCEPTION 'LEGACY_VALUATION_EVIDENCE_MISMATCH: reconcile comparable_evidence with the saved runs';
    END IF;

    IF EXISTS (
        WITH expected AS (
            SELECT c.* FROM gis_core.analysis_run r CROSS JOIN LATERAL gis_core.catchment_evidence_rows(r) c
            WHERE r.run_kind = 'catchment'
        )
        (SELECT * FROM expected EXCEPT ALL SELECT * FROM gis_core.mesh_contribution)
        UNION ALL
        (SELECT * FROM gis_core.mesh_contribution EXCEPT ALL SELECT * FROM expected)
    ) THEN
        RAISE EXCEPTION 'LEGACY_CATCHMENT_EVIDENCE_MISMATCH: reconcile mesh_contribution with the saved runs';
    END IF;

    ALTER TABLE gis_core.mesh_contribution FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.comparable_evidence FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.analysis_run FORCE ROW LEVEL SECURITY;
END;
$$;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON gis_core.comparable_evidence, gis_core.mesh_contribution
FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE FUNCTION gis_core.project_run_evidence()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT (NEW.result_json ? (CASE NEW.run_kind WHEN 'valuation' THEN 'evidence' ELSE 'cells' END)) THEN
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM gis_core.current_tenant_id() THEN
        RAISE insufficient_privilege USING MESSAGE = 'TENANT_CONTEXT_MISMATCH';
    END IF;

    IF NEW.run_kind = 'valuation' THEN
        INSERT INTO gis_core.comparable_evidence SELECT * FROM gis_core.valuation_evidence_rows(NEW);
    ELSE
        INSERT INTO gis_core.mesh_contribution SELECT * FROM gis_core.catchment_evidence_rows(NEW);
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION gis_core.project_run_evidence() FROM PUBLIC, gis_app_role, gis_platform_admin_role;

CREATE TRIGGER trg_project_run_evidence AFTER INSERT ON gis_core.analysis_run
FOR EACH ROW EXECUTE FUNCTION gis_core.project_run_evidence();
