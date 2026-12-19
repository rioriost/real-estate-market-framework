DO $$
BEGIN
    -- Validate existing features across all regions even for a non-BYPASSRLS migration owner.
    ALTER TABLE gis_core.mesh_stat NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.road_edge NO FORCE ROW LEVEL SECURITY;

    ALTER TABLE gis_core.dataset_release ADD CONSTRAINT dataset_release_id_kind_key UNIQUE (release_id, dataset_kind);

    ALTER TABLE gis_core.mesh_stat
        ADD COLUMN dataset_kind TEXT NOT NULL DEFAULT 'estat_mesh',
        ADD CONSTRAINT mesh_stat_dataset_kind_check CHECK (dataset_kind = 'estat_mesh'),
        ADD CONSTRAINT mesh_stat_release_kind_fkey
            FOREIGN KEY (release_id, dataset_kind) REFERENCES gis_core.dataset_release (release_id, dataset_kind),
        DROP CONSTRAINT mesh_stat_release_id_fkey;

    ALTER TABLE gis_core.road_edge
        ADD COLUMN dataset_kind TEXT NOT NULL DEFAULT 'road_graph',
        ADD CONSTRAINT road_edge_dataset_kind_check CHECK (dataset_kind = 'road_graph'),
        ADD CONSTRAINT road_edge_release_kind_fkey
            FOREIGN KEY (release_id, dataset_kind) REFERENCES gis_core.dataset_release (release_id, dataset_kind),
        DROP CONSTRAINT road_edge_release_id_fkey;

    ALTER TABLE gis_core.mesh_stat FORCE ROW LEVEL SECURITY;
    ALTER TABLE gis_core.road_edge FORCE ROW LEVEL SECURITY;
END;
$$;
