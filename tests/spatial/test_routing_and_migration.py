"""
Spatial Routing, Polygon Areal Interpolation, and Oracle SDO_GEOMETRY to PostGIS Migration Tests
(`tests/spatial/test_routing_and_migration.py`, GIS-11, GIS-14).
"""

from __future__ import annotations

from api.domain.catchment import compute_catchment_result
from migration.oracle.ai_spatial_diff_clustering import classify_spatial_discrepancies
from migration.oracle.extract_sdo_to_postgis import (
    convert_sdo_records_to_postgis,
    transform_and_validate_sdo_row,
)
from routing.isochrone_engine import (
    build_road_network_graph,
    cell_center_wgs84,
    compute_catchment_grid,
    euclidean_minutes_between_cells,
    geodesic_minutes_between_cells,
    shortest_network_steps,
)


def test_networkx_routing_and_shapely_areal_interpolation() -> None:
    graph_open = build_road_network_graph(bridge_open=True)
    graph_closed = build_road_network_graph(bridge_open=False)
    assert graph_open.number_of_nodes() == 40
    assert graph_closed.number_of_nodes() == 40
    assert shortest_network_steps(3, 3, 1, 5, bridge_open=True) == 4
    assert shortest_network_steps(3, 3, 1, 5, bridge_open=False) == 999999

    lon, lat = cell_center_wgs84(2, 3)
    assert 139.7 < lon < 139.8 and 35.6 < lat < 35.7
    assert euclidean_minutes_between_cells(0, 0, 0, 2) == 5.0
    assert geodesic_minutes_between_cells(0, 0, 0, 2) > 0.0

    # Centroid mode vs Polygon areal interpolation mode vs Geodesic mode
    res_centroid = compute_catchment_grid(
        cutoff_minutes=10,
        store_a=(3, 3),
        store_b=(1, 5),
        bridge_open=True,
        geometry_mode="network",
        interpolation_mode="centroid",
        confidential_cells=["M-1-5", (4, 7)],
    )
    assert res_centroid["conservation_holds"] is True
    assert res_centroid["confidential_cell_count"] == 2
    assert res_centroid["pop_union"] + res_centroid["pop_overlap"] == res_centroid["pop_a"] + res_centroid["pop_b"]
    assert res_centroid["pop_a"] + res_centroid["pop_added_b"] == res_centroid["pop_union"]

    res_areal = compute_catchment_grid(
        cutoff_minutes=10,
        store_a=(3, 3),
        store_b=(1, 5),
        bridge_open=True,
        geometry_mode="euclidean",
        interpolation_mode="areal_polygon",
    )
    assert res_areal["conservation_holds"] is True
    assert res_areal["pop_union"] + res_areal["pop_overlap"] == res_areal["pop_a"] + res_areal["pop_b"]
    assert res_areal["pop_a"] + res_areal["pop_added_b"] == res_areal["pop_union"]

    # Geodesic mode
    res_geo = compute_catchment_grid(
        cutoff_minutes=10,
        store_a=(3, 3),
        store_b=(1, 5),
        bridge_open=False,
        geometry_mode="geodesic",
    )
    assert res_geo["conservation_holds"] is True

    # Domain catchment wrapper
    res_domain = compute_catchment_result(
        tenant_id="tenant-mitsui-stamp",
        isolation_mode="DEPLOYMENT_STAMP",
        cutoff_minutes=10,
        store_a=(3, 3),
        store_b=(1, 5),
    )
    assert res_domain["conservation_holds"] is True


def test_oracle_sdo_to_postgis_geometry_and_crs_transformation() -> None:
    # Valid polygon in JGD2011 (EPSG:6668)
    valid_row = {
        "feature_id": "ORA-LOT-001",
        "sdo_srid": 6668,
        "sdo_self_intersection": False,
        "wkt": "POLYGON((139.750000 35.680000, 139.751000 35.680000, 139.751000 35.681000, 139.750000 35.681000, 139.750000 35.680000))",
    }
    feat, q_err = transform_and_validate_sdo_row(valid_row, target_srid=4326)
    assert q_err is None and feat is not None
    assert feat["st_make_valid_applied"] is False
    assert feat["area_m2_epsg6677"] > 0

    # Self-intersecting figure-8 polygon repaired by make_valid
    bowtie_row = {
        "feature_id": "ORA-LOT-002",
        "sdo_srid": 6668,
        "sdo_self_intersection": True,
        "wkt": "POLYGON((139.760000 35.680000, 139.761000 35.681000, 139.761000 35.680000, 139.760000 35.681000, 139.760000 35.680000))",
    }
    # Unsupported SRID, parse error, empty geometry, expected area mismatch -> quarantined
    bad_srid_row = {"feature_id": "ORA-BAD-SRID", "sdo_srid": 999999, "wkt": "POINT(139.75 35.68)"}
    bad_wkt_row = {"feature_id": "ORA-BAD-WKT", "sdo_srid": 6668, "wkt": "INVALID_WKT"}
    empty_row = {"feature_id": "ORA-EMPTY", "sdo_srid": 6668, "wkt": "POLYGON EMPTY"}
    area_mismatch_row = dict(valid_row, feature_id="ORA-AREA-MISMATCH", expected_area_m2=10.0)

    summary = convert_sdo_records_to_postgis(
        [valid_row, bowtie_row, bad_srid_row, bad_wkt_row, empty_row, area_mismatch_row]
    )
    assert summary["migrated_count"] == 2
    assert summary["repaired_geometries"] == 1
    assert summary["quarantined_count"] == 4

    for row, expected in (
        ({"wkt": "POINT (139.75 35.68)"}, "MISSING_OR_INVALID_SOURCE_SRID"),
        ({"sdo_srid": 6668}, "MISSING_GEOMETRY"),
        ({"sdo_srid": 6668, "wkt": "POINT (139.75 95)"}, "COORDINATE_OUT_OF_RANGE"),
        ({"sdo_srid": 6668, "wkt": "LINESTRING (139.75 35.68, NaN 35.68, 139.76 35.69)"}, "COORDINATE_OUT_OF_RANGE"),
    ):
        converted, quarantine = transform_and_validate_sdo_row(row)
        assert converted is None and quarantine is not None
        assert quarantine["quarantine_reason"] == expected

    # Discrepancy clustering
    clusters = classify_spatial_discrepancies(
        [
            {"case_id": "C1", "distance_diff_m": 0.002, "area_ratio_diff": 1e-7, "price_diff_yen": 0, "legacy_srid": 6668},
            {"case_id": "C2", "distance_diff_m": 1.2, "area_ratio_diff": 0.002, "price_diff_yen": 0, "legacy_srid": 4612},
            {"case_id": "C3", "distance_diff_m": 0.001, "area_ratio_diff": 0.015, "price_diff_yen": 0, "legacy_srid": 6668, "had_invalid_ring": True},
            {"case_id": "C4", "distance_diff_m": 0.25, "area_ratio_diff": 0.001, "price_diff_yen": 0, "legacy_srid": 6668},
        ]
    )
    assert clusters["total_cases"] == 4
    assert clusters["passed_count"] == 1
    assert clusters["clusters"]["SRID_DATUM_SHIFT_JGD2000"] == ["C2"]
    assert clusters["clusters"]["RING_SELF_INTERSECTION_MAKEVALID"] == ["C3"]
    assert clusters["clusters"]["GEODETIC_ELLIPSOID_TOLERANCE"] == ["C4"]
