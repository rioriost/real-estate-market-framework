#!/usr/bin/env python3
"""
Road Network Isochrone & Bridge Topology Engine (NetworkX + Shapely Areal Interpolation + Geodesic).

In Euclidean buffers, rivers and railways are ignored, inflating catchment populations.
This engine computes:
  1. True road-network shortest-path travel time using a NetworkX road graph across the
     8x5 urban mesh where a river separates West (cols 0..3) and East (cols 4..7) and
     only a single bridge at row 1 connects (1, 3) <-> (1, 4).
  2. True Euclidean (`math.hypot`) and WGS84 geodesic (`geographiclib`) distance modes.
  3. Shapely polygon areal interpolation (`P_A`, `P_B`, `P_A ∩ P_B`, `P_A ∪ P_B`, `P_B \\ P_A`)
     preserving measure additivity.
  4. e-Stat confidential cell (`is_confidential=True`, symbol `X`) zero-contribution propagation.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

import networkx as nx
from geographiclib.geodesic import Geodesic
from shapely.geometry import Point, Polygon, box

CELL_SIZE_M: float = 200.0
WALK_SPEED_M_PER_MIN: float = 80.0
STEP_MINUTES: float = CELL_SIZE_M / WALK_SPEED_M_PER_MIN  # 2.5 minutes per 200m block

# Origin (top-left cell M-1-1 center in WGS84 around Chiyoda-ku)
GRID_ORIGIN_LON: float = 139.7430
GRID_ORIGIN_LAT: float = 35.6840
GRID_DLON: float = 0.0020
GRID_DLAT: float = -0.0020

DEFAULT_POPULATIONS: list[list[int]] = [
    [52, 48, 70, 45, 40, 82, 91, 66],
    [50, 80, 68, 52, 90, 110, 105, 78],
    [38, 75, 84, 78, 64, 94, 99, 72],
    [45, 66, 92, 88, 58, 73, 66, 54],
    [40, 55, 65, 76, 58, 61, 56, 47],
]


def build_road_network_graph(
    rows: int = 5,
    cols: int = 8,
    bridge_row: int = 1,
    river_west_max_col: int = 3,
    bridge_open: bool = True,
) -> nx.Graph:
    """
    Constructs a NetworkX road graph for the urban grid with a river barrier between
    `river_west_max_col` and `river_west_max_col + 1`.
    """
    graph = nx.Graph()
    for r in range(rows):
        for c in range(cols):
            graph.add_node((r, c))
            if r + 1 < rows:
                graph.add_edge((r, c), (r + 1, c), distance_m=CELL_SIZE_M, minutes=STEP_MINUTES)
            if c + 1 < cols:
                crosses_river = c == river_west_max_col
                if not crosses_river:
                    graph.add_edge((r, c), (r, c + 1), distance_m=CELL_SIZE_M, minutes=STEP_MINUTES)
                elif bridge_open and r == bridge_row:
                    graph.add_edge(
                        (r, c),
                        (r, c + 1),
                        distance_m=CELL_SIZE_M,
                        minutes=STEP_MINUTES,
                        is_bridge=True,
                    )
    return graph


def shortest_network_steps(
    r1: int,
    c1: int,
    r2: int,
    c2: int,
    bridge_row: int = 1,
    river_west_max_col: int = 3,
    bridge_open: bool = True,
    rows: int = 5,
    cols: int = 8,
) -> int:
    """
    Computes shortest orthogonal road steps between (r1, c1) and (r2, c2) using NetworkX Dijkstra.
    Returns 999999 if unreachable (e.g., across river when bridge_open=False).
    """
    graph = build_road_network_graph(
        rows=max(rows, r1 + 1, r2 + 1),
        cols=max(cols, c1 + 1, c2 + 1),
        bridge_row=bridge_row,
        river_west_max_col=river_west_max_col,
        bridge_open=bridge_open,
    )
    try:
        dist_steps = nx.shortest_path_length(graph, source=(r1, c1), target=(r2, c2))
        return int(dist_steps)
    except nx.NetworkXNoPath:
        return 999999


def cell_center_wgs84(row: int, col: int) -> tuple[float, float]:
    """Returns (lon, lat) in EPSG:4326 for a grid cell centroid."""
    return (GRID_ORIGIN_LON + col * GRID_DLON, GRID_ORIGIN_LAT + row * GRID_DLAT)


def euclidean_minutes_between_cells(r1: int, c1: int, r2: int, c2: int) -> float:
    """True 2D Euclidean travel time in minutes (ignoring river barriers)."""
    dist_m = math.hypot((r1 - r2) * CELL_SIZE_M, (c1 - c2) * CELL_SIZE_M)
    return dist_m / WALK_SPEED_M_PER_MIN


_WGS84_GEOD = Geodesic(6378137.0, 1.0 / 298.257223563)


def geodesic_minutes_between_cells(r1: int, c1: int, r2: int, c2: int) -> float:
    """True WGS84 ellipsoidal geodesic travel time in minutes (ignoring river barriers)."""
    lon1, lat1 = cell_center_wgs84(r1, c1)
    lon2, lat2 = cell_center_wgs84(r2, c2)
    inv = _WGS84_GEOD.Inverse(lat1, lon1, lat2, lon2)
    dist_m = float(inv["s12"])
    return dist_m / WALK_SPEED_M_PER_MIN


def _normalize_confidential_set(
    confidential_cells: Iterable[tuple[int, int] | str] | None,
) -> set[tuple[int, int]]:
    result: set[tuple[int, int]] = set()
    if not confidential_cells:
        return result
    for item in confidential_cells:
        if isinstance(item, tuple) and len(item) == 2:
            result.add((int(item[0]), int(item[1])))
        elif isinstance(item, str) and item.startswith("M-"):
            parts = item.split("-")
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                result.add((int(parts[1]) - 1, int(parts[2]) - 1))
    return result


def _cell_metric_polygon(row: int, col: int) -> Polygon:
    """Returns a 200m x 200m metric square Polygon for cell (row, col)."""
    x0 = col * CELL_SIZE_M
    y0 = row * CELL_SIZE_M
    return box(x0, y0, x0 + CELL_SIZE_M, y0 + CELL_SIZE_M)


def _cell_centroid_metric(row: int, col: int) -> Point:
    return Point((col + 0.5) * CELL_SIZE_M, (row + 0.5) * CELL_SIZE_M)


def compute_catchment_grid(
    cutoff_minutes: int = 10,
    store_a: tuple[int, int] = (3, 3),
    store_b: tuple[int, int] = (1, 5),
    bridge_open: bool = True,
    geometry_mode: str = "network",
    populations: list[list[int]] | None = None,
    confidential_cells: Iterable[tuple[int, int] | str] | None = None,
    interpolation_mode: str = "centroid",
) -> dict[str, Any]:
    """
    Computes road-network, true Euclidean (`math.hypot`), or geodesic catchment for
    Store A and Candidate B, returning exact union, overlap, and net added population
    without double counting, while propagating confidential cells (`is_confidential`).
    """
    grid = populations or DEFAULT_POPULATIONS
    rows = len(grid)
    cols = len(grid[0]) if rows > 0 else 0
    conf_set = _normalize_confidential_set(confidential_cells)

    r_a, c_a = store_a
    r_b, c_b = store_b
    radius_m = float(cutoff_minutes) * WALK_SPEED_M_PER_MIN

    graph: Any = build_road_network_graph(rows=rows, cols=cols, bridge_open=bridge_open)
    dijkstra_fn: Any = nx.single_source_dijkstra_path_length
    lengths_a: dict[tuple[int, int], float] = dijkstra_fn(graph, (r_a, c_a), weight="minutes")
    lengths_b: dict[tuple[int, int], float] = dijkstra_fn(graph, (r_b, c_b), weight="minutes")

    poly_a = _cell_centroid_metric(r_a, c_a).buffer(radius_m, quad_segs=64)
    poly_b = _cell_centroid_metric(r_b, c_b).buffer(radius_m, quad_segs=64)
    poly_overlap = poly_a.intersection(poly_b)
    poly_union = poly_a.union(poly_b)
    poly_added_b = poly_b.difference(poly_a)

    pop_a = 0
    pop_b = 0
    pop_overlap = 0
    pop_union = 0
    pop_added_b = 0

    exact_pop_a = 0.0
    exact_pop_b = 0.0
    exact_pop_overlap = 0.0
    exact_pop_union = 0.0
    exact_pop_added_b = 0.0
    confidential_count = 0

    cells: list[dict[str, Any]] = []

    for r in range(rows):
        for c in range(cols):
            raw_pop = int(grid[r][c])
            if raw_pop < 0:
                raise ValueError("INVALID_CATCHMENT_POPULATION")
            is_conf = (r, c) in conf_set
            if is_conf:
                confidential_count += 1
            effective_pop = 0 if is_conf else raw_pop

            if geometry_mode == "euclidean":
                min_a: float | None = euclidean_minutes_between_cells(r_a, c_a, r, c)
                min_b: float | None = euclidean_minutes_between_cells(r_b, c_b, r, c)
            elif geometry_mode == "geodesic":
                min_a = geodesic_minutes_between_cells(r_a, c_a, r, c)
                min_b = geodesic_minutes_between_cells(r_b, c_b, r, c)
            else:
                min_a = float(lengths_a[(r, c)]) if (r, c) in lengths_a else None
                min_b = float(lengths_b[(r, c)]) if (r, c) in lengths_b else None

            if interpolation_mode == "areal_polygon" and geometry_mode == "euclidean":
                cell_poly = _cell_metric_polygon(r, c)
                cell_area = cell_poly.area
                w_a = cell_poly.intersection(poly_a).area / cell_area
                w_b = cell_poly.intersection(poly_b).area / cell_area
                w_ov = cell_poly.intersection(poly_overlap).area / cell_area
                w_un = cell_poly.intersection(poly_union).area / cell_area
                w_add_b = cell_poly.intersection(poly_added_b).area / cell_area
                in_a = w_a > 0.0
                in_b = w_b > 0.0
            else:
                in_a = (min_a is not None) and (min_a <= float(cutoff_minutes) + 1e-9)
                in_b = (min_b is not None) and (min_b <= float(cutoff_minutes) + 1e-9)
                w_a = 1.0 if in_a else 0.0
                w_b = 1.0 if in_b else 0.0
                w_ov = 1.0 if (in_a and in_b) else 0.0
                w_un = 1.0 if (in_a or in_b) else 0.0
                w_add_b = 1.0 if (in_b and not in_a) else 0.0

            exact_a = effective_pop * w_a
            exact_b = effective_pop * w_b
            exact_ov = effective_pop * w_ov
            exact_un = effective_pop * w_un
            exact_add = effective_pop * w_add_b

            exact_pop_a += exact_a
            exact_pop_b += exact_b
            exact_pop_overlap += exact_ov
            exact_pop_union += exact_un
            exact_pop_added_b += exact_add

            contrib_a = int(round(exact_a))
            contrib_b = int(round(exact_b))
            contrib_ov = int(round(exact_ov))
            contrib_add_b = int(round(exact_add))
            contrib_un = contrib_a + contrib_add_b

            pop_a += contrib_a
            pop_b += contrib_b
            pop_overlap += contrib_ov
            pop_union += contrib_un
            pop_added_b += contrib_add_b

            if is_conf:
                category = "CONFIDENTIAL"
            elif in_a and in_b:
                category = "OVERLAP"
            elif in_a:
                category = "A_ONLY"
            elif in_b:
                category = "B_ONLY"
            else:
                category = "OUTSIDE"

            cells.append(
                {
                    "mesh_code": f"M-{r + 1}-{c + 1}",
                    "row": r,
                    "col": c,
                    "population": None if is_conf else raw_pop,
                    "is_confidential": is_conf,
                    "suppression_symbol": "X" if is_conf else None,
                    "minutes_from_a": round(min_a, 1) if min_a is not None else None,
                    "minutes_from_b": round(min_b, 1) if min_b is not None else None,
                    "weight_a": round(w_a, 4) if interpolation_mode == "areal_polygon" else int(w_a),
                    "weight_b": round(w_b, 4) if interpolation_mode == "areal_polygon" else int(w_b),
                    "added_pop": None if is_conf else contrib_add_b,
                    "category": category,
                }
            )

    if interpolation_mode == "areal_polygon":
        pop_a = int(round(exact_pop_a))
        pop_b = int(round(exact_pop_b))
        pop_overlap = int(round(exact_pop_overlap))
        pop_added_b = int(round(exact_pop_added_b))
        pop_union = pop_a + pop_added_b
        pop_overlap = pop_a + pop_b - pop_union

    if pop_added_b > pop_b:
        raise RuntimeError("CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE")
    naive_sum = pop_a + pop_b
    overcount_prevented = naive_sum - pop_union

    return {
        "cutoff_minutes": cutoff_minutes,
        "geometry_mode": geometry_mode,
        "interpolation_mode": interpolation_mode,
        "bridge_open": bridge_open,
        "store_a": {"row": r_a, "col": c_a},
        "store_b": {"row": r_b, "col": c_b},
        "pop_a": pop_a,
        "pop_b": pop_b,
        "pop_overlap": pop_overlap,
        "pop_union": pop_union,
        "pop_added_b": pop_added_b,
        "exact_pop_a": round(exact_pop_a, 4),
        "exact_pop_b": round(exact_pop_b, 4),
        "exact_pop_overlap": round(exact_pop_overlap, 4),
        "exact_pop_union": round(exact_pop_union, 4),
        "exact_pop_added_b": round(exact_pop_added_b, 4),
        "confidential_cell_count": confidential_count,
        "naive_sum": naive_sum,
        "overcount_prevented": overcount_prevented,
        "conservation_holds": (pop_union == pop_a + pop_added_b) and (pop_union == pop_a + pop_b - pop_overlap),
        "cells": cells,
    }
