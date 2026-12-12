#!/usr/bin/env python3
"""
Road Network Isochrone & Bridge Topology Engine (Valhalla Adapter + Synthetic River/Bridge Grid).

In Euclidean buffers, rivers and railways are ignored, inflating catchment populations.
This engine computes true road-network travel time across the synthetic 8x5 urban mesh
where a river separates West (cols 0..3) and East (cols 4..7) and only a single bridge
at row 1 connects (1, 3) <-> (1, 4).
"""

from __future__ import annotations
from typing import Any, Dict, List, Tuple


DEFAULT_POPULATIONS: List[List[int]] = [
    [52, 48, 70, 45, 40, 82, 91, 66],
    [50, 80, 68, 52, 90, 110, 105, 78],
    [38, 75, 84, 78, 64, 94, 99, 72],
    [45, 66, 92, 88, 58, 73, 66, 54],
    [40, 55, 65, 76, 58, 61, 56, 47],
]


def shortest_network_steps(
    r1: int,
    c1: int,
    r2: int,
    c2: int,
    bridge_row: int = 1,
    river_west_max_col: int = 3,
    bridge_open: bool = True,
) -> int:
    """
    Returns shortest orthogonal road steps between (r1, c1) and (r2, c2).
    Each step is 200m (2.5 minutes walking at 80m/min).
    River lies between col `river_west_max_col` (3) and `river_west_max_col + 1` (4).
    """
    side1 = 0 if c1 <= river_west_max_col else 1
    side2 = 0 if c2 <= river_west_max_col else 1
    if side1 == side2:
        return abs(r1 - r2) + abs(c1 - c2)
    if not bridge_open:
        return 999999
    if side1 == 0:
        to_west_bridge = abs(r1 - bridge_row) + abs(c1 - river_west_max_col)
        from_east_bridge = abs(r2 - bridge_row) + abs(c2 - (river_west_max_col + 1))
        return to_west_bridge + 1 + from_east_bridge
    else:
        to_east_bridge = abs(r1 - bridge_row) + abs(c1 - (river_west_max_col + 1))
        from_west_bridge = abs(r2 - bridge_row) + abs(c2 - river_west_max_col)
        return to_east_bridge + 1 + from_west_bridge


def compute_catchment_grid(
    cutoff_minutes: int = 10,
    store_a: Tuple[int, int] = (3, 3),
    store_b: Tuple[int, int] = (1, 5),
    bridge_open: bool = True,
    geometry_mode: str = "network",
    populations: List[List[int]] | None = None,
) -> Dict[str, Any]:
    """
    Computes road-network (or Euclidean comparison) catchment for Store A and Candidate B,
    returning exact union, overlap, and net added population without double counting.
    """
    grid = populations or DEFAULT_POPULATIONS
    step_minutes = 2.5
    max_steps = int(round(cutoff_minutes / step_minutes))

    pop_a = 0
    pop_b = 0
    pop_overlap = 0
    pop_union = 0
    pop_added_b = 0
    cells: List[Dict[str, Any]] = []

    r_a, c_a = store_a
    r_b, c_b = store_b

    for r in range(len(grid)):
        for c in range(len(grid[r])):
            pop = int(grid[r][c])
            if geometry_mode == "euclidean":
                # Ignores the river barrier (anti-pattern comparison)
                steps_a = abs(r - r_a) + abs(c - c_a)
                steps_b = abs(r - r_b) + abs(c - c_b)
            else:
                steps_a = shortest_network_steps(r_a, c_a, r, c, bridge_open=bridge_open)
                steps_b = shortest_network_steps(r_b, c_b, r, c, bridge_open=bridge_open)

            in_a = steps_a <= max_steps
            in_b = steps_b <= max_steps

            w_a = 1 if in_a else 0
            w_b = 1 if in_b else 0
            w_ov = 1 if (in_a and in_b) else 0
            w_un = 1 if (in_a or in_b) else 0
            w_add_b = 1 if (in_b and not in_a) else 0

            contrib_a = pop * w_a
            contrib_b = pop * w_b
            contrib_ov = pop * w_ov
            contrib_un = pop * w_un
            contrib_add_b = pop * w_add_b

            pop_a += contrib_a
            pop_b += contrib_b
            pop_overlap += contrib_ov
            pop_union += contrib_un
            pop_added_b += contrib_add_b

            if in_a and in_b:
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
                    "population": pop,
                    "minutes_from_a": round(steps_a * step_minutes, 1) if steps_a < 999 else None,
                    "minutes_from_b": round(steps_b * step_minutes, 1) if steps_b < 999 else None,
                    "weight_a": w_a,
                    "weight_b": w_b,
                    "added_pop": contrib_add_b,
                    "category": category,
                }
            )

    naive_sum = pop_a + pop_b
    overcount_prevented = naive_sum - pop_union

    return {
        "cutoff_minutes": cutoff_minutes,
        "geometry_mode": geometry_mode,
        "bridge_open": bridge_open,
        "store_a": {"row": r_a, "col": c_a},
        "store_b": {"row": r_b, "col": c_b},
        "pop_a": pop_a,
        "pop_b": pop_b,
        "pop_overlap": pop_overlap,
        "pop_union": pop_union,
        "pop_added_b": pop_added_b,
        "naive_sum": naive_sum,
        "overcount_prevented": overcount_prevented,
        "conservation_holds": (pop_union == pop_a + pop_added_b) and (pop_union == pop_a + pop_b - pop_overlap),
        "cells": cells,
    }
