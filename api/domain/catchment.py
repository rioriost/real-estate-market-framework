#!/usr/bin/env python3
"""
Pure Domain Catchment Logic (GIS-04, GIS-12).

Wraps `routing.isochrone_engine.compute_catchment_grid` with tenant provenance,
release metadata, and confidential cell propagation.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import networkx as nx
from shapely.geometry import LineString, Point
from shapely.geometry.base import BaseGeometry
from shapely.ops import substring, unary_union

from routing.isochrone_engine import compute_catchment_grid


@dataclass(frozen=True)
class Road:
    start: str
    end: str
    minutes: float
    bidirectional: bool
    geometry: LineString


@dataclass(frozen=True)
class Mesh:
    code: str
    row: int
    col: int
    population: int | None
    geometry: BaseGeometry


def _network_coverage(site: Point, roads: list[Road], cutoff: int) -> BaseGeometry:
    if not roads:
        raise LookupError("ROAD_RELEASE_HAS_NO_ENTITLED_EDGES")
    graph: nx.DiGraph = nx.DiGraph()
    nodes: dict[str, Point] = {}
    for road in roads:
        for node, coordinate in ((road.start, road.geometry.coords[0]), (road.end, road.geometry.coords[-1])):
            point = Point(coordinate)
            if node in nodes and point.distance(nodes[node]) > 0.1:
                raise ValueError("INCONSISTENT_ROAD_TOPOLOGY")
            nodes[node] = point
        pairs = [(road.start, road.end), (road.end, road.start)] if road.bidirectional else [(road.start, road.end)]
        for start, end in pairs:
            if not graph.has_edge(start, end) or road.minutes < graph[start][end]["minutes"]:
                graph.add_edge(start, end, minutes=road.minutes)
    start = min(nodes, key=lambda node: (site.distance(nodes[node]), node))
    snap = site.distance(nodes[start])
    remaining = cutoff - snap / 80.0
    if snap > 250 or remaining < 0:
        raise ValueError("STORE_NOT_REACHABLE_FROM_ROAD_NETWORK")
    distances = nx.single_source_dijkstra_path_length(graph, start, cutoff=remaining, weight="minutes")
    pieces: list[BaseGeometry] = [nodes[start], LineString([site, nodes[start]])] if snap else [nodes[start]]
    for road in roads:
        if road.start in distances:
            fraction = min(1.0, (remaining - distances[road.start]) / road.minutes)
            pieces.append(substring(road.geometry, 0, fraction, normalized=True))
        if road.bidirectional and road.end in distances:
            fraction = min(1.0, (remaining - distances[road.end]) / road.minutes)
            pieces.append(substring(road.geometry, 1 - fraction, 1, normalized=True))
    return unary_union(pieces).buffer(50)


def compute_spatial_catchment(
    *, sites: tuple[Point, Point], roads: list[Road], meshes: list[Mesh],
    cutoff_minutes: int, geometry_mode: str, interpolation_mode: str,
) -> dict[str, Any]:
    if not meshes:
        raise LookupError("MESH_RELEASE_HAS_NO_ENTITLED_CELLS")
    if geometry_mode == "network":
        a, b = (_network_coverage(site, roads, cutoff_minutes) for site in sites)
    elif geometry_mode == "euclidean":
        a, b = (site.buffer(cutoff_minutes * 80) for site in sites)
    else:
        raise ValueError("UNSUPPORTED_GEOMETRY_MODE")
    overlap, union, added = a.intersection(b), a.union(b), b.difference(a)
    totals = [0.0] * 5
    cells = []
    suppressed = 0
    for mesh in meshes:
        if mesh.population is not None and mesh.population < 0:
            raise ValueError("INVALID_CATCHMENT_POPULATION")
        if interpolation_mode == "areal_polygon":
            area = mesh.geometry.area
            weights = [min(1.0, mesh.geometry.intersection(poly).area / area) for poly in (a, b, overlap, union, added)]
        else:
            wa, wb = (polygon.covers(mesh.geometry.centroid) for polygon in (a, b))
            weights = [float(weight) for weight in (wa, wb, wa and wb, wa or wb, wb and not wa)]
        wa, wb, _, wu, wd = weights
        if mesh.population is None:
            suppressed += int(wu > 0)
        else:
            for idx, weight in enumerate(weights):
                totals[idx] += mesh.population * weight
        category = (
            "CONFIDENTIAL" if mesh.population is None else
            ("OVERLAP" if wb > 0 else "A_ONLY") if wa > 0 else
            "B_ONLY" if wb > 0 else "OUTSIDE"
        )
        cells.append({
            "mesh_code": mesh.code, "row": mesh.row, "col": mesh.col, "population": mesh.population,
            "category": category, "is_confidential": mesh.population is None,
            "suppression_symbol": "X" if mesh.population is None else None,
            "weight_a": round(wa, 4), "weight_b": round(wb, 4),
            "added_pop": None if mesh.population is None else round(wd * mesh.population),
        })
    pa, pb, po, pu, pd = totals
    conservation = abs(pu - pa - pd) < 1e-6 and abs(pu + po - pa - pb) < 1e-6
    if not conservation:
        raise RuntimeError("CATCHMENT_POPULATION_NOT_CONSERVED")
    # Round disjoint components before recombining, so the public counts conserve population as well.
    a_only, shared, b_only = (round(value) for value in (pa - po, po, pd))
    if b_only > b_only + shared:
        raise RuntimeError("CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE")
    return {
        "pop_a": a_only + shared, "pop_b": b_only + shared, "pop_overlap": shared,
        "pop_union": a_only + shared + b_only, "pop_added_b": b_only, "conservation_holds": conservation,
        "population_scope": "known_cells_only", "confidential_cells_reached": suppressed,
        "road_access_buffer_m": 50 if geometry_mode == "network" else None, "cells": cells,
    }


def compute_catchment_result(
    tenant_id: str,
    isolation_mode: str,
    cutoff_minutes: int = 10,
    store_a: tuple[int, int] = (3, 3),
    store_b: tuple[int, int] = (1, 5),
    bridge_open: bool = True,
    geometry_mode: str = "network",
    release_id: str = "estat-2025-r2",
    created_by: str = "analyst-tanaka",
    populations: list[list[int]] | None = None,
    confidential_cells: Iterable[tuple[int, int] | str] | None = None,
    interpolation_mode: str = "centroid",
) -> dict[str, Any]:
    grid_res = compute_catchment_grid(
        cutoff_minutes=cutoff_minutes,
        store_a=store_a,
        store_b=store_b,
        bridge_open=bridge_open,
        geometry_mode=geometry_mode,
        populations=populations,
        confidential_cells=confidential_cells,
        interpolation_mode=interpolation_mode,
    )
    input_hash = hashlib.sha256(
        json.dumps(
            {
                "tenant_id": tenant_id,
                "cutoff_minutes": cutoff_minutes,
                "store_a": list(store_a),
                "store_b": list(store_b),
                "bridge_open": bridge_open,
                "geometry_mode": geometry_mode,
                "interpolation_mode": interpolation_mode,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]
    run_id = f"run-cat-{input_hash[:10]}"

    return {
        "run_id": run_id,
        "run_kind": "catchment",
        "tenant_id": tenant_id,
        "isolation_mode": isolation_mode,
        "status": "completed",
        "release_id": release_id,
        "rule_version": "catchment-valhalla-2026.1",
        "input_hash": input_hash,
        "created_by": created_by,
        **grid_res,
    }
