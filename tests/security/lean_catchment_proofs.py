"""Closed AST extraction for catchment policy, without importing production code.

We check complete scoped bodies rather than finding isolated expressions: changes
to an earlier binding, branch, iteration, primitive invocation or result projection
must invalidate the matching Lean declaration. Geometry values and shortest-path
distances cross the model boundary; the choice and wiring of those calls do not.
"""

from __future__ import annotations

import ast
import json
from fractions import Fraction
from pathlib import Path
from textwrap import dedent

MARKER = "-- CATCHMENT_RULE_DECLARATIONS"
SPATIAL = "api/domain/catchment.py"
GRID = "routing/isochrone_engine.py"
OBLIGATION_PROOFS = {
    "catchment.added_bound": ("runtime_spatial_added_bound", "runtime_grid_added_bound"),
    "catchment.confidential_contribution": (
        "runtime_spatial_confidential_contribution",
        "runtime_grid_confidential_coordinates",
        "runtime_grid_confidential_contribution",
    ),
    "catchment.reachability": (
        "runtime_spatial_road_arcs",
        "runtime_spatial_fastest_parallel_arc",
        "runtime_spatial_snap_budget",
        "runtime_spatial_direction_and_budget",
        "runtime_grid_bridge_edges",
        "runtime_grid_time_reachability",
    ),
    "catchment.weights": ("runtime_spatial_weights", "runtime_grid_weights"),
}
PROOF_SOURCES = {
    "runtime_spatial_road_arcs": (SPATIAL,),
    "runtime_spatial_fastest_parallel_arc": (SPATIAL,),
    "runtime_spatial_snap_budget": (SPATIAL,),
    "runtime_spatial_direction_and_budget": (SPATIAL,),
    "runtime_grid_bridge_edges": (GRID,),
    "runtime_grid_time_reachability": (GRID,),
    "runtime_spatial_weights": (SPATIAL,),
    "runtime_grid_weights": (GRID,),
    "runtime_spatial_confidential_contribution": (SPATIAL,),
    "runtime_grid_confidential_coordinates": (GRID,),
    "runtime_grid_confidential_contribution": (GRID,),
    "runtime_spatial_added_bound": (SPATIAL,),
    "runtime_grid_added_bound": (GRID,),
    "runtime_grid_counts_refine_contract": (GRID,),
}

_NETWORK = """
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
"""

_SPATIAL = """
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
    a_only, shared, b_only = (round(value) for value in (pa - po, po, pd))
    if b_only > b_only + shared:
        raise RuntimeError("CATCHMENT_ADDED_POPULATION_EXCEEDS_CANDIDATE")
    return {
        "pop_a": a_only + shared, "pop_b": b_only + shared, "pop_overlap": shared,
        "pop_union": a_only + shared + b_only, "pop_added_b": b_only, "conservation_holds": conservation,
        "population_scope": "known_cells_only", "confidential_cells_reached": suppressed,
        "road_access_buffer_m": 50 if geometry_mode == "network" else None, "cells": cells,
    }
"""

_GRID_GRAPH = """
def build_road_network_graph(
    rows: int = 5, cols: int = 8, bridge_row: int = 1, river_west_max_col: int = 3,
    bridge_open: bool = True,
) -> nx.Graph:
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
                    graph.add_edge((r, c), (r, c + 1), distance_m=CELL_SIZE_M, minutes=STEP_MINUTES, is_bridge=True)
    return graph
"""

_NORMALIZE = """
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
"""

_GRID = """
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
            cells.append({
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
            })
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
        "cutoff_minutes": cutoff_minutes, "geometry_mode": geometry_mode, "interpolation_mode": interpolation_mode,
        "bridge_open": bridge_open, "store_a": {"row": r_a, "col": c_a}, "store_b": {"row": r_b, "col": c_b},
        "pop_a": pop_a, "pop_b": pop_b, "pop_overlap": pop_overlap, "pop_union": pop_union,
        "pop_added_b": pop_added_b,
        "exact_pop_a": round(exact_pop_a, 4), "exact_pop_b": round(exact_pop_b, 4),
        "exact_pop_overlap": round(exact_pop_overlap, 4), "exact_pop_union": round(exact_pop_union, 4),
        "exact_pop_added_b": round(exact_pop_added_b, 4),
        "confidential_cell_count": confidential_count, "naive_sum": naive_sum, "overcount_prevented": overcount_prevented,
        "conservation_holds": (pop_union == pop_a + pop_added_b) and (pop_union == pop_a + pop_b - pop_overlap),
        "cells": cells,
    }
"""

_SPATIAL_BINDINGS = """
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
"""

_GRID_BINDINGS = """
from __future__ import annotations
import math
from collections.abc import Iterable
from typing import Any
import networkx as nx
from geographiclib.geodesic import Geodesic
from shapely.geometry import Point, Polygon, box
CELL_SIZE_M: float = 200.0
WALK_SPEED_M_PER_MIN: float = 80.0
STEP_MINUTES: float = CELL_SIZE_M / WALK_SPEED_M_PER_MIN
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
_WGS84_GEOD = Geodesic(6378137.0, 1.0 / 298.257223563)
"""

_GEOMETRY_HELPERS = (
    """
def cell_center_wgs84(row: int, col: int) -> tuple[float, float]:
    return (GRID_ORIGIN_LON + col * GRID_DLON, GRID_ORIGIN_LAT + row * GRID_DLAT)
""",
    """
def euclidean_minutes_between_cells(r1: int, c1: int, r2: int, c2: int) -> float:
    dist_m = math.hypot((r1 - r2) * CELL_SIZE_M, (c1 - c2) * CELL_SIZE_M)
    return dist_m / WALK_SPEED_M_PER_MIN
""",
    """
def geodesic_minutes_between_cells(r1: int, c1: int, r2: int, c2: int) -> float:
    lon1, lat1 = cell_center_wgs84(r1, c1)
    lon2, lat2 = cell_center_wgs84(r2, c2)
    inv = _WGS84_GEOD.Inverse(lat1, lon1, lat2, lon2)
    dist_m = float(inv["s12"])
    return dist_m / WALK_SPEED_M_PER_MIN
""",
    """
def _cell_metric_polygon(row: int, col: int) -> Polygon:
    x0 = col * CELL_SIZE_M
    y0 = row * CELL_SIZE_M
    return box(x0, y0, x0 + CELL_SIZE_M, y0 + CELL_SIZE_M)
""",
    """
def _cell_centroid_metric(row: int, col: int) -> Point:
    return Point((col + 0.5) * CELL_SIZE_M, (row + 0.5) * CELL_SIZE_M)
""",
)


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _body(node: ast.FunctionDef | ast.ClassDef) -> list[ast.stmt]:
    match node.body:
        case [ast.Expr(value=ast.Constant(value=str())), *rest]:
            return rest
        case body:
            return body


def _checked(tree: ast.Module, path: str, spec: str) -> ast.FunctionDef:
    [expected] = ast.parse(dedent(spec)).body
    assert isinstance(expected, ast.FunctionDef)
    matches = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) and node.name == expected.name
    ]
    if len(matches) != 1 or not isinstance(fn := matches[0], ast.FunctionDef):
        raise ValueError(f"{path}: expected a single definition of {expected.name}")
    actual_body, expected_body = _body(fn), _body(expected)
    if (
        fn.decorator_list or _shape(fn.args) != _shape(expected.args)
        or getattr(fn, "type_params", ())
        or len(actual_body) != len(expected_body)
    ):
        raise ValueError(f"{path}:{fn.lineno}: unsupported {fn.name} signature or control flow")
    for actual, model in zip(actual_body, expected_body, strict=True):
        if _shape(actual) != _shape(model):
            raise ValueError(f"{path}:{actual.lineno}: unsupported catchment rule in {fn.name}: {ast.unparse(actual).splitlines()[0]}")
    return fn


def _module(tree: ast.Module, path: str, spec: str, names: set[str]) -> None:
    """Check definitions of imported geometry bindings and layout/scale helpers."""
    expected = ast.parse(dedent(spec)).body
    # The complete module envelope excludes rebinding imports, functions, fields,
    # operators and builtins around otherwise identical checked function bodies.
    statements = tree.body[1:] if ast.get_docstring(tree) is not None else tree.body
    remaining = [_shape(node) for node in statements if not isinstance(node, ast.FunctionDef)]
    functions = [node for node in statements if isinstance(node, ast.FunctionDef)]
    if (
        remaining != [_shape(node) for node in expected]
        or len(functions) != len(names)
        or {fn.name for fn in functions} != names
        or any(fn.decorator_list for fn in functions)
    ):
        raise ValueError(f"{path}: unsupported catchment module bindings")


def _expr(node: ast.expr, env: dict[str, str]) -> str:
    match node:
        case ast.Name(id=name) if name in env:
            return env[name]
        case ast.Attribute(value=ast.Name(id=obj), attr=field) if f"{obj}.{field}" in env:
            return env[f"{obj}.{field}"]
        case ast.Constant(value=value) if type(value) is bool:
            return str(value).lower()
        case ast.Constant(value=value) if type(value) is str:
            return json.dumps(value)
        case ast.Constant(value=None):
            return "none"
        case ast.Constant(value=value) if type(value) is int or (type(value) is float and value.is_integer()):
            return str(int(value))
        case ast.UnaryOp(op=ast.Not(), operand=operand):
            return f"(!{_expr(operand, env)})"
        case ast.BoolOp(op=op, values=values):
            sep = " && " if isinstance(op, ast.And) else " || "
            return f"({sep.join(_expr(value, env) for value in values)})"
        case ast.BinOp(left=l, op=op, right=r) if type(op) in {ast.Add, ast.Sub}:
            return f"({_expr(l, env)} {'+' if isinstance(op, ast.Add) else '-'} {_expr(r, env)})"
        case ast.Compare(left=l, ops=[op], comparators=[r]) if type(op) in {ast.Lt, ast.Gt, ast.LtE, ast.Eq}:
            operators = {ast.Lt: "<", ast.Gt: ">", ast.LtE: "≤", ast.Eq: "="}
            return f"(decide ({_expr(l, env)} {operators[type(op)]} {_expr(r, env)}))"
        case ast.IfExp(test=t, body=b, orelse=o):
            return f"(if {_expr(t, env)} then {_expr(b, env)} else {_expr(o, env)})"
        case ast.List(elts=elts) | ast.Tuple(elts=elts):
            fragments = ", ".join(_expr(e, env) for e in elts)
            return f"[{fragments}]" if isinstance(node, ast.List) else f"({fragments})"
    raise ValueError(f"Unsupported Lean catchment expression: {ast.unparse(node)}")


def _assignment(fn: ast.FunctionDef, name: str, *, count: int = 1) -> ast.expr:
    matches = sorted((
        n for n in ast.walk(fn)
        if isinstance(n, ast.Assign) and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name
    ), key=lambda node: node.lineno)
    if len(matches) != count:
        raise ValueError(f"{fn.name}: expected {count} assignments to {name}")
    return matches[-1].value


def _loc(path: str, fn: ast.FunctionDef) -> str:
    return f"-- {path}:{fn.lineno}-{fn.end_lineno}\n"


def _network_declarations(fn: ast.FunctionDef) -> str:
    pairs = _expr(_assignment(fn, "pairs"), {
        "road.start": "start", "road.end": "finish", "road.bidirectional": "bidirectional",
    })
    remaining = _assignment(fn, "remaining")
    assert isinstance(remaining, ast.BinOp) and isinstance(remaining.right, ast.BinOp)
    rate = _expr(remaining.right.right, {})
    guard = _body(fn)[7]
    assert isinstance(guard, ast.If)
    max_snap = _expr(guard.test.values[0].comparators[0], {})
    boundary = _body(fn)[-1]
    assert isinstance(boundary, ast.Return) and isinstance(boundary.value, ast.Call)
    access = _expr(boundary.value.args[0], {})
    return _loc(SPATIAL, fn) + f"""private def runtimeRoadPairs (start finish : String) (bidirectional : Bool) :
    List (String × String) := {pairs}
private def runtimeArcUpdate (old : Option Int) (minutes : Int) : Option Int :=
  match old with
  | none => some minutes
  | some prior => if minutes < prior then some minutes else some prior
private def runtimeRemaining (cutoff snap units : Int) : Int :=
  cutoff * ({rate} * units) - snap
private def runtimeSnapAccepted (cutoff snap units : Int) : Bool :=
  !(decide (snap > {max_snap} * units) || decide (runtimeRemaining cutoff snap units < 0))
private def runtimeSegmentNumerator (remaining startTime travel : Int) : Int :=
  min travel (remaining - startTime)
private def runtimeForward (remaining travel : Int) (startTime : Option Int) : Option (Int × Int) :=
  startTime.map (fun t => (0, runtimeSegmentNumerator remaining t travel))
private def runtimeReverse (remaining travel : Int) (bidirectional : Bool) (endTime : Option Int) :
    Option (Int × Int) :=
  if bidirectional then endTime.map (fun t => (travel - runtimeSegmentNumerator remaining t travel, travel))
  else none
private def runtimeAccessBuffer : Nat := {access}
"""


def _spatial_declarations(fn: ast.FunctionDef) -> str:
    loop = next(node for node in fn.body if isinstance(node, ast.For))
    population_guard, branch = loop.body[:2]
    assert isinstance(population_guard, ast.If) and isinstance(population_guard.test, ast.BoolOp)
    negative = _expr(population_guard.test.values[1], {"mesh.population": "pop"})
    assert isinstance(branch, ast.If)
    [_, assignment] = branch.orelse
    assert isinstance(assignment, ast.Assign) and isinstance(assignment.value, ast.ListComp)
    weights = assignment.value.generators[0].iter
    assert isinstance(weights, ast.Tuple)
    terms = [_expr(term, {"wa": "a", "wb": "b"}) for term in weights.elts]
    fields = ", ".join(f"bit {term}" for term in terms)
    output = fn.body[-1]
    assert isinstance(output, ast.Return) and isinstance(output.value, ast.Dict)
    public = dict(zip((key.value for key in output.value.keys), output.value.values, strict=True))
    keys = ("pop_a", "pop_b", "pop_overlap", "pop_union", "pop_added_b")
    totals = ", ".join(_expr(public[key], {"a_only": "aOnly", "shared": "shared", "b_only": "bOnly"}) for key in keys)
    result_guard = fn.body[-2]
    assert isinstance(result_guard, ast.If)
    bad_result = _expr(result_guard.test, {"shared": "shared", "b_only": "bOnly"})
    mode = _expr(branch.test.comparators[0], {})
    return _loc(SPATIAL, fn) + f"""private def runtimeSpatialBits (a b : Bool) : Five Int := ⟨{fields}⟩
private def runtimeSpatialWeights (mode : String) (a b : Bool) (areas : Five Nat) (area : Nat) :
    Five (Nat × Nat) :=
  if mode = {mode} then areas.map (fun n => (min area n, area))
  else (runtimeSpatialBits a b).map (fun n => (n.toNat, 1))
private def runtimeSpatialStep (n : Numeric) (population : Option Int) (weights totals : Five Int) : Five Int :=
  match population with
  | none => totals
  | some pop => totals.zip n.add (weights.map (fun w => n.mul (n.promote pop) w))
private def runtimeSpatialProjection (n : Numeric) (pop : Option Int) (weights : Five Int) : Projection :=
  ⟨pop, pop.isNone, if pop.isNone then some "X" else none,
    if pop.isNone then "CONFIDENTIAL" else
      if weights.a > 0 then (if weights.b > 0 then "OVERLAP" else "A_ONLY")
      else if weights.b > 0 then "B_ONLY" else "OUTSIDE",
    pop.map (fun p => n.round (n.mul weights.added (n.promote p)))⟩
private def runtimeSpatialSuppressionDelta (pop : Option Int) (unionWeight : Int) : Nat :=
  if pop.isNone && decide (unionWeight > 0) then 1 else 0
private def runtimeSpatialTotals (n : Numeric) (rows : List (Option Int × Five Int)) : Five Int :=
  rows.foldl (fun totals (pop, weights) => runtimeSpatialStep n pop weights totals) Five.zero
private def runtimeSpatialPopulationRejected : Option Int → Bool
  | none => false
  | some pop => {negative}
private def runtimeSpatialResultRejected (shared bOnly : Int) : Bool := {bad_result}
private def runtimeSpatialCounts (aOnly shared bOnly : Int) : Five Int := ⟨{totals}⟩
private def runtimeSpatialPublic (n : Numeric) (totals : Five Int) : Five Int :=
  let aOnly := n.round (n.sub totals.a totals.overlap)
  let shared := n.round totals.overlap
  let bOnly := n.round totals.added
  runtimeSpatialCounts aOnly shared bOnly
private def runtimeSpatialRelease (n : Numeric) (rows : List (Option Int × Five Int))
    (conservation : Bool) : Option (Five Int) :=
  if rows.any (fun row => runtimeSpatialPopulationRejected row.1) || !conservation then none
  else
    let totals := runtimeSpatialTotals n rows
    if runtimeSpatialResultRejected (n.round totals.overlap) (n.round totals.added) then none
    else some (runtimeSpatialPublic n totals)
"""


def _grid_declarations(graph: ast.FunctionDef, normalize: ast.FunctionDef, fn: ast.FunctionDef) -> str:
    cols = next(node for node in ast.walk(graph) if isinstance(node, ast.If) and ast.unparse(node.test) == "c + 1 < cols")
    allow = cols.body[1]
    assert isinstance(allow, ast.If) and isinstance(allow.orelse[0], ast.If)
    env = {"c": "col", "cols": "cols", "r": "row", "bridge_row": "bridgeRow", "bridge_open": "bridgeOpen"}
    col_guard = _expr(cols.test, env)
    cross = _expr(cols.body[0].value, env | {"river_west_max_col": "river"})
    bridge = _expr(allow.orelse[0].test, env)
    bits = [_expr(_assignment(fn, name, count=2), {"in_a": "a", "in_b": "b"}) for name in
            ("w_a", "w_b", "w_ov", "w_un", "w_add_b")]
    effective = _expr(_assignment(fn, "effective_pop"), {"is_conf": "conf", "raw_pop": "pop"})
    reach = _assignment(fn, "in_a", count=2)
    assert isinstance(reach, ast.BoolOp) and isinstance(reach.values[1], ast.Compare)
    threshold = reach.values[1].comparators[0]
    assert isinstance(threshold, ast.BinOp) and isinstance(threshold.right, ast.Constant)
    epsilon = Fraction(str(threshold.right.value))
    row_loop = next(node for node in fn.body if isinstance(node, ast.For))
    cells = row_loop.body[0]
    assert isinstance(cells, ast.For) and isinstance(cells.body[1], ast.If)
    negative = _expr(cells.body[1].test, {"raw_pop": "pop"})
    result_guard = fn.body[-4]
    assert isinstance(result_guard, ast.If)
    bad_result = _expr(result_guard.test, {"pop_added_b": "counts.added", "pop_b": "counts.b"})
    return _loc(GRID, graph) + f"""private def runtimeGridHorizontal
    (row col cols bridgeRow river : Int) (bridgeOpen : Bool) : Option Bool :=
  if {col_guard} then
    let crosses := {cross}
    if !crosses then some false else if {bridge} then some true else none
  else none
private def runtimeGridVertical (row rows : Int) : Bool := decide (row + 1 < rows)
""" + _loc(GRID, normalize) + """private def runtimeGridCoordinate : GridCode → Option (Int × Int)
  | .tuple r c => some (r, c)
  | .decimalMeshCode r c => some (r - 1, c - 1)
  | .ignored => none
private def runtimeGridConfidential (codes : List GridCode) (cell : Int × Int) : Bool :=
  (codes.filterMap runtimeGridCoordinate).contains cell
""" + _loc(GRID, fn) + f"""private def runtimeGridMinutes (geometry : String) (euclidean geodesic : Int)
    (network : Option Int) : Option Int :=
  if geometry = "euclidean" then some euclidean
  else if geometry = "geodesic" then some geodesic else network
private def runtimeGridReached (minutes : Option Int) (threshold : Int) : Bool :=
  match minutes with
  | none => false
  | some time => decide (time ≤ threshold)
private def runtimeGridThreshold (add : Int → Int → Int) (promote : Int → Int)
    (decimal : Nat → Nat → Int) (cutoff : Int) : Int :=
  add (promote cutoff) (decimal {epsilon.numerator} {epsilon.denominator})
private def runtimeGridBits (a b : Bool) : Five Int := ⟨{", ".join(bits)}⟩
private def runtimeGridWeights (mode geometry : String) (a b : Bool) (areas : Five Nat) (area : Nat) :
    Five (Nat × Nat) × (Bool × Bool) :=
  if mode = "areal_polygon" ∧ geometry = "euclidean" then
    (areas.map (fun n => (n, area)), (decide (0 < areas.a), decide (0 < areas.b)))
  else ((runtimeGridBits a b).map (fun n => (n.toNat, 1)), (a, b))
private def runtimeGridExact (n : Numeric) (conf : Bool) (pop : Int) (weights : Five Int) : Five Int :=
  let effective := {effective}
  weights.map (fun w => n.mul (n.promote effective) w)
private def runtimeGridRounded (n : Numeric) (exactCounts : Five Int) : Five Int :=
  let counts := exactCounts.map n.round
  {{ counts with union := counts.a + counts.added }}
private def runtimeGridStep (n : Numeric) (row : GridRow) (totals : Five Int × Five Int) :
    Five Int × Five Int :=
  let exactCounts := runtimeGridExact n row.conf row.pop row.weights
  (totals.1.zip n.add exactCounts, totals.2.zip (· + ·) (runtimeGridRounded n exactCounts))
private def runtimeGridTotals (n : Numeric) (rows : List GridRow) : Five Int × Five Int :=
  rows.foldl (fun totals row => runtimeGridStep n row totals) (Five.zero, Five.zero)
private def runtimeGridPublic (n : Numeric) (mode : String) (totals : Five Int × Five Int) : Five Int :=
  if mode = "areal_polygon" then
    let counts := totals.1.map n.round
    let combined := counts.a + counts.added
    {{ counts with union := combined, overlap := counts.a + counts.b - combined }}
  else totals.2
private def runtimeGridPopulationRejected (pop : Int) : Bool := {negative}
private def runtimeGridResultRejected (counts : Five Int) : Bool := {bad_result}
private def runtimeGridRelease (n : Numeric) (mode : String) (rows : List GridRow) : Option (Five Int) :=
  if rows.any (fun row => runtimeGridPopulationRejected row.pop) then none
  else
    let counts := runtimeGridPublic n mode (runtimeGridTotals n rows)
    if runtimeGridResultRejected counts then none else some counts
private def runtimeGridProjection (n : Numeric) (conf a b : Bool) (pop : Int) (weights : Five Int) : Projection :=
  ⟨if conf then none else some pop, conf, if conf then some "X" else none,
    if conf then "CONFIDENTIAL" else
      if a && b then "OVERLAP" else if a then "A_ONLY" else if b then "B_ONLY" else "OUTSIDE",
    if conf then none else some (n.round (runtimeGridExact n conf pop weights).added)⟩
private def runtimeGridSuppressionDelta (conf : Bool) : Nat := if conf then 1 else 0
"""


def render(root: Path) -> str:
    """Render checked Python declarations into the Lean verifier template."""
    spatial, grid = (ast.parse((root / path).read_text(encoding="utf-8"), filename=path) for path in (SPATIAL, GRID))
    network = _checked(spatial, SPATIAL, _NETWORK)
    weights = _checked(spatial, SPATIAL, _SPATIAL)
    graph = _checked(grid, GRID, _GRID_GRAPH)
    normalize = _checked(grid, GRID, _NORMALIZE)
    catchment = _checked(grid, GRID, _GRID)
    geometric = [_checked(grid, GRID, spec) for spec in _GEOMETRY_HELPERS]
    _module(spatial, SPATIAL, _SPATIAL_BINDINGS, {network.name, weights.name, "compute_catchment_result"})
    _module(grid, GRID, _GRID_BINDINGS,
            {graph.name, normalize.name, catchment.name, "shortest_network_steps", *(fn.name for fn in geometric)})
    template = (root / "formal/VerifyCatchmentRules.lean").read_text(encoding="utf-8")
    if template.count(MARKER) != 1:
        raise ValueError("Expected one catchment declarations marker")
    return template.replace(MARKER, _network_declarations(network)
                            + _spatial_declarations(weights) + _grid_declarations(graph, normalize, catchment))
