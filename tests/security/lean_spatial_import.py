"""Translate the spatial import disposition after CRS and geometry primitives return."""

from __future__ import annotations

import ast
import json
from textwrap import dedent

SOURCE = "migration/oracle/extract_sdo_to_postgis.py"
PROOF = "runtime_spatial_import_refines_contract"


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _expression(source: str) -> str:
    return _shape(ast.parse(source, mode="eval").body)


_ASSIGNMENTS = dedent("""
    feature_id = str(row.get("feature_id", "UNKNOWN"))
    source_srid = int(row["sdo_srid"])
    raw_wkt = row.get("wkt")
    geom = shapely_wkt.loads(raw_wkt)
    bounds = geom.bounds
    geographic = pyproj.CRS.from_epsg(source_srid).is_geographic
    flagged_self_intersection = bool(row.get("sdo_self_intersection", False))
    geom_is_valid = bool(geom.is_valid)
    needs_repair = flagged_self_intersection or (not geom_is_valid)
    validity_detail = "Valid Geometry" if geom_is_valid else explain_validity(geom)
    repaired_geom = make_valid(geom) if not geom_is_valid else geom
    to_metric = _get_transformer(source_srid, METRIC_SRID_TOKYO)
    metric_before = shapely_transform(partial(to_metric.transform, errcheck=True), geom)
    area_before_m2 = abs(float(metric_before.area))
    to_target = _get_transformer(source_srid, target_srid)
    target_geom = shapely_transform(partial(to_target.transform, errcheck=True), repaired_geom)
    target_to_metric = _get_transformer(target_srid, METRIC_SRID_TOKYO)
    metric_after = shapely_transform(partial(target_to_metric.transform, errcheck=True), target_geom)
    area_after_m2 = abs(float(metric_after.area))
    area_delta_ratio = 0.0
    area_delta_ratio = abs(area_after_m2 - area_before_m2) / area_before_m2
    expected_area_m2 = row.get("expected_area_m2")
    exp_val = float(expected_area_m2)
    exp_delta = abs(area_after_m2 - exp_val) / exp_val
""")

_ATOMS = {
    _expression(expr): lean for expr, lean in (
        ("source_srid not in ALLOWED_SOURCE_SRIDS", "(f.srid.any fun srid => !(runtimeSpatialSrids.contains srid))"),
        ("isinstance(raw_wkt, str)", "f.isText"),
        ("raw_wkt.strip()", "f.nonblank"),
        ("geom.is_empty", "f.empty"),
        ("all(math.isfinite(coord) for xy in get_coordinates(geom, include_z=geom.has_z) for coord in xy)", "f.finiteCoords"),
        ("geographic", "f.geographic"),
        ("-180 <= bounds[0] <= bounds[2] <= 180 and -90 <= bounds[1] <= bounds[3] <= 90", "f.inGeographicBounds"),
        ("repaired_geom.is_empty", "f.emptyRepaired"),
        ("math.isfinite(area_before_m2)", "f.finiteBeforeArea"),
        ("math.isfinite(area_after_m2)", "f.finiteAfterArea"),
        ("target_geom.is_valid", "f.validTarget"),
        ("area_before_m2 > 1e-6", "f.areaDenominator"),
        ("geom_is_valid", "f.validSource"),
        ("area_delta_ratio > max_area_delta_ratio", "f.areaDeltaExceeded"),
        ("expected_area_m2 is not None", "f.expectedProvided"),
        ("float(expected_area_m2) > 0", "f.expectedPositive"),
        ("exp_delta > max_area_delta_ratio", "f.expectedDeltaExceeded"),
    )
}

_TRY_STEPS = (
    ("source_srid", ("KeyError", "ValueError", "TypeError"), "f.srid.isNone"),
    ("geom", ("GEOSException", "ValueError"), "f.parseFailed"),
    ("to_metric", ("ProjError", "ValueError"), "f.transformFailed"),
)
_ASSIGNMENT_STAGES = (
    *((0, ()),) * 2, (2, ()), (3, ()), *((5, ()),) * 2, *((6, ()),) * 5,
    *((7, ()),) * 7, (8, ()), (9, ()), (9, ("f.areaDenominator",)),
    (10, ()), *((10, ("(f.expectedProvided && f.expectedPositive)",)),) * 2,
)
_ROUTE_ROWS = dedent("""
    converted: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    repaired_count = 0
    for row in sdo_rows:
        feat, q_err = transform_and_validate_sdo_row(
            row, target_srid=target_srid, max_area_delta_ratio=max_area_delta_ratio,
        )
        if q_err is not None:
            quarantined.append(q_err)
            continue
        if feat is None:
            continue
        if feat["st_make_valid_applied"]:
            repaired_count += 1
        converted.append(feat)
""")


def _condition(node: ast.expr) -> str:
    if (atom := _ATOMS.get(_shape(node))) is not None:
        return atom
    match node:
        case ast.UnaryOp(op=ast.Not(), operand=operand):
            return f"!({_condition(operand)})"
        case ast.BoolOp(op=op, values=values):
            separator = " && " if isinstance(op, ast.And) else " || "
            return "(" + separator.join(map(_condition, values)) + ")"
    raise ValueError("Unsupported spatial import validation condition")


def _reason(statement: ast.stmt) -> str:
    match statement:
        case ast.Return(value=ast.Tuple(elts=[ast.Constant(value=None), ast.Dict(keys=keys, values=values)])):
            fields = {
                k.value: v for k, v in zip(keys, values, strict=True)
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            }
            if len(fields) == len(keys) and set(fields) in (
                {"feature_id", "quarantine_reason"}, {"feature_id", "source_srid", "quarantine_reason"},
            ):
                match fields["quarantine_reason"]:
                    case ast.Constant(value=str(reason)):
                        return reason
                    case ast.JoinedStr(values=[ast.Constant(value=str(prefix)), *_]):
                        return prefix.partition(":")[0]
    raise ValueError("Spatial import rejection must return only a quarantine record")


def _quarantine_checks(statements: list[ast.stmt]) -> list[tuple[str, str]]:
    assignments: list[str] = []
    stages: list[tuple[int, tuple[str, ...]]] = []
    tries: list[tuple[str, tuple[str, ...]]] = []
    checks: list[tuple[str, str]] = []

    def reject(statement: ast.stmt, path: tuple[str, ...]) -> None:
        checks.append(("(" + " && ".join(path) + ")", _reason(statement)))

    def walk(body: list[ast.stmt], path: tuple[str, ...] = ()) -> None:
        for statement in body:
            match statement:
                case ast.Assign():
                    assignments.append(_shape(statement))
                    stages.append((len(checks), path))
                case ast.If(test=test, body=branch, orelse=[]):
                    walk(branch, (*path, _condition(test)))
                case ast.Try(
                    body=[ast.Assign(targets=[ast.Name(id=first)]), *_] as branch,
                    handlers=[ast.ExceptHandler(type=ast.Tuple(elts=types), body=[handler])],
                    orelse=[], finalbody=[],
                ) if not path and all(isinstance(t, ast.Name) for t in types):
                    signature = (first, tuple(t.id for t in types if isinstance(t, ast.Name)))
                    index = len(tries)
                    if index >= len(_TRY_STEPS) or signature != _TRY_STEPS[index][:2]:
                        raise ValueError("Unsupported spatial import exception boundary")
                    tries.append(signature)
                    if len(branch) != (7 if first == "to_metric" else 1) or not all(isinstance(s, ast.Assign) for s in branch):
                        raise ValueError("Unexpected evaluation inside the spatial import try block")
                    walk(branch)
                    reject(handler, (_TRY_STEPS[index][2],))
                case ast.Return() if path:
                    reject(statement, path)
                case _:
                    raise ValueError("Unsupported spatial import control flow")

    walk(statements)
    if (
        assignments != list(map(_shape, ast.parse(_ASSIGNMENTS).body))
        or stages != list(_ASSIGNMENT_STAGES) or len(tries) != len(_TRY_STEPS)
    ):
        raise ValueError("Spatial import no longer supplies the audited inputs to its validation rules")
    return checks


def declaration(source: str) -> str:
    module = ast.parse(source)
    srids = [
        node.value for node in module.body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ALLOWED_SOURCE_SRIDS" for t in node.targets)
    ]
    if len(srids) != 1 or not isinstance(srids[0], ast.Tuple) or not all(
        isinstance(n, ast.Constant) and type(n.value) is int and n.value > 0 for n in srids[0].elts
    ):
        raise ValueError("Expected one tuple of supported spatial import SRIDs")
    functions = [
        f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == "transform_and_validate_sdo_row"
    ]
    if len(functions) != 1 or functions[0].decorator_list:
        raise ValueError("Expected one undecorated spatial import function")
    body = functions[0].body
    if ast.get_docstring(functions[0]) is not None:
        body = body[1:]
    if not body:
        raise ValueError("Spatial import has no validation body")
    match body[-1]:
        case ast.Return(value=ast.Tuple(elts=[ast.Dict(), ast.Constant(value=None)])):
            checks = _quarantine_checks(body[:-1])
        case _:
            raise ValueError("Spatial import success must return only a converted feature")
    bulk = [f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == "convert_sdo_records_to_postgis"]
    if len(bulk) != 1 or bulk[0].decorator_list or len(bulk[0].body) != 6:
        raise ValueError("Expected one supported spatial import batch function")
    routes = ast.parse(_ROUTE_ROWS).body
    if list(map(_shape, bulk[0].body[:4])) != list(map(_shape, routes)):
        raise ValueError("Spatial import batch no longer routes the validated output")
    match bulk[0].body[-1]:
        case ast.Return(value=ast.Dict(keys=keys, values=values)):
            fields = {
                k.value: _shape(v) for k, v in zip(keys, values, strict=True)
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            }
            if len(fields) != len(keys) or any(
                fields.get(field) != _expression(expected)
                for field, expected in (("features", "converted"), ("quarantined", "quarantined"))
            ):
                raise ValueError("Spatial import batch must return separate converted and quarantined records")
        case _:
            raise ValueError("Spatial import batch must return a literal result")
    return (
        "private def runtimeSpatialSrids : List Int := ["
        + ", ".join(str(n.value) for n in srids[0].elts if isinstance(n, ast.Constant))
        + "]\nprivate def runtimeSpatialChecks (f : SpatialImportInputs) : List (Bool × String) := [\n"
        + ",\n".join(f"  ({test}, {json.dumps(reason)})" for test, reason in checks)
        + "]\n"
    )
