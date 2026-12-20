"""Translate the checked valuation dataflow, not arbitrary Python or PostgreSQL.

Inputs are plain records and successfully coerced scalars. Date decoding, binary64
operations/comparisons/rounding, built-in sorting, and DB execution are trusted.
The source checks fix the use, arguments, and order of those primitives.
"""

from __future__ import annotations

import ast
import json
import re
from copy import deepcopy
from pathlib import Path
from textwrap import dedent

VALUATION_SOURCE = "api/domain/valuation.py"
POSTGIS_SOURCE = "api/repositories/postgis_repo.py"
SQL_SOURCE = "db/migrations/005_quality_hardening.sql"
VERIFIER = "formal/VerifyValuationRules.lean"
MARKER = "-- VALUATION_RUNTIME_DECLARATIONS"
PROOF_SOURCES = {
    "runtime_valuation_bitemporal_refines_contract": (VALUATION_SOURCE,),
    "runtime_valuation_candidate_refines_mapped_predicates": (VALUATION_SOURCE,),
    "runtime_postgis_candidate_gate_refines_contract": (POSTGIS_SOURCE,),
    "runtime_postgis_raw_radius_refines_contract": (VALUATION_SOURCE, POSTGIS_SOURCE, SQL_SOURCE),
    "runtime_valuation_price_refines_contract": (VALUATION_SOURCE,),
    "runtime_narrative_price_immutability": (VALUATION_SOURCE,),
}


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _nodes(text: str) -> list[ast.stmt]:
    return ast.parse(dedent(text)).body


def _expr(text: str) -> ast.expr:
    return ast.parse(text, mode="eval").body


def _require(actual: list[ast.stmt], expected: str, label: str, *, sql: bool = False) -> None:
    def shape(node: ast.AST) -> str:
        if sql:
            node = deepcopy(node)
            for part in ast.walk(node):
                if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value.lstrip().startswith("SELECT "):
                    part.value = " ".join(part.value.split())
        return _shape(node)

    if [shape(node) for node in actual] != [shape(node) for node in _nodes(expected)]:
        raise ValueError(f"Unsupported valuation {label}")


def _function(nodes: list[ast.stmt], name: str, *, static: bool = False) -> ast.FunctionDef:
    matches = [node for node in nodes if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
               and node.name == name]
    expected = [_shape(_expr("staticmethod"))] if static else []
    if (len(matches) != 1 or not isinstance(node := matches[0], ast.FunctionDef)
            or [_shape(part) for part in node.decorator_list] != expected):
        raise ValueError(f"Unsupported valuation function {name}")
    return node


def _body(node: ast.FunctionDef) -> list[ast.stmt]:
    return node.body[1:] if ast.get_docstring(node) is not None else node.body


def _parameters(node: ast.FunctionDef, expected: str) -> None:
    args = node.args
    names = [part.arg for part in [*args.args, *args.kwonlyargs]]
    if args.posonlyargs or args.vararg or args.kwarg or names != expected.split():
        raise ValueError(f"Unsupported valuation parameters: {node.name}")


def _value(node: ast.stmt, name: str) -> ast.expr:
    match node:
        case ast.Assign(targets=[ast.Name(id=target)], value=value) if target == name:
            return value
    raise ValueError(f"Expected valuation assignment to {name}")


def _fields(node: ast.expr, label: str) -> dict[str, ast.expr]:
    if isinstance(node, ast.Dict):
        fields: dict[str, ast.expr] = {}
        for key, value in zip(node.keys, node.values, strict=True):
            if not isinstance(key, ast.Constant) or not isinstance(key.value, str) or key.value in fields:
                break
            fields[key.value] = value
        else:
            return fields
    raise ValueError(f"Expected unique literal fields in valuation {label}")


def _read_only(node: ast.AST) -> bool:
    # Calls here can read scalar/record data or format prose, not write to the result.
    if isinstance(node, ast.Call):
        match node.func:
            case ast.Name(id="int" | "float" | "str" | "len"):
                pass
            case ast.Attribute(value=ast.Name(id="tx_start_dt" | "tx_end_dt" | "pub_dt"), attr="isoformat"):
                if node.args or node.keywords:
                    return False
            case ast.Attribute(value=ast.Constant(value=str()), attr="join"):
                pass
            case ast.Attribute(value=receiver, attr="get"):
                if not isinstance(receiver, ast.Name | ast.Call):
                    return False
            case _:
                return False
        return not node.keywords and all(_read_only(part) for part in ast.iter_child_nodes(node))
    if isinstance(node, ast.comprehension):
        return (not node.is_async and isinstance(node.target, ast.Name) and node.target.id == "e"
                and _read_only(node.iter) and all(_read_only(part) for part in node.ifs))
    if not isinstance(node, (
        ast.Name | ast.Load | ast.Attribute | ast.Constant | ast.Subscript | ast.Dict | ast.List | ast.Tuple
        | ast.BoolOp | ast.Or | ast.ListComp | ast.JoinedStr | ast.FormattedValue | ast.IfExp | ast.Compare | ast.Gt
    )):
        return False
    return all(_read_only(part) for part in ast.iter_child_nodes(node))


_NUMBER_PORTS = {
    _shape(_expr(source)): (source, lean) for source, lean in (
        ("base_unit", "sale.base"),
        ("adjustment_factor", "sale.factor"),
        ("area_m2", "area"),
        ("median_unit_man", "median"),
        ("total_man_yen", "total"),
        ("min_man_yen", "low"),
        ("max_man_yen", "high"),
        ("0.0", "(p.literal 0)"),
        ("2.0", "(p.literal 2)"),
        ("10000", "(p.literal 10000)"),
    )
}


_INDEX_EXPRESSIONS = {
    _shape(_expr(source)): lean for source, lean in (
        ("n", "n"), ("n // 2", "(n / 2)"), ("n // 2 - 1", "(n / 2 - 1)"), ("n % 2", "(n % 2)"),
    )
}


def _index(node: ast.expr) -> str:
    # Do not silently translate arbitrary Python subtraction to saturating Nat
    # subtraction: negative indices in Python would address from the end.
    if isinstance(node, ast.Constant) and type(node.value) is int and node.value >= 0:
        return str(node.value)
    if index := _INDEX_EXPRESSIONS.get(_shape(node)):
        return index
    raise ValueError("Unsupported valuation list index")


def _number(node: ast.expr, *, inputs: tuple[str, ...] = (), indexed: bool = False) -> str:
    port = _NUMBER_PORTS.get(_shape(node))
    if port and port[0] in ("0.0", "2.0", "10000", *inputs):
        return port[1]

    def emit(value: ast.expr) -> str:
        return _number(value, inputs=inputs, indexed=indexed)

    match node:
        case ast.BinOp(left=left, op=op, right=right) if isinstance(op, ast.Mult | ast.Add | ast.Div):
            operator = {ast.Mult: "mul", ast.Add: "add", ast.Div: "div"}[type(op)]
            return f"(p.{operator} {emit(left)} {emit(right)})"
        case ast.Call(func=ast.Name(id="round"), args=[value, ast.Constant(value=int(digits))], keywords=[]) \
                if type(digits) is int and digits >= 0:
            return f"(p.roundDigits {emit(value)} {digits})"
        case ast.Subscript(value=ast.Name(id="sorted_units"), slice=ast.UnaryOp(op=ast.USub(),
                                                                             operand=ast.Constant(value=value))) \
                if indexed and type(value) is int and value == 1:
            return "(ordered.getLastD (p.literal 0))"
        case ast.Subscript(value=ast.Name(id="sorted_units"), slice=index) if indexed:
            index_text = _index(index)
            if index_text in {"0", "1", "(n / 2)", "(n / 2 - 1)"}:
                return f"(ordered[{index_text}]?.getD (p.literal 0))"
    raise ValueError("Unsupported valuation arithmetic")


def _yen(node: ast.expr) -> str:
    match node:
        case ast.Call(func=ast.Name(id="int"), args=[
            ast.Call(func=ast.Name(id="round"), args=[value], keywords=[])
        ], keywords=[]):
            return f"(p.roundWhole {_number(value, inputs=_PRICE_NAMES)})"
    raise ValueError("Unsupported whole-yen conversion in valuation result")


_GUARDS = {
    _shape(_expr(source)): lean for source, lean in (
        ("outside_radius", "runtimeOutsideRadius p req sale"),
        ('s["zone_category"] != zone_category', "sale.zone ≠ req.zone"),
        ('s["land_type"] != land_type', "sale.land ≠ req.land"),
        ("tx_start_dt <= as_of_dt < tx_end_dt", "sale.startDay ≤ req.asOf ∧ req.asOf < sale.endDay"),
        ("tx_end_dt > as_of_dt", "sale.endDay > req.asOf"),
        ("pub_dt > known_at_dt", "sale.publishedDay > req.knownAt"),
        ('precision != "verified_point"', 'sale.precision ≠ "verified_point"'),
        ("adj_unit <= 0", "p.le adjusted (p.literal 0)"),
    )
}


def _comparable(branch: ast.If) -> str:
    pending = dict(_GUARDS)
    lines: list[str] = []
    while True:
        guard = pending.pop(_shape(branch.test), None)
        if guard is None:
            raise ValueError("Unsupported or duplicate valuation candidate guard")
        if len(branch.body) != 3 or not _read_only(_value(branch.body[2], "reason")):
            raise ValueError("Unsupported valuation candidate exclusion body")
        _require(branch.body[:1], "adopted = False", "candidate exclusion")
        code = _value(branch.body[1], "reason_code")
        if not isinstance(code, ast.Constant) or not isinstance(code.value, str):
            raise ValueError("Nonliteral reason code in valuation candidate exclusion")
        lines.append(f"  if {guard} then (false, {json.dumps(code.value, ensure_ascii=False)}) else")
        if len(branch.orelse) == 1 and isinstance(branch.orelse[0], ast.If):
            branch = branch.orelse[0]
        else:
            break
    if pending or len(branch.orelse) != 5 or not _read_only(_value(branch.orelse[2], "reason")):
        raise ValueError("Incomplete valuation candidate decision")
    _require(branch.orelse[:2], 'adopted = True\nreason_code = "ADOPTED"', "candidate adoption")
    _require(branch.orelse[3:], 'adopted_units.append(adj_unit)\nadopted_ids.append(str(s["sale_id"]))',
             "adopted unit and ID append")
    return "\n".join([
        "private def runtimeComparable (p : PricePrimitives α) (req : Request α)",
        "    (sale : Sale α) (adjusted : α) : Bool × String :=",
        *lines, '  (true, "ADOPTED")',
    ])


def _loop(loop: ast.stmt) -> str:
    if not isinstance(loop, ast.For) or loop.orelse or len(loop.body) != 14:
        raise ValueError("Unsupported valuation sales loop")
    if not isinstance(loop.target, ast.Name) or loop.target.id != "s" \
            or _shape(loop.iter) != _shape(_expr("sales_records")):
        raise ValueError("Unsupported valuation sales loop inputs")
    _require(loop.body[:3], '''
        dist = float(s["distance_m"])
        base_unit = float(s["base_unit_man_yen"])
        adjustment_factor = float(s["time_adj_factor"])
    ''', "distance and numeric bindings")
    adjusted = _number(_value(loop.body[3], "adj_unit"), inputs=("base_unit", "adjustment_factor"))
    _require(loop.body[4:6], '''
        if not all(math.isfinite(value) for value in (dist, base_unit, adjustment_factor, adj_unit)):
            raise ValueError("INVALID_COMPARABLE_NUMERIC_VALUES")
        outside_radius = s.get("outside_radius", dist > radius_m)
    ''', "finite-input guard and radius-source binding")
    _require(loop.body[6:10], '''
        tx_start_dt = parse_iso_date(s.get("tx_start_date") or s["tx_end_date"])
        tx_end_dt = parse_iso_date(s["tx_end_date"])
        pub_dt = parse_iso_date(s["published_at"])
        precision = str(s.get("precision_level", "verified_point"))
    ''', "candidate date and precision binding")
    if not isinstance(branch := loop.body[10], ast.If):
        raise ValueError("Missing valuation candidate decision")
    decision = _comparable(branch)
    for statement, name in zip(loop.body[11:13], ("lot_masked", "owner_masked"), strict=True):
        if not _read_only(_value(statement, name)):
            raise ValueError("Unsupported masking read in valuation evidence")
    match loop.body[13]:
        case ast.Expr(value=ast.Call(func=ast.Attribute(value=ast.Name(id="evidences"), attr="append"),
                                     args=[payload], keywords=[])):
            evidence = _fields(payload, "evidence")
        case _:
            raise ValueError("Missing valuation evidence append")
    for key, expression in {
        "sale_id": 'str(s["sale_id"])', "distance_m": "dist", "zone_category": 'str(s["zone_category"])',
        "land_type": 'str(s["land_type"])', "tx_end_date": "tx_end_dt.isoformat()",
        "published_at": "pub_dt.isoformat()", "adjusted_unit_man_yen": "adj_unit",
        "base_unit_man_yen": "base_unit", "time_adj_factor": "adjustment_factor",
        "adopted": "adopted", "reason_code": "reason_code",
    }.items():
        if key not in evidence or _shape(evidence[key]) != _shape(_expr(expression)):
            raise ValueError(f"Unsupported valuation evidence binding: {key}")
    if not all(_read_only(part) for part in evidence.values()):
        raise ValueError("Unsupported effect in valuation evidence")
    return dedent(f"""
        private def runtimeAdjusted (p : PricePrimitives α) (sale : Sale α) : α :=
          {adjusted}

        private def runtimeFinite (p : PricePrimitives α) (sale : Sale α) (adjusted : α) : Bool :=
          p.isFinite sale.distance && p.isFinite sale.base && p.isFinite sale.factor && p.isFinite adjusted

        private def runtimeOutsideRadius (p : PricePrimitives α) (req : Request α) (sale : Sale α) : Bool :=
          sale.outsideRadius.getD (p.gt sale.distance req.radius)
    """).strip() + "\n\n" + decision


_PRICE_NAMES = ("median_unit_man", "total_man_yen", "min_man_yen", "max_man_yen")
_PRICE_KEYS = ("median_unit_man_yen", "total_man_yen", "range_min_man_yen", "range_max_man_yen")
_YEN_KEYS = ("unit_price_yen", "total_price_yen", "min_price_yen", "max_price_yen")


def _price_branch(node: ast.stmt, output: dict[str, ast.expr]) -> str:
    if not isinstance(node, ast.If) or len(node.body) != 5 or len(node.orelse) != 6:
        raise ValueError("Unsupported valuation price control flow")
    match node.test:
        case ast.Compare(left=left, ops=[ast.Lt()], comparators=[ast.Constant(value=int(minimum))]) \
                if _shape(left) == _shape(_expr("len(sorted_units)")) and type(minimum) is int and minimum >= 2:
            pass
        case _:
            raise ValueError("Unsupported valuation price count guard")
    _require(node.body[:1], 'status = "insufficient_evidence"', "insufficient status")
    _require(node.orelse[:2], 'status = "completed"\nn = len(sorted_units)', "completed status and count")
    low_values = [_number(_value(part, name)) for part, name in zip(node.body[1:], _PRICE_NAMES, strict=True)]
    median = node.orelse[2]
    if not isinstance(median, ast.If) or len(median.body) != 1 or len(median.orelse) != 1:
        raise ValueError("Unsupported valuation median branch")
    match median.test:
        case ast.Compare(left=left, ops=[ast.Eq()], comparators=[right]):
            condition = f"{_index(left)} = {_index(right)}"
        case _:
            raise ValueError("Unsupported valuation median parity")
    odd = _number(_value(median.body[0], "median_unit_man"), indexed=True)
    even = _number(_value(median.orelse[0], "median_unit_man"), indexed=True)
    high_values = [
        _number(_value(part, name), inputs=("area_m2", "median_unit_man"), indexed=True)
        for part, name in zip(node.orelse[3:], _PRICE_NAMES[1:], strict=True)
    ]
    if not all(key in output for key in (*_PRICE_KEYS, *_YEN_KEYS)):
        raise ValueError("Missing valuation price result fields")
    amounts = ", ".join([*(_number(output[key], inputs=_PRICE_NAMES) for key in _PRICE_KEYS),
                         *map(_yen, (output[key] for key in _YEN_KEYS))])
    return "\n".join([
        "private def runtimePrices (p : PricePrimitives α) (area : α) (units : List α) : Prices α :=",
        "  let ordered := p.sortUnits units",
        "  let n := ordered.length",
        f"  let (median, total, low, high) := if n < {minimum} then ({', '.join(low_values)}) else",
        f"    let median := if {condition} then {odd} else {even}",
        f"    (median, {', '.join(high_values)})",
        f"  ⟨{amounts}⟩",
    ])


def _valuation(module: ast.Module) -> str:
    parser = _function(module.body, "parse_iso_date")
    _parameters(parser, "value")
    _require(_body(parser), """
        if isinstance(value, date):
            return value
        return date.fromisoformat(str(value).strip())
    """, "date parser")
    function = _function(module.body, "evaluate_valuation_records")
    _parameters(function, """
        sales_records tenant_id as_of known_at radius_m area_m2 zone_category land_type release_id
        created_by subject_location subject_site_id
    """)
    body = _body(function)
    if len(body) != 14:
        raise ValueError("Unsupported valuation evaluator body")
    _require(body[:8], """
        canonical_payload = json.dumps(
            {
                "tenant_id": tenant_id, "as_of": as_of, "known_at": known_at,
                "radius_m": radius_m, "area_m2": area_m2, "zone_category": zone_category,
                "land_type": land_type, "release_id": release_id, "subject_location": subject_location,
                "subject_site_id": subject_site_id, "created_by": created_by,
            }, sort_keys=True,
        )
        input_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        run_id = f"val-{input_hash[:12]}"
        as_of_dt = parse_iso_date(as_of)
        known_at_dt = parse_iso_date(known_at)
        evidences: list[dict[str, Any]] = []
        adopted_units: list[float] = []
        adopted_ids: list[str] = []
    """, "inputs and empty accumulators")
    declarations = _loop(body[8])
    _require(body[9:10], "sorted_units = sorted(adopted_units)", "sorted inputs")
    match body[11]:
        case ast.AnnAssign(target=ast.Name(id="result"), value=payload) if payload is not None:
            output = _fields(payload, "result")
        case _:
            raise ValueError("Missing literal valuation result")
    for key in ("status", "adopted_ids", "evidences", "as_of", "known_at"):
        if key not in output or _shape(output[key]) != _shape(_expr(key)):
            raise ValueError(f"Unsupported valuation result binding: {key}")
    numerics = {*_PRICE_KEYS, *_YEN_KEYS, "adopted_count"}
    if ("adopted_count" not in output or _shape(output["adopted_count"]) != _shape(_expr("len(adopted_ids)"))
            or not all(_read_only(part) for key, part in output.items() if key not in numerics)):
        raise ValueError("Unsupported valuation result expression")
    prices = _price_branch(body[10], output)
    _require(body[12:], 'result["ai_narrative"] = generate_grounded_narrative(result)\nreturn result',
             "narrative attachment and return")
    return f"{declarations}\n\n{prices}"


def _narrative(module: ast.Module) -> None:
    function = _function(module.body, "generate_grounded_narrative")
    _parameters(function, "valuation_result")
    body = _body(function)
    if len(body) != 5:
        raise ValueError("Unsupported valuation narration body")
    _require(body[:3], """
        evidences = valuation_result.get("evidences") or valuation_result.get("evidence") or []
        adopted = [e for e in evidences if e["adopted"]]
        excluded = [e for e in evidences if not e["adopted"]]
    """, "read-only evidence selection")
    branch = body[3]
    if (not isinstance(branch, ast.If) or _shape(branch.test) != _shape(_expr('valuation_result["status"] != "completed"'))
            or len(branch.body) != 1 or len(branch.orelse) != 3):
        raise ValueError("Unsupported valuation narration status")
    prose = [_value(branch.body[0], "summary"), *(
        _value(part, name) for part, name in zip(branch.orelse, ("adopted_desc", "excluded_desc", "summary"), strict=True)
    )]
    if not all(_read_only(part) for part in prose):
        raise ValueError("Unsupported effect in valuation narration")
    _require(body[4:], """
        return {
            "guardrail_mode": "GROUNDED_EVIDENCE_ONLY", "llm_numeric_mutation_allowed": False,
            "summary_ja": summary, "cited_sale_ids": [e["sale_id"] for e in evidences],
        }
    """, "read-only narrative return")


def _postgis(module: ast.Module) -> str:
    classes = [node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "PostGISRepository"]
    if len(classes) != 1 or classes[0].decorator_list:
        raise ValueError("Expected one undecorated PostGIS valuation repository")
    reader = _function(classes[0].body, "_read_sales_evidence", static=True)
    _parameters(reader, """
        conn tenant_id release_id subject_lon subject_lat radius_m subject_zone subject_land_type
        as_of known_at region_code
    """)
    # Pin the statement, parameter positions and row decoder together. The inner
    # SQL routine and spatial/DB semantics are not inferred from this adapter.
    _require(_body(reader), '''
        rows = conn.execute(
            """
            SELECT e.sale_id, e.parcel_pseudo_id, e.distance_m, e.zone_category, e.land_type,
                   e.precision_level, e.tx_start_date, e.tx_end_date, e.published_at,
                   e.base_unit_man_yen, e.time_adj_factor, e.adjusted_unit_man_yen,
                   e.lot_number_masked, e.owner_name_masked, e.adopted, e.reason_code
              FROM gis_core.evaluate_sales_evidence(
                  %s, %s, %s::float8, %s::float8, %s::float8,
                  %s, %s, %s::date, %s::date
              ) e JOIN gis_core.sale_record s
                ON s.tenant_id = %s AND s.release_id = %s AND s.sale_id = e.sale_id
             WHERE s.region_code = %s AND s.published_at <= %s::date
             ORDER BY e.sale_id
            """,
            (
                tenant_id,
                release_id,
                subject_lon,
                subject_lat,
                radius_m,
                subject_zone,
                subject_land_type,
                as_of,
                known_at,
                tenant_id,
                release_id,
                region_code,
                known_at,
            ),
        ).fetchall()

        return [
            {
                "sale_id": str(r[0]),
                "parcel_pseudo_id": str(r[1]),
                "distance_m": float(r[2]),
                "zone_category": str(r[3]),
                "land_type": str(r[4]),
                "precision_level": str(r[5]),
                "tx_start_date": r[6].isoformat() if isinstance(r[6], date) else str(r[6]),
                "tx_end_date": r[7].isoformat() if isinstance(r[7], date) else str(r[7]),
                "published_at": r[8].isoformat() if isinstance(r[8], date) else str(r[8]),
                "base_unit_man_yen": float(r[9]),
                "time_adj_factor": float(r[10]),
                "adjusted_unit_man_yen": float(r[11]),
                "lot_number_masked": str(r[12]),
                "owner_name_masked": str(r[13]),
                "adopted": bool(r[14]),
                "reason_code": str(r[15]),
                "outside_radius": r[15] == "EXCLUDED_OUTSIDE_RADIUS",
            }
            for r in rows
        ]
    ''', "PostGIS candidate SQL, parameters or decoder", sql=True)
    run = _function(classes[0].body, "run_valuation")
    _parameters(run, """
        self tenant_id as_of known_at radius_m area_m2 zone_category land_type release_id created_by
        actor_role subject_site_id idempotency_key
    """)
    _require(_body(run), '''
        from api.domain.valuation import evaluate_valuation_records

        with self._connect() as conn:
            self._set_tx_context(conn, tenant_id)
            site = conn.execute(
                """
                SELECT ST_X(geom), ST_Y(geom), region_code FROM gis_core.site_point
                 WHERE tenant_id = %s AND site_id = %s AND site_role = 'valuation_subject'
                   AND gis_core.has_region_entitlement(%s, region_code)
                """,
                (tenant_id, subject_site_id, release_id),
            ).fetchone()
            if site is None:
                raise LookupError("SUBJECT_SITE_NOT_FOUND_OR_NOT_ENTITLED")
            subject_lon, subject_lat, region_code = site
            sales = self._read_sales_evidence(
                conn, tenant_id, release_id, subject_lon, subject_lat, radius_m,
                zone_category, land_type, as_of, known_at, region_code,
            )
        res = evaluate_valuation_records(
            sales_records=sales,
            tenant_id=tenant_id,
            as_of=as_of,
            known_at=known_at,
            radius_m=radius_m,
            area_m2=area_m2,
            zone_category=zone_category,
            land_type=land_type,
            release_id=release_id,
            created_by=created_by,
            subject_location=(subject_lon, subject_lat),
            subject_site_id=subject_site_id,
        )
        res["evidence"] = res["evidences"]
        res["subject_site_id"] = subject_site_id
        res["region_code"] = region_code
        return self.save_analysis_run(_bind_idempotency(res, idempotency_key))
    ''', "PostGIS subject and evaluator handoff", sql=True)
    return dedent("""
        private def runtimeCandidateGate (tenant release region projectedId : String) (knownAt : Int)
            (row : JoinedSale) : Bool :=
          decide (row.tenant = tenant ∧ row.release = release ∧ row.id = projectedId) &&
            decide (row.region = region ∧ row.publishedDay ≤ knownAt)

        private def runtimeReadOutsideRadius (reason : String) : Option Bool :=
          some (decide (reason = "EXCLUDED_OUTSIDE_RADIUS"))
    """).strip()


_SQL_START = "CREATE OR REPLACE FUNCTION gis_core.evaluate_sales_evidence("
_SQL_REASONS = (
    ("NOT ST_DWithin(s.geom::geography, subject.geog, p_radius_m)", "!insideRadius", "EXCLUDED_OUTSIDE_RADIUS"),
    ("s.zone_category <> p_zone_category", "wrongZone", "EXCLUDED_ZONE_MISMATCH"),
    ("s.land_type <> p_land_type", "wrongLand", "EXCLUDED_LAND_TYPE_MISMATCH"),
    ("s.tx_end_date > p_as_of", "futureSale", "EXCLUDED_TX_AFTER_AS_OF"),
    ("s.published_at > p_known_at", "futurePublication", "EXCLUDED_PUBLISHED_AFTER_KNOWN_AT"),
    ("(s.tx_start_date <= p_as_of AND p_as_of < s.tx_end_date)", "midSale", "EXCLUDED_MID_TRANSACTION"),
    ("s.precision_level <> 'verified_point'", "lowPrecision", "EXCLUDED_LOW_PRECISION"),
)


def _sql_radius(sql: str) -> str:
    declarations = re.findall(re.escape(_SQL_START) + r".*?\$\$;", sql, flags=re.DOTALL)
    reasons = "\n".join(f"WHEN {cond} THEN '{reason}'" for cond, _lean, reason in _SQL_REASONS)
    expected = f"""
        {_SQL_START}
            p_tenant_id     TEXT,
            p_release_id    TEXT,
            p_subject_lon   DOUBLE PRECISION,
            p_subject_lat   DOUBLE PRECISION,
            p_radius_m      DOUBLE PRECISION,
            p_zone_category TEXT,
            p_land_type     TEXT,
            p_as_of         DATE,
            p_known_at      DATE
        )
        RETURNS TABLE (
            sale_id                 TEXT,
            parcel_pseudo_id        TEXT,
            distance_m              NUMERIC(10, 2),
            zone_category           TEXT,
            land_type               TEXT,
            precision_level         TEXT,
            tx_start_date           DATE,
            tx_end_date             DATE,
            published_at            DATE,
            base_unit_man_yen       NUMERIC(12, 4),
            time_adj_factor         NUMERIC(8, 4),
            adjusted_unit_man_yen   NUMERIC(12, 4),
            lot_number_masked       TEXT,
            owner_name_masked       TEXT,
            adopted                 BOOLEAN,
            reason_code             TEXT
        ) LANGUAGE sql STABLE AS $$
            WITH subject AS (
                SELECT ST_SetSRID(ST_MakePoint(p_subject_lon, p_subject_lat), 4326)::geography AS geog
            )
            SELECT
                s.sale_id,
                s.parcel_pseudo_id,
                ROUND(ST_Distance(s.geom::geography, subject.geog)::numeric, 2) AS distance_m,
                s.zone_category,
                s.land_type,
                s.precision_level,
                s.tx_start_date,
                s.tx_end_date,
                s.published_at,
                s.base_unit_man_yen,
                s.time_adj_factor,
                ROUND((s.base_unit_man_yen * s.time_adj_factor)::numeric, 4) AS adjusted_unit_man_yen,
                COALESCE(p.lot_number_display, 'MASKED') AS lot_number_masked,
                COALESCE(p.owner_name_display, 'MASKED') AS owner_name_masked,
                (
                    ST_DWithin(s.geom::geography, subject.geog, p_radius_m)
                    AND s.zone_category = p_zone_category
                    AND s.land_type = p_land_type
                    AND s.tx_end_date <= p_as_of
                    AND s.published_at <= p_known_at
                    AND NOT (s.tx_start_date <= p_as_of AND p_as_of < s.tx_end_date)
                    AND s.precision_level = 'verified_point'
                ) AS adopted,
                CASE
                    {reasons}
                    ELSE 'ADOPTED'
                END AS reason_code
            FROM gis_core.sale_record s
            CROSS JOIN subject
            LEFT JOIN gis_core.v_parcel_owner_masked p
              ON p.tenant_id = s.tenant_id AND p.parcel_pseudo_id = s.parcel_pseudo_id
            WHERE s.tenant_id = p_tenant_id
              AND s.tenant_id = gis_core.current_tenant_id()
              AND s.release_id = p_release_id
              AND gis_core.has_region_entitlement(s.release_id, s.region_code)
            ORDER BY s.sale_id;
        $$;
    """  # noqa: S608 - compared with migration source, never executed.
    if (len(declarations) != 1 or " ".join(declarations[0].split()) != " ".join(expected.split())
            or len(re.findall(r"\bevaluate_sales_evidence\b", sql, flags=re.IGNORECASE)) != 2):
        raise ValueError("Unsupported PostGIS radius CASE, scope, or function definition")
    return "\n".join([
        "private def runtimeSQLReason (insideRadius wrongZone wrongLand futureSale futurePublication midSale",
        "    lowPrecision : Bool) : String :=",
        *(f"  if {guard} then {json.dumps(reason)} else" for _, guard, reason in _SQL_REASONS),
        '  "ADOPTED"',
    ])


def _effective_sql(root: Path) -> str:
    for migration in (root / "db/migrations").glob("*.sql"):
        if migration.name != Path(SQL_SOURCE).name and re.search(
            r"\bevaluate_sales_evidence\b", migration.read_text(encoding="utf-8"), flags=re.IGNORECASE,
        ):
            raise ValueError(f"Unverified reference to the PostGIS valuation evidence function in {migration.name}")
    return (root / SQL_SOURCE).read_text(encoding="utf-8")


def _render(valuation: str, repository: str, template: str, sql: str) -> str:
    module = ast.parse(valuation)
    imports = [node for node in module.body if isinstance(node, ast.Import | ast.ImportFrom)]
    _require(imports, """
        from __future__ import annotations
        import hashlib
        import json
        import math
        from datetime import date
        from typing import Any
    """, "module imports")
    function_names = {"parse_iso_date", "generate_grounded_narrative", "translate_nl_to_dsl", "evaluate_valuation_records"}
    for node in module.body:
        if isinstance(node, ast.Import | ast.ImportFrom) or (
            node is module.body[0] and ast.get_docstring(module) is not None
        ):
            continue
        if (not isinstance(node, ast.FunctionDef) or node.name not in function_names or node.decorator_list
                or any(default is not None and not isinstance(default, ast.Constant)
                       for default in (*node.args.defaults, *node.args.kw_defaults))):
            raise ValueError("Unexpected executable statement in valuation module")
        function_names.remove(node.name)
    checked = _valuation(module)
    _narrative(module)
    postgis = _postgis(ast.parse(repository))
    sql_radius = _sql_radius(sql)
    if template.count(MARKER) != 1:
        raise ValueError("Lean valuation verifier must include exactly one insertion point")
    attach = dedent("""
        private def runtimeAttachNarrative (result : ValuationResult α β)
            (describe : ValuationResult α β → β) : ValuationResult α β :=
          { result with aiNarrative := some (describe result) }
    """).strip()
    return template.replace(MARKER, "\n\n".join((checked, postgis, sql_radius, attach)))


def render(root: Path) -> str:
    """Build a self-contained Lean verifier; callers run Lake to certify it."""
    paths = VALUATION_SOURCE, POSTGIS_SOURCE, VERIFIER
    return _render(*((root / path).read_text(encoding="utf-8") for path in paths), _effective_sql(root))
