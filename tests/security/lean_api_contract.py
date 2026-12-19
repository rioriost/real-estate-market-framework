"""Translate the API's supported dispatch, selected guards and wire projections.

The translation trusts the standard parsers and native scalar operations. A runtime
route describes the selected branch, not authorization or repository success.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from textwrap import dedent
from typing import Any

import yaml

GIS = "contracts/openapi-gis-v1.yaml"
CP = "contracts/openapi-cp-v1.yaml"
API = "api/server.py"
BFF = "web/bff/server.mjs"
POSTGIS = "api/repositories/postgis_repo.py"
GRID = "routing/isochrone_engine.py"
DEMO = "api/demo/fixtures_repo.py"
PRINCIPAL = "api/security/principal.py"
RESPONSE_VALIDATORS = "api/response_contract.py"
LEDGER = "db/migrations/009_audit_ledger_outbox.sql"
ERASURE = "db/migrations/010_pii_erasure_intent.sql"
VERIFIER = "formal/VerifyApiContract.lean"
MARKER = "-- API_CONTRACT_DECLARATIONS"
API_SLICE_THEOREMS = {
    "dispatch": "api_documented_dispatch_refines_contract",
    "bff": "api_bff_forwarding_refines_contract",
    "request_guards": "api_request_guards_refine_contract",
    "request_body_absence": "api_request_body_absence_refines_contract",
    "response_projections": "api_response_projections_refine_contract",
    "success_wire": "api_json_success_uses_declared_wire_schema",
}
PROOF_SOURCES = {
    API_SLICE_THEOREMS["dispatch"]: (GIS, CP, API),
    API_SLICE_THEOREMS["bff"]: (GIS, CP, BFF),
    API_SLICE_THEOREMS["request_guards"]: (GIS, CP, API, POSTGIS, GRID),
    API_SLICE_THEOREMS["request_body_absence"]: (GIS, CP, API, POSTGIS, GRID),
    API_SLICE_THEOREMS["response_projections"]: (GIS, CP, API, BFF, PRINCIPAL, POSTGIS, DEMO, LEDGER, ERASURE),
    API_SLICE_THEOREMS["success_wire"]: (GIS, CP, API, BFF, RESPONSE_VALIDATORS),
}


class _UniqueYaml(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError("Duplicate OpenAPI mapping key")
        return result


def _q(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _list(items: Iterable[str]) -> str:
    return "[" + ", ".join(items) + "]"


def _literal_strings(values: Iterable[str]) -> str:
    return _list(map(_q, values))


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _extract(actual: Any, expected: Any, label: str, captures: dict[str, ast.AST]) -> None:
    if isinstance(expected, ast.Name) and expected.id.startswith("_CAP_"):
        if not isinstance(actual, ast.AST):
            raise ValueError(f"Unsupported {label}")
        previous = captures.setdefault(expected.id[5:], actual)
        if _shape(previous) != _shape(actual):
            raise ValueError(f"Inconsistent binding in {label}: {expected.id}")
    elif isinstance(expected, ast.AST) and type(actual) is type(expected):
        for field in expected._fields:
            _extract(getattr(actual, field), getattr(expected, field), label, captures)
    elif isinstance(expected, list) and isinstance(actual, list) and len(actual) == len(expected):
        for a, b in zip(actual, expected, strict=True):
            _extract(a, b, label, captures)
    elif type(actual) is not type(expected) or actual != expected:
        raise ValueError(f"Unsupported {label}")


def _block(actual: list[ast.stmt], template: str, label: str) -> dict[str, ast.AST]:
    captures: dict[str, ast.AST] = {}
    _extract(actual, ast.parse(dedent(template)).body, label, captures)
    return captures


def _expr(actual: ast.AST, template: str, label: str) -> dict[str, ast.AST]:
    captures: dict[str, ast.AST] = {}
    _extract(actual, ast.parse(template, mode="eval").body, label, captures)
    return captures


def _value(node: ast.AST, kind: type, label: str) -> Any:
    try:
        value = ast.literal_eval(node)
    except ValueError as exc:
        raise ValueError(f"Expected literal {label}") from exc
    if type(value) is not kind:
        raise ValueError(f"Expected {kind.__name__} in {label}")
    return value


def _member(nodes: list[ast.stmt], kind: type, name: str) -> Any:
    found = [node for node in nodes if isinstance(node, kind) and node.name == name]
    if len(found) != 1 or found[0].decorator_list:
        raise ValueError(f"Expected one undecorated {name}")
    return found[0]


def _methods(source: str, class_name: str, names: tuple[str, ...]) -> dict[str, list[ast.stmt]]:
    cls = _member(ast.parse(source).body, ast.ClassDef, class_name)
    bases = [base.id for base in cls.bases if isinstance(base, ast.Name)]
    if len(bases) != len(cls.bases) or bases != (["BaseHTTPRequestHandler"] if class_name == "GisApiHandler" else []):
        raise ValueError(f"Unsupported {class_name} base")
    return {name: _member(cls.body, ast.FunctionDef, name).body for name in names}


def _branch(node: ast.stmt) -> ast.If:
    if not isinstance(node, ast.If) or node.orelse or not isinstance(node.body[-1], ast.Return):
        raise ValueError("Expected a terminal API route branch")
    return node


def _strings(node: ast.AST, label: str) -> tuple[str, ...]:
    if not isinstance(node, ast.Tuple | ast.List | ast.Set):
        raise ValueError(f"Expected collection of strings in {label}")
    return tuple(_value(element, str, label) for element in node.elts)


def _parts(path: str) -> tuple[str, ...]:
    if not re.fullmatch(r"(?:/[A-Za-z0-9_.{}-]+)+", path):
        raise ValueError(f"Unsupported canonical path: {path}")
    return tuple(path[1:].split("/"))


def _route_prefix(value: ast.AST) -> str:
    if not isinstance(value, ast.List) or len(value.elts) != 2:
        raise ValueError("Expected two runtime path-prefix segments as a list")
    parts = _strings(value, "route path prefix")
    if any(re.fullmatch(r"[A-Za-z0-9_.-]+", part) is None for part in parts):
        raise ValueError("Expected literal runtime path-prefix segments")
    return "/" + "/".join(parts)


def _segment(part: str) -> str:
    match = re.fullmatch(r"\{\w+\}(\.[a-z]+)?", part)
    if match:
        return f".suffix {_q(match[1])}" if match[1] else ".parameter"
    if "{" in part or "}" in part:
        raise ValueError(f"Unsupported path segment {part}")
    return f".literal {_q(part)}"


def _route(method: str, path: str, operation: str) -> str:
    parts = _list(_segment(part) for part in _parts(path))
    return f"⟨{_q(method)}, {parts}, {_q(operation)}⟩"


def _paths(test: ast.expr) -> tuple[str, ...]:
    match test:
        case ast.Compare(ops=[ast.Eq()]):
            paths = (_value(_expr(test, "parsed.path == _CAP_path", "literal route")["path"], str, "route"),)
        case ast.Compare(ops=[ast.In()]):
            paths = _strings(_expr(test, "parsed.path in _CAP_paths", "route aliases")["paths"], "route aliases")
        case _:
            raise ValueError("Unsupported API literal routing predicate")
    if any("{" in path or "}" in path for path in paths):
        raise ValueError("Expected literal runtime path")
    return paths


_HANDLERS = {
    "listTenants": ("list_tenants",),
    "registerTenant": ("provision_tenant",),
    "listTenantAudit": ("get_audit_logs",),
    "getRun": ("get_analysis_run",),
    "getVectorTile": ("vector_tile",),
    "createValuationRun": ("run_valuation", "evaluate_valuation_case"),
    "createCatchmentRun": ("run_catchment", "compute_catchment_grid"),
    "exportRun": ("get_analysis_run",),
    "reviewRun": ("submit_review",),
    "decryptPii": ("decrypt_pii", "decrypt_parcel_pii"),
    "shredPii": ("shred_pii", "shred_parcel_pii"),
    "parseNaturalLanguageFilter": ("translate_nl_to_dsl",),
}


def _check_handler(branch: ast.If, operation: str) -> None:
    known = {name for names in _HANDLERS.values() for name in names}
    calls = []
    for node in ast.walk(branch):
        if isinstance(node, ast.Call):
            match node.func:
                case ast.Attribute(value=ast.Name(id="pg_repo" | "DEMO_FIXTURES_REPO"), attr=name) | ast.Name(id=name):
                    if name in known:
                        calls.append(name)
    expected = _HANDLERS[operation]
    if set(calls) != set(expected) or len(calls) > len(expected) + int(operation in {"listTenants", "registerTenant"}):
        raise ValueError(f"Unsupported handler binding for {operation}")


def _api_routes(methods: dict[str, list[ast.stmt]]) -> tuple[list[str], dict[str, ast.If], ast.Try]:
    for method in ("GET", "POST"):
        _block(methods[f"do_{method}"], f"""
            try:
                self._{method.lower()}()
            except (psycopg.Error, RuntimeError) as exc:
                self.log_error(_CAP_message, type(exc).__name__)
                self._send_json(503, {{"error": "DATABASE_UNAVAILABLE"}})
        """, f"{method} entrypoint")
    get, post = methods["_get"], methods["_post"]
    if len(get) != 12 or len(post) != 7:
        raise ValueError("Unsupported API routing layout")
    _block(get[:3], """
        parsed = urlparse(self.path)
        pg_repo = get_postgis_repository()
        backend_name = "postgis" if pg_repo is not None else ("demo_fixtures" if demo_enabled() else "unconfigured")
    """, "GET path source")
    _block(post[:3], """
        parsed = urlparse(self.path)
        pg_repo = get_postgis_repository()
        if not self._backend_available(pg_repo):
            return
    """, "POST path source")
    _block(get[4:5], "if not self._backend_available(pg_repo): return", "GET backend boundary")
    split = 'parts = parsed.path.strip("/").split("/")'
    _block(get[8:9], split, "GET path splitting")
    fallback = '_send_json(404, {"error": "NOT_FOUND", "path": parsed.path})'
    for body in (get, post):
        _block(body[-1:], f"self.{fallback}", "unmatched API path response")
    if not isinstance(body_parser := post[3], ast.Try):
        raise ValueError("Unsupported POST body boundary")
    routes: list[str] = []
    operations: dict[str, ast.If] = {}

    def add(method: str, branch: ast.If, operation: str, *paths: str) -> None:
        if operation in _HANDLERS:
            _check_handler(branch, operation)
        patterns = paths or _paths(branch.test)
        if method == "POST" and operation != "registerTenant" and any(
            not path.startswith("/v1/") for path in patterns
        ):
            raise ValueError(f"Operation is outside the data-plane POST scope: {operation}")
        operations[operation] = branch
        routes.extend(_route(method, path, operation) for path in patterns)

    for index, operation in ((3, "health"), (5, "ready"), (6, "listTenants"), (7, "listTenantAudit")):
        add("GET", _branch(get[index]), operation)
    run = _branch(get[9])
    run_capture = _expr(
        run.test, 'parts[:2] == _CAP_prefix and (len(parts) == 3 or (len(parts) == 4 and parts[3] == _CAP_action))',
        "run/evidence route",
    )
    run_prefix = _route_prefix(run_capture["prefix"])
    evidence = _value(run_capture["action"], str, "evidence route")
    _block(run.body[-2:], """
        if len(parts) == 3:
            self._send_checked_json("getRun", 200, run)
        else:
            self._send_checked_json("getRunEvidence", 200, {
                "run_id": parts[2], "release_id": run.get("release_id"),
                "evidence": run.get("evidence", run.get("cells", [])),
            })
        return
    """, "run/evidence split")
    add("GET", run, "getRun", f"{run_prefix}/{{run_id}}")
    add("GET", run, "getRunEvidence", f"{run_prefix}/{{run_id}}/{evidence}")
    tile = _branch(get[10])
    tile_capture = _expr(
        tile.test, "parts[:2] == _CAP_prefix and len(parts) == 6 and parts[5].endswith(_CAP_suffix)",
        "tile route",
    )
    tile_prefix = _route_prefix(tile_capture["prefix"])
    suffix = _value(tile_capture["suffix"], str, "tile suffix")
    add("GET", tile, "getVectorTile", f"{tile_prefix}/{{layer}}/{{z}}/{{x}}/{{y}}{suffix}")
    add("POST", _branch(post[4]), "registerTenant")
    tenant = post[5]
    if not isinstance(tenant, ast.If) or tenant.orelse or len(tenant.body) != 12:
        raise ValueError("Unsupported tenant routing scope")
    scope = _expr(tenant.test, "parsed.path.startswith(_CAP_prefix)", "tenant routing scope")["prefix"]
    if _value(scope, str, "tenant routing prefix") != "/v1/":
        raise ValueError("Unsupported data-plane routing prefix")
    body = tenant.body
    _block(body[:3], """
        principal = self._principal(body=body)
        if principal is None:
            return
        tenant_id = principal.tenant_id
    """, "data-plane principal boundary")
    for index, operation in ((3, "createValuationRun"), (4, "createCatchmentRun")):
        add("POST", _branch(body[index]), operation)
    action_base = _block(body[5:7], split + '\nrun_action = parts[3] if len(parts) == 4 and parts[:2] == _CAP_prefix else None',
                         "run action dispatch")["prefix"]
    action_prefix = _route_prefix(action_base)
    for index, operation in ((7, "exportRun"), (8, "reviewRun")):
        branch = _branch(body[index])
        action = _expr(branch.test, "run_action == _CAP_action", "run action comparison")["action"]
        add("POST", branch, operation, f"{action_prefix}/{{run_id}}/{_value(action, str, 'run action')}")
    # These branches share the preceding tenant scope, not a separate dispatcher.
    for index, operation in ((9, "decryptPii"), (10, "shredPii"), (11, "parseNaturalLanguageFilter")):
        add("POST", _branch(body[index]), operation)
    return routes, operations, body_parser


def _openapi(source: str) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    loader = _UniqueYaml(source)
    try:
        document = loader.get_single_data()
    finally:
        loader.dispose()
    operations = {}
    routes = []
    for path, entry in document["paths"].items():
        for method, operation in entry.items():
            if method == "parameters":
                continue
            if method not in {"get", "post"}:
                raise ValueError(f"Unsupported OpenAPI method {method}")
            spec = operation["operationId"]
            if spec in operations:
                raise ValueError(f"Duplicate OpenAPI operation {spec}")
            params = [_resolve(document, p) for p in (*entry.get("parameters", []), *operation.get("parameters", []))]
            variables = set(re.findall(r"\{(\w+)\}", path))
            path_params = [p for p in params if p["in"] == "path"]
            if len(path_params) != len(variables) or {p["name"] for p in path_params} != variables or any(
                p.get("required") is not True for p in path_params
            ):
                raise ValueError(f"Unbound or optional OpenAPI path parameter in {path}")
            operations[spec] = {**operation, "httpMethod": method.upper(), "resolvedParameters": params}
            routes.append(_route(method.upper(), path, spec))
    return document, operations, routes


def _resolve(document: dict[str, Any], value: dict[str, Any], seen: tuple[str, ...] = ()) -> dict[str, Any]:
    if "$ref" not in value:
        return value
    ref = value["$ref"]
    if ref in seen or not re.fullmatch(r"#/components/(schemas|parameters|responses)/\w+", ref):
        raise ValueError(f"Unsupported schema reference {ref}")
    # JSON Schema 2020-12 applies siblings in addition to $ref, not instead of it.
    _, _, section, name = ref.split("/")
    target = _resolve(document, document["components"][section][name], (*seen, ref))
    if set(value) - {"$ref", "properties"}:
        raise ValueError(f"Unsupported combined schema reference {ref}")
    properties = target.get("properties", {})
    siblings = value.get("properties", {})
    if set(siblings) - properties.keys():
        raise ValueError(f"Unsupported reference property additions {ref}")
    if any(set(properties[key]) & sibling.keys() for key, sibling in siblings.items()):
        raise ValueError(f"Unsupported overlapping property constraints {ref}")
    if not siblings:
        return target
    return {**target, "properties": {**properties, **{k: {**properties[k], **v} for k, v in siblings.items()}}}


def _annotations(schema: dict[str, Any], supported: set[str]) -> None:
    extra = schema.keys() - supported - {"description", "default"}
    if extra:
        raise ValueError(f"Unsupported schema keywords: {sorted(extra)}")


def _constraint(schema: dict[str, Any]) -> str:
    kind = schema.get("type")
    if kind == ["string", "null"]:
        _annotations(schema, {"type", "minLength"})
        minimum = schema.get("minLength")
        if type(minimum) is not int or minimum < 0:
            raise ValueError("Expected an explicit minimum for nullable strings")
        return f".nullableMinLength {minimum}"
    if "const" in schema and isinstance(schema["const"], str):
        _annotations(schema, {"type", "const"})
        if kind not in (None, "string"):
            raise ValueError("Expected text constant")
        return f".choices [{_q(schema['const'])}]"
    if kind == "string":
        _annotations(schema, {"type", "enum", "pattern", "format", "minLength"})
        if len(schema.keys() & {"enum", "pattern", "format", "minLength"}) > 1:
            raise ValueError("Unsupported combined string predicates")
        if "enum" in schema:
            return f".choices {_literal_strings(schema['enum'])}"
        if "minLength" in schema and type(schema["minLength"]) is int and schema["minLength"] >= 0:
            return f".minLength {schema['minLength']}"
        if schema.get("pattern") == r"\S":
            return ".schemaNonblank"
        if schema.get("format") == "date":
            return ".date"
        if schema.keys() & {"format", "pattern", "minLength"}:
            raise ValueError("Unsupported string predicate")
        return ".string"
    if kind == "number":
        _annotations(schema, {"type", "exclusiveMinimum"})
        if schema.get("exclusiveMinimum") == 0:
            return ".positive"
    if kind == "integer":
        _annotations(schema, {"type", "minimum", "maximum"})
        return _range(schema["minimum"], schema.get("maximum"))
    if kind == "boolean":
        _annotations(schema, {"type"})
        return ".bool"
    raise ValueError(f"Unsupported request scalar: {schema}")


def _range(lo: int, hi: int | None) -> str:
    if type(lo) is not int or (hi is not None and type(hi) is not int):
        raise ValueError("Unsupported integer bounds")
    return f".intRange ({lo}) " + ("none" if hi is None else f"(some ({hi}))")


def _default_term(value: Any, constraint: str) -> str:
    if value is None:
        return "none"
    if type(value) is bool:
        term = ".boolean"
    elif type(value) is int:
        term = f".integer ({value})"
    elif isinstance(value, str):
        stripped = value.strip()
        try:
            iso = date.fromisoformat(value).isoformat() == value
        except ValueError:
            iso = False
        points = _list(str(ord(character)) for character in value)
        term = f".text {points} {str(bool(stripped)).lower()} {str(iso).lower()} {len(stripped)}"
    elif isinstance(value, list):
        if constraint.startswith(".effective (.tupleFirstTwoInt "):
            if len(value) != 2 or any(type(n) is not int for n in value):
                raise ValueError("Expected two integer coordinates in the demo fallback")
            term = f".integerPair ({value[0]}) ({value[1]})"
        else:
            term = ".list"
    else:
        raise ValueError("Unsupported request default literal")
    return f"some ⟨{_q(json.dumps(value, ensure_ascii=False))}, {term}⟩"


def _field(
    profile: str, operation: str, name: str, body_field: bool, required: bool, constraint: str, default: Any = None,
) -> str:
    default_term = _default_term(default, constraint)
    return (f"⟨.{profile}, {_q(operation)}, {_q(name)}, {str(body_field).lower()}, "
            f"{str(required).lower()}, {constraint}, {default_term}⟩")


def _choices(values: ast.AST, label: str) -> str:
    return f".choices {_literal_strings(_strings(values, label))}"


def _post_body_limit(body_parser: ast.Try) -> int:
    node = _block([body_parser], """
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                raise ValueError(_CAP_negative_length)
            if length > _CAP_limit:
                self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                return
            body = json.loads(self.rfile.read(length) if length else b"{}")
            if not isinstance(body, dict):
                raise ValueError(_CAP_invalid_object)
        except (ValueError, UnicodeError):
            self._send_json(400, {"error": "INVALID_JSON_PAYLOAD"})
            return
    """, "POST JSON object and byte limit")["limit"]
    match node:
        case ast.BinOp(op=ast.Mult(), left=left, right=right):
            return _value(left, int, "POST size") * _value(right, int, "POST size")
    raise ValueError("Unsupported POST byte-limit calculation")


def _nonblank_constraint(source: str) -> str:
    module = ast.parse(source)
    assignments = [
        node for node in module.body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_SCHEMA_WHITESPACE" for t in node.targets)
    ]
    if len(assignments) != 1:
        raise ValueError("Expected one codepoint table for ECMAScript whitespace")
    table = _block(assignments, "_SCHEMA_WHITESPACE = frozenset(_CAP_table)", "whitespace table")["table"]
    if not isinstance(table, ast.Tuple):
        raise ValueError("Expected tuple of whitespace codepoints")
    spaces: list[int] = []
    for item in table.elts:
        if isinstance(item, ast.Starred):
            bound = _expr(item.value, "range(_CAP_low, _CAP_high)", "whitespace codepoint range")
            low, high = [_value(bound[limit], int, "whitespace range bound") for limit in ("low", "high")]
            if not 0 <= low < high <= 0x110000 or high - low > 64:
                raise ValueError("Unsupported whitespace codepoint range")
            spaces.extend(range(low, high))
        else:
            point = _value(item, int, "whitespace codepoint")
            if not 0 <= point < 0x110000:
                raise ValueError("Invalid whitespace codepoint")
            spaces.append(point)
    function = _member(module.body, ast.FunctionDef, "_schema_nonblank")
    _extract(function.args, ast.parse("def f(value: str) -> bool: pass").body[0].args, "nonblank argument", {})
    body = function.body[1:] if ast.get_docstring(function) else function.body
    _block(body, """
        return bool(value.strip()) and any(ord(character) not in _SCHEMA_WHITESPACE for character in value)
    """, "nonblank implementation")
    return ".runtimeNonblank " + _list(str(point) for point in sorted(set(spaces)))


def _coercion(name: str, *, grid: Any = None, rejected: Any = None) -> str:
    if name == "tuple-first-two-int":
        if not isinstance(grid, list | tuple) or len(grid) != 2 or any(type(n) is not int or n <= 0 for n in grid):
            raise ValueError("Expected nonzero grid dimensions")
        if not isinstance(rejected, str):
            raise ValueError("Missing modeled grid rejection code")
        return f".effective (.tupleFirstTwoInt {grid[0]} {grid[1]} {_q(rejected)})"
    if name == "truthy-python-list" and grid is None and isinstance(rejected, str):
        return f".effective (.truthyList {_q(rejected)})"
    if grid is None and rejected is None:
        return {
            "truthy-python-str": ".effective .truthyString",
            "unsigned-truthy-str-or-actor": ".effective .unsignedReviewer",
        }[name]
    raise ValueError(f"Unsupported demo coercion {name}")


def _demo_grid(source: str) -> tuple[int, int]:
    module = ast.parse(source)
    tables = [
        node for node in module.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "DEFAULT_POPULATIONS"
    ]
    table = _block(tables, "DEFAULT_POPULATIONS: list[list[int]] = _CAP_fixture", "demo grid fixture")["fixture"]
    rows = _value(table, list, "demo population grid")
    if not rows or not all(isinstance(row, list) and row and len(row) == len(rows[0]) for row in rows):
        raise ValueError("Expected a nonempty rectangular demo population grid")
    compute = _member(module.body, ast.FunctionDef, "compute_catchment_grid")
    body = compute.body[1:] if ast.get_docstring(compute) else compute.body
    _block(body[:3], """
        grid = populations or DEFAULT_POPULATIONS
        rows = len(grid)
        cols = len(grid[0]) if rows > 0 else 0
    """, "demo grid shape")
    _block(body[7:8], """
        graph: Any = build_road_network_graph(rows=rows, cols=cols, bridge_open=bridge_open)
    """, "demo routing graph dimensions")
    return len(rows), len(rows[0])


def _request_fields(
    operations: dict[str, dict[str, Any]], branches: dict[str, ast.If], repo: dict[str, list[ast.stmt]],
    source: str, grid: tuple[int, int],
) -> tuple[list[str], list[str]]:
    fields: list[str] = []
    bodies: list[str] = []
    nonblank = _nonblank_constraint(source)
    module = ast.parse(source)
    getter = _member(module.body, ast.FunctionDef, "get_postgis_repository")
    _block(getter.body[:1], "if demo_enabled(): return None", "demo repository selection")
    cls = _member(module.body, ast.ClassDef, "GisApiHandler")
    backend = _member(cls.body, ast.FunctionDef, "_backend_available")
    _block(backend.body, """
        if repo is not None or demo_enabled():
            return True
        self._send_json(503, _CAP_error)
        return False
    """, "demo profile gated on explicit demo availability")
    mapped_demo: set[str] = set()

    def add(operation: str, domain: dict[str, tuple[str, Any]], *, optional_without_default: tuple[str, ...] = (),
            demo: dict[str, tuple[str, Any]] | None = None, parameters: bool = False) -> None:
        op = operations[operation]
        if parameters:
            raw = {p["name"]: p for p in op["parameters"]}
            props = {name: p["schema"] for name, p in raw.items()}
            required = {name for name, p in raw.items() if p.get("required")}
            if any(raw[name]["in"] != ("query" if name in {"release_id", "region_code"} else "path") for name in raw):
                raise ValueError("Unexpected tile parameter location")
        else:
            spec = op["requestBody"]["content"]["application/json"]["schema"]
            _annotations(spec, {"type", "properties", "required"})
            body_required = op["requestBody"].get("required", False)
            if spec["type"] != "object" or type(body_required) is not bool:
                raise ValueError(f"Unsupported body for {operation}")
            bodies.append(f"⟨.postgis, {_q(operation)}, {str(body_required).lower()}⟩")
            props = spec["properties"]
            required = set(spec.get("required", []))
        if set(props) != domain.keys():
            raise ValueError(f"Unmapped properties for {operation}")
        if not required <= props.keys():
            raise ValueError(f"Invalid required fields for {operation}")
        def compare(profile: str, implementation: dict[str, tuple[str, Any]],
                    spec: dict[str, tuple[str, Any]], provided: set[str]) -> None:
            if spec.keys() != implementation.keys():
                raise ValueError(f"Unmapped {profile} request properties for {operation}")
            for name, (constraint, default) in implementation.items():
                condition, declared_default = spec[name]
                actual = _field(
                    profile, operation, name, not parameters,
                    default is None and name not in optional_without_default and constraint != ".ignored", constraint, default,
                )
                expected = _field(profile, operation, name, not parameters, name in provided, condition, declared_default)
                fields.append(f"({actual}, {expected})")

        def specs(schemas: dict[str, Any]) -> dict[str, tuple[str, Any]]:
            return {name: (_constraint(schema), schema.get("default")) for name, schema in schemas.items()}

        compare("postgis", domain, specs(props), required)
        if demo is None:
            return
        overlay = op.get("x-demo-request", {})
        if not isinstance(overlay, dict) or overlay.keys() - {"ignored", "optional", "overrides", "effective"}:
            raise ValueError(f"Unsupported demo request overlay for {operation}")
        ignored = set(overlay.get("ignored", []))
        optional = set(overlay.get("optional", []))
        overrides = overlay.get("overrides", {})
        effective = overlay.get("effective", {})
        if (
            ignored & (optional | overrides.keys())
            or not (ignored | optional | overrides.keys()) <= props.keys()
            or effective.keys() & props.keys()
            or any(schema.get("default") is None for schema in overrides.values())
        ):
            raise ValueError(f"Inconsistent demo request overlay for {operation}")
        selected = specs({**props, **overrides})
        for name in ignored:
            selected[name] = (".ignored", None)
        for name, spec in effective.items():
            if not {"coercion", "default"} <= spec.keys() or spec.keys() - {
                "coercion", "default", "description", "grid", "rejected",
            } or spec["default"] is None:
                raise ValueError(f"Expected effective demo input and fallback: {name}")
            selected[name] = (
                _coercion(spec["coercion"], grid=spec.get("grid"), rejected=spec.get("rejected")), spec["default"],
            )
        demo_required = required - ignored - optional
        compare("demo", demo, selected, demo_required)
        bodies.append(f"⟨.demo, {_q(operation)}, {str(bool(demo_required)).lower()}⟩")
        mapped_demo.add(operation)

    body = branches["registerTenant"].body
    cp = _block(body[1:8], """
        mode = body.get("isolation_mode", _CAP_mode)
        if mode not in _CAP_modes:
            self._send_json(400, {"error": "INVALID_ISOLATION_MODE"})
            return
        new_id, display_name = body.get("tenant_id"), body.get("display_name")
        if not isinstance(new_id, str) or not _schema_nonblank(new_id) or not isinstance(display_name, str) or not _schema_nonblank(display_name):
            self._send_json(400, {"error": "TENANT_ID_AND_DISPLAY_NAME_REQUIRED"})
            return
        new_id = new_id.strip()
        fabric_mirror_enabled = body.get("fabric_mirror_enabled", _CAP_fabric_default)
        if type(fabric_mirror_enabled) is not bool:
            self._send_json(400, {"error": "INVALID_FABRIC_PREFERENCE"})
            return
    """, "tenant registration guards")
    _expr(cp["fabric_default"], "pg_repo is None", "PostGIS versus demo Fabric preference default")
    if not isinstance(register := body[8], ast.If):
        raise ValueError("Missing demo tenant registration")
    _expr(register.test, "pg_repo is not None", "tenant registration profile")
    catalog = _block(register.orelse, """
        try:
            allowed_regions = list(body.get("allowed_regions") or _CAP_regions)
        except TypeError:
            self._send_json(400, {"error": _CAP_rejected})
            return
        record = DEMO_FIXTURES_REPO.provision_tenant(
            tenant_id=new_id, display_name=display_name, isolation_mode=mode,
            region=str(body.get("region") or _CAP_region),
            allowed_regions=allowed_regions, fabric_mirror_enabled=fabric_mirror_enabled,
        )
    """, "demo tenant registration inputs")
    cp_domain = {
        "tenant_id": (nonblank, None), "display_name": (nonblank, None),
        "isolation_mode": (_choices(cp["modes"], "isolation mode"), _value(cp["mode"], str, "isolation default")),
        "fabric_mirror_enabled": (".bool", False),
    }
    add("registerTenant", cp_domain, demo={
        **cp_domain, "fabric_mirror_enabled": (".bool", True),
        "region": (_coercion("truthy-python-str"), _value(catalog["region"], str, "demo region default")),
        "allowed_regions": (
            _coercion("truthy-python-list", rejected=_value(catalog["rejected"], str, "demo catalog rejection")),
            list(_strings(catalog["regions"], "demo region list")),
        ),
    })

    body = branches["createValuationRun"].body
    val = _block(body[:8], """
        created_by = principal.actor_id
        as_of = body.get("as_of", _CAP_as_of)
        known_at = body.get("known_at", _CAP_known_at)
        zone_category = body.get("zone_category", _CAP_zone_category)
        land_type = body.get("land_type", _CAP_land_type)
        release_id = body.get("release_id", _CAP_release_id)
        try:
            if any(not isinstance(day, str) or date.fromisoformat(day).isoformat() != day for day in (as_of, known_at)):
                raise ValueError(_CAP_date_message)
            radius, area = body.get("radius_m", _CAP_radius_m), body.get("area_m2", _CAP_area_m2)
            if not all(type(value) in (int, float) and math.isfinite(value) and value > 0 for value in (radius, area)):
                raise ValueError(_CAP_radius_message)
            radius_m, area_m2 = float(radius), float(area)
            if (zone_category not in _CAP_zones or land_type not in _CAP_lands
                or not isinstance(release_id, str) or not _schema_nonblank(release_id)):
                raise ValueError(_CAP_zone_message)
        except (ValueError, OverflowError):
            self._send_json(400, {"error": "INVALID_VALUATION_PARAMETERS"})
            return
        try:
            if pg_repo is not None:
                subject = body.get("subject_site_id")
                if not isinstance(subject, str) or not _schema_nonblank(subject):
                    self._send_json(400, {"error": "SUBJECT_SITE_REQUIRED"})
                    return
                res = _CAP_valuation
            else:
                res = _CAP_demo_valuation
        except OverflowError:
            self._send_json(400, {"error": "INVALID_VALUATION_PARAMETERS"})
            return
        except LookupError:
            self._send_json(404, {"error": "SUBJECT_SITE_NOT_FOUND_OR_NOT_ENTITLED"})
            return
        except ValueError as exc:
            if str(exc) == "IDEMPOTENCY_PAYLOAD_MISMATCH":
                self._send_json(409, {"error": "IDEMPOTENCY_PAYLOAD_MISMATCH"})
            else:
                self.log_error(_CAP_log_message, type(exc).__name__)
                self._send_json(503, {"error": "DATABASE_UNAVAILABLE"})
            return
    """, "valuation input guards")
    _expr(val["demo_valuation"], """
        evaluate_valuation_case(
            tenant_id=tenant_id, as_of=as_of, known_at=known_at, radius_m=radius_m, area_m2=area_m2,
            zone_category=zone_category, land_type=land_type, release_id=release_id, created_by=created_by,
        )
    """.strip(), "demo valuation ignores subject ID")
    _expr(val["valuation"], """
        pg_repo.run_valuation(
            tenant_id=tenant_id, as_of=as_of, known_at=known_at, radius_m=radius_m, area_m2=area_m2,
            zone_category=zone_category, land_type=land_type, release_id=release_id,
            created_by=created_by, actor_role=principal.role, subject_site_id=subject,
            idempotency_key=self.headers.get("Idempotency-Key"),
        )
    """.strip(), "PostGIS valuation request inputs")
    valuation = {
        "as_of": (".date", _value(val["as_of"], str, "as_of default")),
        "known_at": (".date", _value(val["known_at"], str, "known_at default")),
        "radius_m": (".finitePositive", _value(val["radius_m"], int, "radius default")),
        "area_m2": (".finitePositive", _value(val["area_m2"], int, "area default")),
        "zone_category": (_choices(val["zones"], "valuation zones"), _value(val["zone_category"], str, "zone default")),
        "land_type": (_choices(val["lands"], "valuation land types"), _value(val["land_type"], str, "land type default")),
        "release_id": (nonblank, _value(val["release_id"], str, "valuation release default")),
        "subject_site_id": (nonblank, None),
    }
    add("createValuationRun", valuation, demo={**valuation, "subject_site_id": (".ignored", None)})
    _catchment_fields(branches["createCatchmentRun"].body, operations["createCatchmentRun"], grid, add)
    _other_fields(branches, repo, nonblank, add)
    if any("x-demo-request" in spec and op not in mapped_demo for op, spec in operations.items()):
        raise ValueError("Unmapped demo request overlays")
    return fields, bodies


def _run_parameters(operations: dict[str, dict[str, Any]], branches: dict[str, ast.If]) -> list[str]:
    _block(branches["getRun"].body[2:3], """
        run = pg_repo.get_analysis_run(principal.tenant_id, parts[2]) if pg_repo else DEMO_FIXTURES_REPO.get_run(parts[2])
    """, "run lookup path parameter")
    _block(branches["exportRun"].body[2:3], """
        run = pg_repo.get_analysis_run(tenant_id, parts[2])
    """, "export path parameter")
    review = [node for node in branches["reviewRun"].body if isinstance(node, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "run_obj" for t in node.targets)]
    _block(review, "run_obj = DEMO_FIXTURES_REPO.get_run(run_id)", "demo review path parameter")
    rows = []
    for operation in ("getRun", "getRunEvidence", "exportRun", "reviewRun", "createValuationRun", "createCatchmentRun"):
        required = operation in {"getRun", "getRunEvidence", "exportRun", "reviewRun"}
        location, key = ("path", "run_id") if required else ("header", "Idempotency-Key")
        spec, = operations[operation]["resolvedParameters"]
        _annotations(spec, {"in", "name", "required", "schema"})
        if (spec["in"], spec["name"]) != (location, key) or "default" in spec["schema"]:
            raise ValueError(f"Unsupported run parameter binding for {operation}")
        declared = spec.get("required", False)
        if type(declared) is not bool:
            raise ValueError(f"Invalid required run parameter for {operation}")
        expected = _constraint(spec["schema"])
        profiles = ("postgis", "demo") if required and operation != "exportRun" else ("postgis",)
        for profile in profiles:
            rows.append(
                f"({_field(profile, operation, key, False, required, '.string')}, "
                f"{_field(profile, operation, key, False, declared, expected)})"
            )
    return rows


def _catchment_fields(body: list[ast.stmt], operation: dict[str, Any], grid: tuple[int, int], add: Any) -> None:
    caps = _block(body[:9], """
        cutoff = body.get("cutoff_minutes", _CAP_cutoff)
        bridge_open = body.get("bridge_open", _CAP_bridge)
        geometry_mode = str(body.get("geometry_mode", _CAP_geometry))
        interpolation_mode = str(body.get("interpolation_mode", _CAP_interpolation))
        if interpolation_mode == _CAP_alias:
            interpolation_mode = _CAP_canonical
        if type(cutoff) is not int or not _CAP_minimum <= cutoff <= _CAP_maximum:
            self._send_json(400, {"error": "INVALID_CATCHMENT_CUTOFF"})
            return
        modes = _CAP_modes if pg_repo is not None else _CAP_demo_modes
        if type(bridge_open) is not bool or geometry_mode not in modes or interpolation_mode not in _CAP_interpolations:
            self._send_json(400, {"error": "INVALID_CATCHMENT_PARAMETERS"})
            return
        created_by = principal.actor_id
    """, "catchment guards")
    if not isinstance(profile := body[9], ast.If) or len(profile.body) != 5:
        raise ValueError("Unsupported PostGIS versus demo catchment branch")
    _expr(profile.test, "pg_repo is not None", "catchment request profile")
    _block(profile.body[:4], """
        site_a, site_b, release = (body.get(key) for key in ("site_a_id", "site_b_id", "release_id"))
        road_release = body.get("road_release_id")
        if not (isinstance(site_a, str) and site_a and isinstance(site_b, str) and site_b):
            self._send_json(400, {"error": "CATCHMENT_SITES_REQUIRED"})
            return
        if any(value is not None and (not isinstance(value, str) or not value) for value in (release, road_release)):
            self._send_json(400, {"error": "INVALID_CATCHMENT_RELEASE_ID"})
            return
    """, "PostGIS catchment identifier guards")
    if not isinstance(pg := profile.body[4], ast.Try):
        raise ValueError("Missing PostGIS catchment dispatch")
    _block(pg.body, """
        res = pg_repo.run_catchment(
            tenant_id=tenant_id, cutoff_minutes=cutoff, bridge_open=bridge_open,
            geometry_mode=geometry_mode, created_by=created_by, actor_role=principal.role,
            site_a_id=site_a, site_b_id=site_b, release_id=release,
            road_release_id=road_release, interpolation_mode=interpolation_mode,
            idempotency_key=self.headers.get("Idempotency-Key"),
        )
    """, "PostGIS catchment request inputs")
    stores = _block(profile.orelse[:1], """
        try:
            store_a = tuple(body.get("store_a", _CAP_store_a))
            store_b = tuple(body.get("store_b", _CAP_store_b))
            coordinates = [(int(store[0]), int(store[1])) for store in (store_a, store_b)]
            if any(
                not (0 <= row < len(DEFAULT_POPULATIONS) and 0 <= col < len(DEFAULT_POPULATIONS[0]))
                for row, col in coordinates
            ):
                raise ValueError(_CAP_bad_grid)
            res = compute_catchment_grid(
                cutoff_minutes=cutoff,
                store_a=coordinates[0],
                store_b=coordinates[1],
                bridge_open=bridge_open,
                geometry_mode=geometry_mode,
                interpolation_mode=interpolation_mode,
            )
        except (ValueError, TypeError, IndexError, OverflowError):
            self._send_json(400, {"error": _CAP_rejected})
            return
    """, "demo catchment coordinate coercions")
    options = _strings(caps["interpolations"], "interpolation choice")
    alias, normalized = (_value(caps[n], str, "interpolation alias") for n in ("alias", "canonical"))
    interpolation = operation["requestBody"]["content"]["application/json"]["schema"]["properties"]["interpolation_mode"]
    if (
        alias in options or normalized not in options
        or interpolation.get("description") != f"The legacy {alias} alias is normalized to {normalized}"
    ):
        raise ValueError("Unsupported catchment interpolation normalization")
    domain = {
        "site_a_id": (".minLength 1", None),
        "site_b_id": (".minLength 1", None),
        "release_id": (".nullableMinLength 1", None),
        "road_release_id": (".nullableMinLength 1", None),
        "cutoff_minutes": (_range(_value(caps["minimum"], int, "cutoff minimum"),
                                  _value(caps["maximum"], int, "cutoff maximum")),
                           _value(caps["cutoff"], int, "cutoff default")),
        "bridge_open": (".bool", _value(caps["bridge"], bool, "bridge default")),
        "geometry_mode": (_choices(caps["modes"], "geometry modes"), _value(caps["geometry"], str, "geometry default")),
        "interpolation_mode": (f".choices {_literal_strings((*options, alias))}",
                               _value(caps["interpolation"], str, "interpolation default")),
    }
    ignored = ("site_a_id", "site_b_id", "release_id", "road_release_id")
    demo_fields = {**domain, **{key: (".ignored", None) for key in ignored}}
    demo_fields["geometry_mode"] = (_choices(caps["demo_modes"], "demo geometry modes"), domain["geometry_mode"][1])
    rejected = _value(stores["rejected"], str, "demo catchment rejection code")
    if _value(stores["bad_grid"], str, "demo catchment grid violation") != rejected:
        raise ValueError("Demo grid rejection mapping differs from the conversion rejection")
    for key in ("store_a", "store_b"):
        base = _value(stores[key], list, "demo catchment coordinate default")
        if len(base) != 2 or any(type(coordinate) is not int for coordinate in base):
            raise ValueError("Unsupported demo catchment coordinate default")
        demo_fields[key] = (_coercion("tuple-first-two-int", grid=grid, rejected=rejected), base)
    add("createCatchmentRun", domain, optional_without_default=("release_id", "road_release_id"), demo=demo_fields)


def _other_fields(branches: dict[str, ast.If], repo: dict[str, list[ast.stmt]], nonblank: str, add: Any) -> None:
    export = _block(branches["exportRun"].body[:2], """
        if pg_repo is None:
            self._send_json(501, {"error": "EXPORT_REQUIRES_POSTGIS"})
            return
        if body.get("format", _CAP_default) != _CAP_format:
            self._send_json(400, {"error": "UNSUPPORTED_EXPORT_FORMAT"})
            return
    """, "export format guard")
    add("exportRun", {"format": (f".choices [{_q(_value(export['format'], str, 'export format'))}]",
                                _value(export["default"], str, "export default"))})

    review = _block(branches["reviewRun"].body[1:7], """
        run_id = parts[2]
        decision = body.get("decision", _CAP_decision)
        if decision not in _CAP_decisions:
            self._send_json(400, {"error": "INVALID_REVIEW_DECISION"})
            return
        comment = body.get("comment", _CAP_comment)
        if not isinstance(comment, str):
            self._send_json(400, {"error": "INVALID_REVIEW_COMMENT"})
            return
        reviewer_id = (
            principal.actor_id if principal.auth_mode in ("verified_jwt", "jwt")
            else str(body.get("reviewer_id") or principal.actor_id or _CAP_reviewer)
        )
    """, "review input guards")
    review_domain = {
        "decision": (_choices(review["decisions"], "review decisions"), _value(review["decision"], str, "decision default")),
        "comment": (".string", _value(review["comment"], str, "comment default")),
    }
    add("reviewRun", review_domain, demo={
        **review_domain,
        "reviewer_id": (_coercion("unsigned-truthy-str-or-actor"), _value(review["reviewer"], str, "demo reviewer fallback")),
    })
    decrypt = _block(branches["decryptPii"].body[:6], """
        access_reason = body.get("access_reason")
        reason = access_reason.strip() if isinstance(access_reason, str) else ""
        pii_role = next((role for role in ("PRIVACY_OFFICER", "LICENSED_APPRAISER") if role in principal.roles), None)
        if pii_role is None or len(reason) < _CAP_min:
            self._send_json(403, {"error": "PII_DECRYPT_FORBIDDEN", "message": _CAP_message})
            return
        parcel_id = body.get("parcel_pseudo_id", _CAP_demo_parcel if pg_repo is None else None)
        if not isinstance(parcel_id, str) or not _schema_nonblank(parcel_id):
            self._send_json(400, {"error": "PARCEL_ID_REQUIRED"})
            return
    """, "PII decrypt input guards")
    shred = _block(branches["shredPii"].body[3:6], """
        parcel_id = body.get("parcel_pseudo_id", _CAP_demo_parcel if pg_repo is None else None)
        shred_reason = body.get("reason", _CAP_demo_reason if pg_repo is None else None)
        if not isinstance(parcel_id, str) or not _schema_nonblank(parcel_id) or not isinstance(shred_reason, str) or len(shred_reason.strip()) < _CAP_min:
            self._send_json(400, {"error": "PARCEL_ID_AND_ERASURE_REASON_REQUIRED"})
            return
    """, "PII shred input guards")
    for operation, key, caps in (("decryptPii", "access_reason", decrypt), ("shredPii", "reason", shred)):
        minimum = _value(caps["min"], int, "reason length")
        if minimum < 1:
            raise ValueError("Unsupported PII reason limit")
        condition = f".trimmedMinLength {minimum}"
        domain = {"parcel_pseudo_id": (nonblank, None), key: (condition, None)}
        parcel = _value(caps["demo_parcel"], str, "demo parcel fallback")
        reason = _value(caps["demo_reason"], str, "demo reason fallback") if "demo_reason" in caps else None
        add(operation, domain, demo={"parcel_pseudo_id": (nonblank, parcel), key: (condition, reason)})

    nl = _block(branches["parseNaturalLanguageFilter"].body, """
        query_text = body.get("query_text", _CAP_default)
        if not isinstance(query_text, str):
            self._send_json(400, {"error": "INVALID_NL_QUERY_TEXT"})
            return
        self._send_checked_json("parseNaturalLanguageFilter", 200, translate_nl_to_dsl(query_text))
        return
    """, "natural-language filter request")
    query = {"query_text": (".string", _value(nl["default"], str, "query text default"))}
    add("parseNaturalLanguageFilter", query, demo=query)

    _block(branches["getVectorTile"].body[3:5], """
        query = parse_qs(parsed.query)
        try:
            release, region = query["release_id"][0], query["region_code"][0]
            tile = pg_repo.vector_tile(
                principal.tenant_id, release, region, parts[2], int(parts[3]), int(parts[4]), int(parts[5][:-4]),
            )
        except (KeyError, ValueError):
            self._send_json(400, {"error": "INVALID_TILE_PARAMETERS"})
            return
        except PermissionError:
            self._send_json(403, {"error": "TILE_NOT_ENTITLED"})
            return
    """, "tile parameter decoding")
    tile = _block(repo["vector_tile"][:2], """
        layers = _CAP_layers
        if layer not in layers or not _CAP_zlo <= z <= _CAP_zhi or not (_CAP_xlo <= x < 2**z and _CAP_ylo <= y < 2**z):
            raise ValueError("INVALID_TILE_PARAMETERS")
    """, "PostGIS tile coordinate guards")
    if not isinstance(layers := tile["layers"], ast.Dict) or any(key is None for key in layers.keys):
        raise ValueError("Unsupported tile layer table")
    add("getVectorTile", {
        "layer": (f".choices {_literal_strings(_value(k, str, 'tile layer') for k in layers.keys)}", None),
        "z": (_range(_value(tile["zlo"], int, "minimum z"), _value(tile["zhi"], int, "maximum z")), None),
        "x": (_range(_value(tile["xlo"], int, "minimum x"), None), None),
        "y": (_range(_value(tile["ylo"], int, "minimum y"), None), None),
        "release_id": (".string", None), "region_code": (".string", None),
    }, parameters=True)


_JS_TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\n]*|/\*[\s\S]*?\*/)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"""
    r"""|[A-Za-z_$][\w$]*|\d+|!==|===|<=|>=|\|\||&&|=>|\+=|[^\s]"""
)


def _tokens(js: str) -> list[str]:
    return [m[0] for m in _JS_TOKEN.finditer(js) if m["skip"] is None]


def _js_body(tokens: list[str], signature: str) -> list[str]:
    sig = _tokens(signature + " {")
    candidates = [index + len(sig) for index in range(len(tokens)) if tokens[index:index + len(sig)] == sig]
    if len(candidates) != 1:
        raise ValueError(f"Expected one BFF {signature}")
    start = candidates[0]
    level = 1
    for index in range(start, len(tokens)):
        level += (tokens[index] == "{") - (tokens[index] == "}")
        if level == 0:
            return tokens[start:index]
    raise ValueError(f"Unterminated BFF {signature}")


def _split(tokens: list[str], separator: str) -> list[list[str]]:
    result: list[list[str]] = [[]]
    for token in tokens:
        if token == separator:
            result.append([])
        else:
            result[-1].append(token)
    return result


def _js_literal(token: str) -> str:
    if not token.startswith('"') or not isinstance(value := json.loads(token), str):
        raise ValueError("Expected BFF string literal")
    return value


def _bff(source: str) -> tuple[list[str], list[str], str, str, str, int, str]:
    tokens = _tokens(source)
    sender = _js_body(tokens, "function sendJson(res, statusCode, data)")
    if sender != _tokens("""
        const payload = typeof data === "string" ? data : JSON.stringify(data);
        res.writeHead(statusCode, {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": Buffer.byteLength(payload),
            "Cache-Control": "no-store",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers":
              "Content-Type, Authorization, X-Tenant-Id, Idempotency-Key, X-Actor-Role, X-Actor-Id",
        });
        res.end(payload);
    """):
        raise ValueError("Unsupported BFF JSON reply writer")
    selector = _js_body(tokens, "function isApiPath(pathname)")
    if selector[:2] != ["return", "("] or selector[-2:] != [")", ";"]:
        raise ValueError("Unsupported BFF path predicate")
    routes = []
    for part in _split(selector[2:-2], "||"):
        match part:
            case ["pathname", "===", path]:
                routes.append(".exact " + _literal_strings(_parts(_js_literal(path))))
            case ["pathname", ".", "startsWith", "(", path, ")"]:
                prefix = _js_literal(path)
                if not prefix.endswith("/"):
                    raise ValueError("BFF prefix must be segment-delimited")
                routes.append(".prefix " + _literal_strings(_parts(prefix[:-1])))
            case _:
                raise ValueError("Unsupported BFF API path test")

    body = _js_body(tokens, "export function createBffServer(options = {})")
    prefix = _tokens("""
        let upstreamPromise = null;
        let resolvedUpstream = null;
        async function getUpstream() {
            if (!upstreamPromise) {
                upstreamPromise = createManagedPythonUpstream(options.upstreamUrl).then((up) => {
                    resolvedUpstream = up;
                    return up;
                });
            }
            return upstreamPromise;
        }
        const server = http.createServer(async (req, res) => {
    """)
    if body[:len(prefix)] != prefix:
        raise ValueError("Unsupported BFF upstream binding")
    callback = _js_body(body, "http.createServer(async (req, res) =>")
    boundary = _tokens("let filePath = null;")
    positions = [i for i in range(len(callback)) if callback[i:i + len(boundary)] == boundary]
    if len(positions) != 1:
        raise ValueError("Unsupported BFF proxy/static boundary")
    proxy = callback[:positions[0]]
    template = _tokens("""
        const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
        const pathname = url.pathname;
        if (req.method === PREFLIGHT) {
            sendJson(res, 200, { ok: true });
            return;
        }
        if (isApiPath(pathname)) {
            try {
                const upstream = await getUpstream();
                const targetUrl = `${upstream.baseUrl}${pathname}${url.search || ""}`;
                const forwardHeaders = { Accept: "application/json", };
                for (const headerName of [ HEADERS ]) {
                    if (req.headers[headerName] !== undefined) {
                        forwardHeaders[headerName] = String(req.headers[headerName]);
                    }
                }
                const fetchInit = { method: req.method, headers: forwardHeaders, };
                if (req.method !== "GET" && req.method !== "HEAD") {
                    fetchInit.body = await readRawBody(req);
                }
                const upstreamRes = await fetch(targetUrl, fetchInit);
                const contentType = upstreamRes.headers.get("content-type");
                if (contentType === MIME) {
                    const bytes = Buffer.from(await upstreamRes.arrayBuffer());
                    res.writeHead(upstreamRes.status, {
                        "Content-Type": contentType,
                        "Content-Length": bytes.length,
                        "Cache-Control": CACHE,
                    });
                    res.end(bytes);
                    return;
                }
                const bodyText = await upstreamRes.text();
                sendJson(res, upstreamRes.status, bodyText);
                return;
            } catch (err) {
                if (err instanceof BodyTooLargeError) {
                    sendJson(res, 413, { error: "PAYLOAD_TOO_LARGE" });
                    return;
                }
                sendJson(res, 502, {
                    error: UPSTREAM_ERROR,
                    message: err instanceof Error ? err.message : String(err),
                });
                return;
            }
        }
    """)
    start = template.index("HEADERS")
    if proxy[start - 1:start] != ["["]:
        raise ValueError("Unsupported BFF forwarded header list")
    header_end = proxy.index("]", start)
    headers = [_js_literal(group[0]) for group in _split(proxy[start:header_end], ",") if len(group) == 1]
    if _tokens(", ".join(map(_q, headers)) + ",") != proxy[start:header_end]:
        raise ValueError("Unsupported BFF forwarded header list")
    normalized = proxy[:start] + ["HEADERS"] + proxy[header_end:]
    values = {}
    for marker in ("PREFLIGHT", "MIME", "CACHE", "UPSTREAM_ERROR"):
        index = template.index(marker)
        values[marker] = _js_literal(normalized[index])
        normalized[index] = marker
    if normalized != template:
        raise ValueError("Unsupported BFF forwarding or response transformation")
    limit = [index for index, value in enumerate(tokens) if value == "MAX_BODY_BYTES"
             and tokens[index - 1] == "const"]
    if len(limit) != 1:
        raise ValueError("Expected one BFF body limit")
    i = limit[0]
    if tokens[i + 1:i + 6:2] != ["=", "*", ";"]:
        raise ValueError("Unsupported BFF limit expression")
    maximum = int(tokens[i + 2]) * int(tokens[i + 4])
    body = _js_body(tokens, "function readRawBody(req)")
    if body != _tokens("""
        return new Promise((resolve, reject) => {
            const chunks = [];
            let bytes = 0;
            req.on("data", (chunk) => {
                if (bytes > MAX_BODY_BYTES) return;
                bytes += chunk.length;
                if (bytes > MAX_BODY_BYTES) {
                    chunks.length = 0;
                    reject(new BodyTooLargeError());
                } else {
                    chunks.push(chunk);
                }
            });
            req.on("end", () => {
                if (bytes <= MAX_BODY_BYTES) resolve(Buffer.concat(chunks, bytes));
            });
            req.on("error", reject);
        });
    """):
        raise ValueError("Unsupported BFF byte counting")
    return routes, headers, values["PREFLIGHT"], values["MIME"], values["CACHE"], maximum, values["UPSTREAM_ERROR"]


def _schema_at(doc: dict[str, Any], operation: dict[str, Any], status: int, mime: str = "application/json") -> Any:
    spec = _resolve(doc, operation["responses"][str(status)])
    if "content" not in spec:
        return None
    return _resolve(doc, spec["content"][mime]["schema"])


def _success_loader(source: str) -> None:
    nodes = ast.parse(source).body
    if isinstance(nodes[0], ast.Expr) and isinstance(nodes[0].value, ast.Constant):
        nodes = nodes[1:]
    loader = nodes[-1]
    if not isinstance(loader, ast.FunctionDef) or loader.name != "response_validators":
        raise ValueError("Missing response schema loader")
    _block(nodes[:-1], """
        from functools import lru_cache
        from pathlib import Path
        import yaml
        from jsonschema import Draft202012Validator
        from referencing import Registry
        _CONTRACTS = ("openapi-gis-v1.yaml", "openapi-cp-v1.yaml")
        _CONTRACT_DIR = Path(__file__).resolve().parents[1] / "contracts"
    """, "response schema sources")
    if len(loader.decorator_list) != 1 or ast.unparse(loader.args):
        raise ValueError("Unsupported response schema loader signature")
    _expr(loader.decorator_list[0], "lru_cache(maxsize=1)", "response schema cache")
    _block(loader.body, """
        validators = {}
        for filename in _CONTRACTS:
            doc = yaml.safe_load((_CONTRACT_DIR / filename).read_text(encoding="utf-8"))
            for path in doc["paths"].values():
                for method in ("get", "post"):
                    if method not in path:
                        continue
                    operation = path[method]
                    for status, response in operation["responses"].items():
                        if not 200 <= int(status) < 300:
                            continue
                        content = response["content"]
                        if tuple(content) == ("application/vnd.mapbox-vector-tile",):
                            continue
                        schema = {**content["application/json"]["schema"], "components": doc["components"]}
                        key = (operation["operationId"], int(status))
                        if key in validators:
                            raise ValueError(f"Duplicate success response schema: {key}")
                        Draft202012Validator.check_schema(schema)
                        validators[key] = Draft202012Validator(schema, registry=Registry())
        return validators
    """, "response schema registration")


def _success_responses(
    source: str, operations: dict[str, dict[str, Any]], docs: dict[str, dict[str, Any]],
    branches: dict[str, ast.If], methods: dict[str, list[ast.stmt]],
) -> tuple[list[str], list[str], list[str]]:
    imports = [node for node in ast.parse(source).body if isinstance(node, ast.ImportFrom) and
               node.module == "api.response_contract"]
    _block(imports, "from api.response_contract import response_validators", "response schema loader import")
    _block(methods["_send_checked_json"], """
        validator = response_validators().get((operation, status_code))
        try:
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError):
            body = None
        if validator is None or body is None or not validator.is_valid(json.loads(body)):
            self.log_error("JSON response violates the contract: %s", operation)
            self._send_json(500, {"error": "RESPONSE_CONTRACT_VIOLATION"})
            return
        self._send_json_bytes(status_code, body)
    """, "checked JSON reply")
    _block(methods["_send_json"], """
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_json_bytes(status_code, body)
    """, "JSON error serialization")
    _block(methods["_send_json_bytes"], """
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Tenant-Id, Idempotency-Key, X-Actor-Role, X-Actor-Id",
        )
        self.end_headers()
        self.wfile.write(body)
    """, "JSON reply writer")
    mapping, sites, fallbacks = [], [], []
    for operation, spec in operations.items():
        for status, response in spec["responses"].items():
            if re.fullmatch(r"2[0-9]{2}", status) is None:
                continue
            content = response["content"]
            if operation == "getVectorTile" and tuple(content) == ("application/vnd.mapbox-vector-tile",):
                continue
            if tuple(content) != ("application/json",):
                raise ValueError(f"Unknown documented success representation: {operation} {status}")
            schema = {**content["application/json"]["schema"], "components": docs[operation]["components"]}
            serialized = json.dumps(schema, sort_keys=True, ensure_ascii=False, allow_nan=False)
            digest = hashlib.sha256(serialized.encode()).hexdigest()
            mapping.append(f"⟨⟨{_q(operation)}, {status}⟩, {_q(digest)}⟩")

        for call in ast.walk(branches[operation]):
            if not isinstance(call, ast.Call):
                continue
            match ast.unparse(call.func):
                case "self._send_checked_json":
                    args = _expr(call, "self._send_checked_json(_CAP_name, _CAP_status, _CAP_payload)", "success site")
                    intended = _value(args["name"], str, "operation name")
                    seen = _value(args["status"], int, "success status")
                    if operation in {"getRun", "getRunEvidence"} and intended != operation:
                        # The exact shared run/evidence split is checked in _api_routes.
                        continue
                    sites.append(f"⟨{_q(operation)}, ⟨{_q(intended)}, {seen}⟩⟩")
                case "self._send_json":
                    status = _value(call.args[0], int, "unchecked response status")
                    if not 400 <= status <= 599:
                        raise ValueError(f"Unchecked JSON reply in {operation}")
                case "self._send_json_bytes" | "self.send_response" | "self.wfile.write" if operation != "getVectorTile":
                    raise ValueError(f"Unchecked response transport in {operation}")
        if operation != "getVectorTile":
            fallback = _object_schema(_schema_at(docs[operation], spec, 500))
            actual = _object([("error", '.strings ["RESPONSE_CONTRACT_VIOLATION"]')])
            fallbacks.append(f"⟨{_q(operation)}, 500, {actual}, {fallback}⟩")
    return mapping, sites, fallbacks


def _wire_schema(schema: dict[str, Any]) -> str:
    kind = schema.get("type")
    _annotations(schema, {"type", "const", "enum", "items"})
    if "const" in schema and "enum" not in schema:
        value = schema["const"]
        if value is False or value is True:
            if kind in (None, "boolean"):
                return f".bool {str(value).lower()}"
        if isinstance(value, str) and kind in (None, "string"):
            return f".strings [{_q(value)}]"
        raise ValueError("Unsupported wire constant")
    if "enum" in schema and kind in (None, "string"):
        return f".strings {_literal_strings(schema['enum'])}"
    if kind == ["string", "null"]:
        return ".nullableText"
    if kind in ("string", "null", "array"):
        return {"string": ".text", "null": ".null", "array": ".array"}[kind]
    raise ValueError(f"Unsupported wire projection: {schema}")


def _object_schema(spec: dict[str, Any]) -> str:
    _annotations(spec, {"type", "properties", "required", "additionalProperties"})
    if spec["type"] != "object" or type(open_fields := spec.get("additionalProperties", True)) is not bool:
        raise ValueError("Unsupported object projection")
    required = _literal_strings(spec.get("required", []))
    props = [(key, _wire_schema(schema)) for key, schema in spec["properties"].items()]
    return f"⟨{required}, {_object(props)}, {str(open_fields).lower()}⟩"


def _object(fields: Iterable[tuple[str, str]]) -> str:
    return _list(f"({_q(name)}, {wire})" for name, wire in fields)


def _dict(node: ast.AST) -> dict[str, ast.AST]:
    if not isinstance(node, ast.Dict) or any(key is None for key in node.keys):
        raise ValueError("Expected explicit response projection")
    keys = [_value(key, str, "response field name") for key in node.keys]
    if len(set(keys)) != len(keys):
        raise ValueError("Duplicate response field")
    return dict(zip(keys, node.values, strict=True))


def _literal_wire(node: ast.AST) -> str:
    match node:
        case ast.JoinedStr():
            return ".text"
        case ast.Call(func=ast.Name(id="str"), args=[ast.Name(id="exc")], keywords=[]):
            return ".text"
        case ast.Constant(value=bool(value)):
            return f".bool {str(value).lower()}"
        case ast.Constant(value=str(value)):
            return f".strings [{_q(value)}]"
        case ast.Constant(value=None):
            return ".null"
        case _:
            raise ValueError("Unsupported literal response value")


def _literal_errors(statements: list[ast.stmt]) -> Iterable[tuple[int, dict[str, ast.AST]]]:
    for stmt in statements:
        for node in ast.walk(stmt):
            match node:
                case ast.Call(func=ast.Attribute(value=ast.Name(id="self"), attr="_send_json"),
                              args=[ast.Constant(value=int(status)), ast.Dict() as payload], keywords=[]):
                    if status >= 400:
                        fields = _dict(payload)
                        if "error" not in fields or isinstance(fields["error"], ast.Constant):
                            yield status, fields


def _principal_errors(
    source: str, methods: dict[str, list[ast.stmt]], branches: dict[str, ast.If],
) -> dict[str, list[tuple[int, str]]]:
    module = ast.parse(source)
    exc = _member(module.body, ast.ClassDef, "PrincipalAuthError")
    _block(_member(exc.body, ast.FunctionDef, "__init__").body, """
        super().__init__(message)
        self.status_code = status_code
        self.message = message
    """, "principal error field bindings")
    properties = [member for member in exc.body if isinstance(member, ast.FunctionDef) and member.name == "error_code"]
    if len(properties) != 1 or [_shape(d) for d in properties[0].decorator_list] != [_shape(ast.Name(id="property", ctx=ast.Load()))]:
        raise ValueError("Expected one principal error code property")
    _block(properties[0].body, """
        return self.message.split(":", 1)[0].strip() if ":" in self.message else "AUTH_FAILED"
    """, "principal error code projection")
    _block(methods["_principal"], """
        try:
            principal = authenticate_principal(
                headers=dict(self.headers.items()), body=body, query=query, require_tenant=not platform
            )
        except PrincipalAuthError as exc:
            self._send_json(exc.status_code, {"error": exc.error_code, "message": exc.message})
            return None
        if roles and principal.auth_mode != "local_demo" and principal.roles.isdisjoint(roles):
            self._send_json(403, {"error": "ROLE_FORBIDDEN"})
            return None
        return principal
    """, "HTTP principal error response")
    for operation in ("registerTenant", "listTenants"):
        _block(branches[operation].body[:1], """
            if self._principal(roles={"PLATFORM_ADMIN"}, platform=True) is None:
                return
        """, "control-plane principal boundary")
    functions = [_member(module.body, ast.FunctionDef, name) for name in ("verify_signed_jwt", "authenticate_principal")]
    errors: list[tuple[int, str]] = []
    for function in functions:
        for node in ast.walk(function):
            match node:
                case ast.Raise(exc=ast.Call(func=ast.Name(id="PrincipalAuthError"), args=[status, message], keywords=[])):
                    match message:
                        case ast.Constant(value=str(prefix)) | ast.JoinedStr(values=[ast.Constant(value=str(prefix)), *_]):
                            code, delimiter, _ = prefix.partition(":")
                            if delimiter and re.fullmatch(r"[A-Z_]+", code):
                                errors.append((_value(status, int, "principal error status"), code))
                                continue
                    raise ValueError("Unsupported principal error code")
    if not errors:
        raise ValueError("Missing explicit principal errors")
    result = {}
    for operation in branches.keys() - {"health", "ready"}:
        platform = operation in {"registerTenant", "listTenants"}
        result[operation] = [
            (status, code) for status, code in dict.fromkeys(errors)
            if not platform or status != 403 or code not in {"PRINCIPAL_HEADER_BODY_MISMATCH", "TENANT_CONTEXT_MISSING"}
        ]
    return result


def _declared_response(
    operations: dict[str, dict[str, Any]], docs: dict[str, dict[str, Any]], branches: dict[str, ast.If],
    methods: dict[str, list[ast.stmt]], backend: ast.Try, principal: dict[str, list[tuple[int, str]]],
) -> list[str]:
    entries = []
    for operation, spec in operations.items():
        branch = branches[operation]
        doc = docs[operation]
        method = spec["httpMethod"]
        replies = [*branch.body, *methods["_backend_available"]]
        if method == "POST":
            replies.append(backend)
        replies.extend(methods[f"do_{method}"])
        for status, fields in _literal_errors(replies):
            if str(status) not in spec["responses"]:
                raise ValueError(f"Undeclared fixed response status {status} for {operation}")
            schema = _schema_at(doc, spec, status)
            if schema is not None:
                actual = _object((key, _literal_wire(value)) for key, value in fields.items())
                entries.append(f"⟨{_q(operation)}, {status}, {actual}, {_object_schema(schema)}⟩")
        principal_codes: dict[int, list[str]] = {}
        for status, code in principal[operation]:
            principal_codes.setdefault(status, []).append(code)
        for status, codes in principal_codes.items():
            schema = _schema_at(doc, spec, status)
            if schema is not None:
                actual = _object([("error", f".strings {_literal_strings(codes)}"), ("message", ".text")])
                entries.append(f"⟨{_q(operation)}, {status}, {actual}, {_object_schema(schema)}⟩")
        if operation in {"listTenants", "registerTenant"}:
            schema = _schema_at(doc, spec, 403)
            actual = _object([("error", '.strings ["ROLE_FORBIDDEN"]')])
            entries.append(f"⟨{_q(operation)}, 403, {actual}, {_object_schema(schema)}⟩")
    return list(dict.fromkeys(entries))


def _shred_projections(
    branches: dict[str, ast.If], repo: dict[str, list[ast.stmt]], demo: dict[str, list[ast.stmt]], ddl: str,
) -> list[str]:
    shred = branches["shredPii"].body
    _block(shred[-2:], 'self._send_checked_json("shredPii", 200, shred_res)\nreturn', "erasure response delegation")
    _block(shred[6].body, """
        if pg_repo is not None:
            shred_res = pg_repo.shred_pii(
                tenant_id=tenant_id, parcel_pseudo_id=parcel_id, actor_id=principal.actor_id,
                actor_role=effective_role, reason=shred_reason,
            )
        else:
            shred_res = DEMO_FIXTURES_REPO.shred_parcel_pii(
                tenant_id=tenant_id, parcel_pseudo_id=parcel_id, actor_id=principal.actor_id,
                actor_role=effective_role, reason=shred_reason,
            )
    """, "erasure output input binding")
    _block(repo["_audit_pii"][:1], 'audit_id = f"aud-{uuid4().hex}"', "PostGIS audit ID construction")
    _block(repo["_audit_pii"][-1:], "return audit_id", "PostGIS audit ID return")
    _block(repo["_lock_pii"][-1:], "return row[0], row[1], row[2], row[3]", "stored erasure request ID position")
    lock_sql = _block(repo["_lock_pii"][:1], """
        row = conn.execute(_CAP_sql, (tenant_id, parcel)).fetchone()
    """, "stored erasure request ID query")["sql"]
    if not re.fullmatch(
        r"\s*SELECT key_vault_kid, aead_ciphertext_b64, shredded_at IS NOT NULL, shred_request_audit_id"
        r"\s+FROM owner_pii\.parcel_owner_vault WHERE tenant_id = %s AND parcel_pseudo_id = %s FOR UPDATE\s*",
        _value(lock_sql, str, "erasure lock SQL"),
    ) or not re.search(r"\bADD\s+COLUMN\s+shred_request_audit_id\s+TEXT\b", ddl, re.IGNORECASE):
        raise ValueError("Unsupported stored erasure request ID type")
    body = repo["shred_pii"]
    if len(body) != 3 or not isinstance(conn := body[1], ast.With) or len(conn.body) != 3:
        raise ValueError("Unsupported erasure transaction structure")
    request, complete = conn.body[1:]
    if not isinstance(request, ast.With) or not isinstance(complete, ast.With):
        raise ValueError("Unsupported erasure audit bindings")
    _block(request.body[1:4], """
        key_id, _, shredded, request_audit_id = self._lock_pii(conn, tenant_id, parcel_pseudo_id)
        if shredded:
            raise PiiShreddedError(_CAP_message)
        if request_audit_id is None:
            request_audit_id = self._audit_pii(conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, _CAP_reason)
            conn.execute(_CAP_sql, (request_audit_id, tenant_id, parcel_pseudo_id))
    """, "erasure request audit ID")
    _block(complete.body[-1:], """
        audit_id = self._audit_pii(conn, tenant_id, parcel_pseudo_id, actor_id, actor_role, _CAP_reason)
    """, "erasure completion audit ID")
    _block(demo["shred_parcel_pii"][-3:-2], """
        audit_id = f"shred-{len(self.pii_audit_logs) + 1:03d}"
    """, "demo erasure audit ID")
    result = []
    for repository, name in ((repo, "shred_pii"), (demo, "shred_parcel_pii")):
        node = _block(repository[name][-1:], "return _CAP_projection", "erasure projection")["projection"]
        fields = []
        for key, value in _dict(node).items():
            if key in {"parcel_pseudo_id", "audit_id", "request_audit_id"}:
                if key == "request_audit_id" and repository is demo:
                    raise ValueError("Unexpected demo erasure request ID")
                _expr(value, key, "erasure response binding")
                wire = ".text"
            else:
                wire = _literal_wire(value)
            fields.append((key, wire))
        result.append(_object(fields))
    return result


def _audit_projections(
    branches: dict[str, ast.If], repo: dict[str, list[ast.stmt]], demo: dict[str, list[ast.stmt]], ddl: str,
) -> tuple[list[str], list[str]]:
    body = branches["listTenantAudit"].body
    p = _block(body[-2:-1], """
        if pg_repo is not None:
            logs = pg_repo.get_audit_logs(principal.tenant_id)
            self._send_checked_json("listTenantAudit", 200, logs)
        else:
            self._send_checked_json("listTenantAudit", 200, _CAP_demo)
    """, "audit response delegation")
    demo_scope = {
        "reviews": 'DEMO_FIXTURES_REPO.reviews',
        "pii_audit_logs": 'DEMO_FIXTURES_REPO.pii_audit_logs',
    }
    demo_arrays = []
    for key, value in _dict(p["demo"]).items():
        rows = demo_scope[key]
        _expr(value, f'[r for r in {rows} if not principal.tenant_id or r["tenant_id"] == principal.tenant_id]',
              "demo audit row projection")
        demo_arrays.append((key, ".array"))

    body = repo["get_audit_logs"]
    if len(body) != 1 or not isinstance(conn := body[0], ast.With) or len(conn.body) != 6:
        raise ValueError("Unsupported PostGIS audit projection layout")
    details = _block(conn.body[1:], """
        rev_rows = conn.execute(_CAP_review_sql, (tenant_id,)).fetchall()
        pii_rows = conn.execute(_CAP_pii_sql, (tenant_id,)).fetchall()
        reviews_list = [_CAP_review for r in rev_rows]
        pii_list = [_CAP_pii for r in pii_rows]
        return _CAP_projection
    """, "PostGIS audit response")
    if not re.search(r"(?is)CREATE\s+TABLE\s+gis_audit\.ledger_outbox\s*\([^;]*\btransaction_id\s+TEXT\b", ddl):
        raise ValueError("Unsupported Ledger transaction ID type")
    pairs = [
        ("review", "r.review_id, r.tenant_id, r.run_id, r.created_by, r.reviewer_id, r.decision, r.comment, r.reviewed_at", 8),
        ("pii", "p.audit_id, p.tenant_id, p.parcel_pseudo_id, p.actor_id, p.actor_role, p.access_reason, p.accessed_at", 7),
    ]
    items = []
    for name, select_prefix, index in pairs:
        sql = " ".join(_value(details[f"{name}_sql"], str, "audit projection SQL").split())
        select = re.fullmatch(
            rf"SELECT {re.escape(select_prefix)}, CASE WHEN o\.verified_at IS NOT NULL THEN '([^']+)' "  # noqa: S608
            r"WHEN o\.transaction_id IS NOT NULL THEN '([^']+)' WHEN o\.event_id IS NOT NULL THEN '([^']+)' "
            r"ELSE '([^']+)' END, CASE WHEN o\.verified_at IS NOT NULL THEN o\.transaction_id END "
            r"FROM .* LEFT JOIN gis_audit\.ledger_outbox o .*",
            sql,
        )
        if select is None:
            raise ValueError("Unsupported Ledger audit projection")
        mapped = []
        for key, node in _dict(details[name]).items():
            if key == "ledger_anchor_status":
                _expr(node, f"r[{index}]", "Ledger status column")
                wire = f".strings {_literal_strings(select.groups())}"
            elif key == "ledger_transaction_id":
                _expr(node, f"r[{index + 1}]", "Ledger transaction column")
                wire = ".nullableText"
            elif key == "ledger_receipt_id":
                wire = _literal_wire(node)
            else:
                wire = ".unknown"
            mapped.append((key, wire))
        items.append(_object(mapped))

    arrays = []
    for key, node in _dict(details["projection"]).items():
        rows = "reviews_list" if key in {"reviews", "review_logs"} else "pii_list"
        _expr(node, rows, "audit array binding")
        arrays.append((key, ".array"))

    demo_review = _block(branches["reviewRun"].body[-5:-4], "review_entry = _CAP_review",
                         "demo review audit row")["review"]
    _block(branches["reviewRun"].body[-4:-3], "DEMO_FIXTURES_REPO.reviews.append(review_entry)", "demo review audit writer")
    demo_decrypt = _block(demo["decrypt_parcel_pii"][-3:-1], """
        audit_entry = _CAP_entry
        self.pii_audit_logs.append(audit_entry)
    """, "demo PII access audit writer")["entry"]
    demo_shred = _block(demo["shred_parcel_pii"][-2:-1], "self.pii_audit_logs.append(_CAP_entry)",
                        "demo PII erasure audit writer")["entry"]
    for node in (demo_review, demo_decrypt, demo_shred):
        fields = _dict(node)
        items.append(_object((key, _literal_wire(val) if key.startswith("ledger_") else ".unknown")
                             for key, val in fields.items()))
    return [_object(arrays), _object(demo_arrays)], items


def _responses(
    operations: dict[str, dict[str, Any]], docs: dict[str, dict[str, Any]], branches: dict[str, ast.If],
    methods: dict[str, list[ast.stmt]], parser: ast.Try, repo: dict[str, list[ast.stmt]],
    demo: dict[str, list[ast.stmt]], principal: dict[str, list[tuple[int, str]]], ledger: str, erasure: str,
    upstream_error: str,
) -> tuple[list[str], str, str, str, str]:
    rows = _declared_response(operations, docs, branches, methods, parser, principal)
    bff_failure = _object([("error", f".strings [{_q(upstream_error)}]"), ("message", ".text")])
    for operation, spec in operations.items():
        schema = _schema_at(docs[operation], spec, 502)
        rows.append(f"⟨{_q(operation)}, 502, {bff_failure}, {_object_schema(schema)}⟩")
    shred_spec = _object_schema(_schema_at(docs["shredPii"], operations["shredPii"], 200))
    for actual in _shred_projections(branches, repo, demo, erasure):
        rows.append(f"⟨\"shredPii\", 200, {actual}, {shred_spec}⟩")

    audit = _schema_at(docs["listTenantAudit"], operations["listTenantAudit"], 200)
    arrays, items = _audit_projections(branches, repo, demo, ledger)
    rows.extend(f"⟨\"listTenantAudit\", 200, {actual}, {_object_schema(audit)}⟩" for actual in arrays)
    anchor = docs["listTenantAudit"]["components"]["schemas"]["AuditAnchor"]
    for key, item in (("reviews", "ReviewAudit"), ("pii_audit_logs", "PiiAccessAudit")):
        if (audit["properties"][key]["items"] != {"$ref": f"#/components/schemas/{item}"}
                or docs["listTenantAudit"]["components"]["schemas"][item]["$ref"] != "#/components/schemas/AuditAnchor"):
            raise ValueError("Missing nested audit anchor constraints")
        rows.extend(f"⟨{_q('listTenantAudit.' + key)}, 200, {actual}, {_object_schema(anchor)}⟩" for actual in items)

    tile = operations["getVectorTile"]["responses"]["200"]
    if len(tile["content"]) != 1 or len(tile["headers"]) != 1:
        raise ValueError("Unsupported tile response metadata")
    mime, = tile["content"]
    _annotations(binary := tile["content"][mime]["schema"], {"type", "format"})
    if binary["type"] != "string" or binary["format"] != "binary":
        raise ValueError("Unsupported tile response type")
    _annotations(cache := tile["headers"]["Cache-Control"]["schema"], {"type", "const"})
    if cache["type"] != "string":
        raise ValueError("Unsupported tile cache-control type")
    api_tile = _block(branches["getVectorTile"].body[-7:], """
        self.send_response(200)
        self.send_header("Content-Type", _CAP_mime)
        self.send_header("Cache-Control", _CAP_cache)
        self.send_header("Content-Length", str(len(tile)))
        self.end_headers()
        self.wfile.write(tile)
        return
    """, "API tile wire response")
    vector = repo["vector_tile"]
    if not isinstance(query := vector[-1], ast.With):
        raise ValueError("Unsupported PostGIS tile result")
    _block(query.body[-1:], "return bytes(row[1])", "PostGIS binary tile projection")
    return (list(dict.fromkeys(rows)), mime, cache["const"],
            _value(api_tile["mime"], str, "API tile media type"), _value(api_tile["cache"], str, "API tile cache header"))


def render(root: Path) -> str:
    def read(path: str) -> str:
        return (root / path).read_text(encoding="utf-8")

    def checked(paths: tuple[str, ...], load: Any, *args: Any) -> Any:
        try:
            return load(*args)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, SyntaxError, yaml.YAMLError) as exc:
            raise ValueError(f"{', '.join(paths)}: {exc}") from exc

    docs, operations, routes = {}, {}, []
    for source in (GIS, CP):
        doc, spec, declared = checked((source,), _openapi, read(source))
        if (
            "If no required fields remain after applying x-demo-request, the caller may omit the request body; "
            "the API treats it as {}." not in " ".join(doc["info"]["description"].split())
        ):
            raise ValueError(f"{source}: Missing demo empty-body contract")
        if operations.keys() & spec.keys():
            raise ValueError(f"Duplicate operation in {source}")
        docs.update(dict.fromkeys(spec, doc))
        operations.update(spec)
        routes.extend(declared)
    expected_ops = _HANDLERS.keys() | {"getRunEvidence"}
    if operations.keys() != expected_ops:
        raise ValueError("OpenAPI operation set changed; review scope and runtime bindings")
    # Aliases are declared in prose, and readiness/liveness are runtime probes.
    routes.extend([
        _route("POST", "/v1/valuations/runs", "createValuationRun"),
        _route("POST", "/v1/catchments/runs", "createCatchmentRun"),
        _route("GET", "/cp/v1/tenants", "listTenants"),
        _route("POST", "/cp/v1/tenants", "registerTenant"),
        _route("GET", "/healthz", "health"),
        _route("GET", "/readyz", "ready"),
    ])
    api_source = read(API)
    methods = checked((API,), _methods, api_source, "GisApiHandler",
                      ("_get", "_post", "do_GET", "do_POST", "_backend_available", "_principal",
                       "_send_json", "_send_json_bytes", "_send_checked_json"))
    runtime, branches, parser = checked((API,), _api_routes, methods)
    post_limit = checked((API,), _post_body_limit, parser)
    proxy, headers, preflight, bff_mime, bff_cache, proxy_limit, upstream_error = checked((BFF,), _bff, read(BFF))
    repo = checked((POSTGIS,), _methods, read(POSTGIS), "PostGISRepository",
                   ("vector_tile", "_audit_pii", "_lock_pii", "shred_pii", "get_audit_logs"))
    demo = checked((DEMO,), _methods, read(DEMO), "DemoFixturesRepository",
                   ("shred_parcel_pii", "decrypt_parcel_pii"))
    grid = checked((GRID,), _demo_grid, read(GRID))
    fields, bodies = checked((GIS, CP, API, POSTGIS, GRID), _request_fields, operations, branches, repo, api_source, grid)
    principal = checked((PRINCIPAL, API), _principal_errors, read(PRINCIPAL), methods, branches)
    rows, spec_mime, spec_cache, api_mime, api_cache = checked(
        (GIS, CP, API, POSTGIS, DEMO, LEDGER, ERASURE), _responses,
        operations, docs, branches, methods, parser, repo, demo, principal, read(LEDGER), read(ERASURE), upstream_error,
    )
    checked((RESPONSE_VALIDATORS,), _success_loader, read(RESPONSE_VALIDATORS))
    success_schemas, success_sites, rejects = checked(
        (API, GIS, CP), _success_responses, api_source, operations, docs, branches, methods,
    )
    fields.extend(checked((API, GIS, CP), _run_parameters, operations, branches))
    declarations = [
        f"-- {GIS}, {CP}: OpenAPI paths and projected request/response schemas",
        f"private def declaredRoutes : List Route := {_list(routes)}",
        f"-- {API}: ordered runtime routing branches",
        f"private def runtimeRoutes : List Route := {_list(runtime)}",
        f"-- {BFF}: proxy classification, preflight, and forwarding",
        f"private def proxyRoutes : List ProxyRoute := {_list(proxy)}",
        f"private def forwardedHeaders : List String := {_literal_strings(headers)}",
        f"private def apiPostLimit : Nat := {post_limit}",
        f"private def proxyPostLimit : Nat := {proxy_limit}",
        f"private def preflightMethod : String := {_q(preflight)}",
        "private def requestFields : List (Field × Field) :=\n  [" + ",\n   ".join(fields) + "]",
        f"private def requestBodies : List BodyRule := {_list(bodies)}",
        "private def apiMissingBody : List (String × FieldValue) := []",  # _post_body_limit checks the exact b"{}" fallback.
        "private def responseProjections : List Projection :=\n  [" + ",\n   ".join(rows + rejects) + "]",
        f"private def successSchemas : List SuccessSchema := {_list(success_schemas)}",
        f"private def successSites : List SuccessSite := {_list(success_sites)}",
        *(f"private def {name} : String := {_q(value)}" for name, value in (
            ("contractTileMime", spec_mime), ("contractTileCache", spec_cache), ("apiTileMime", api_mime),
            ("apiTileCache", api_cache), ("proxyTileMime", bff_mime), ("proxyTileCache", bff_cache),
        )),
    ]
    template = read(VERIFIER)
    if template.count(MARKER) != 1:
        raise ValueError("Expected one API proof insertion point")
    return template.replace(MARKER, "\n".join(declarations))
