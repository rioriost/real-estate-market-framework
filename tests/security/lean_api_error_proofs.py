"""Translate the documented HTTP error surface without executing the API.

The route and JSON parser bindings use the API contract extractor. Local
exception order and dynamic code filters are checked at their call sites;
repository/domain raises supply the business codes the filters must preserve.
Native Python/JS exception, string, and JSON operations are model boundaries.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from tests.security.lean_api_contract import (
    API,
    BFF,
    CP,
    GIS,
    POSTGIS,
    PRINCIPAL,
    _annotations,
    _api_routes,
    _bff,
    _block,
    _dict,
    _expr,
    _js_body,
    _list,
    _literal_strings,
    _literal_wire,
    _member,
    _methods,
    _object,
    _openapi,
    _post_body_limit,
    _principal_errors,
    _q,
    _resolve,
    _tokens,
    _value,
    _wire_schema,
)

SPATIAL = "api/domain/catchment.py"
VERIFIER = "formal/VerifyApiErrors.lean"
MARKER = "-- API_ERROR_DECLARATIONS"
PROOF_SOURCES = {
    "api_error_responses_refine_contract": (GIS, CP, API, PRINCIPAL, BFF),
    "api_dynamic_error_responses_refine_contract": (GIS, CP, API, POSTGIS, SPATIAL),
    "api_outer_error_mapping_refines_contract": (GIS, CP, API),
}


def _code(value: ast.AST) -> str:
    text = _value(value, str, "error code")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", text):
        raise ValueError("Expected a stable error code")
    return text


def _codes(node: ast.AST) -> tuple[str, ...]:
    if not isinstance(node, ast.Set):
        raise ValueError("Expected a finite error-code allowlist")
    codes = tuple(_code(value) for value in node.elts)
    if not codes or len(codes) != len(set(codes)):
        raise ValueError("Empty or duplicate error-code allowlist")
    return codes


def _choices(values: Iterable[str]) -> str:
    return ".strings " + _literal_strings(values)


def _schema_field(field: dict[str, Any]) -> str:
    # _wire_schema also has shallow array support, which is not safe for this
    # object proof (in particular its items constraint is not interpreted).
    _annotations(field, {"type", "const", "enum"})
    if field.get("type") == "boolean" and "const" not in field:
        _annotations(field, {"type"})
        return ".boolean"
    if field.get("type") not in (None, "string", "boolean"):
        raise ValueError(f"Unsupported error field schema: {field}")
    if "enum" in field:
        if "const" in field:
            raise ValueError("Unsupported combined wire enum and constant")
        enum = field["enum"]
        if type(enum) is not list or not enum or any(type(value) is not str for value in enum):
            raise ValueError("Expected a nonempty string enum")
    return _wire_schema(field)


def _error_schema(document: dict[str, Any], response: dict[str, Any]) -> str:
    resolved = _resolve(document, response)
    if set(resolved) != {"description", "content"} or set(resolved["content"]) != {"application/json"}:
        raise ValueError("Expected a documented JSON error response")
    media = resolved["content"]["application/json"]
    if set(media) != {"schema"}:
        raise ValueError("Unsupported JSON error media definition")
    schema = _resolve(document, media["schema"])
    _annotations(schema, {"type", "required", "properties", "additionalProperties"})
    required = schema["required"]
    props = schema["properties"]
    open_fields = schema.get("additionalProperties", True)
    if (schema["type"] != "object" or type(open_fields) is not bool or type(required) is not list
            or any(type(name) is not str for name in required) or len(required) != len(set(required))
            or not set(required) <= props.keys() or "error" not in required
            or _resolve(document, props["error"]).get("type") != "string"):
        raise ValueError("Unsupported error object schema")
    fields = _object((name, _schema_field(_resolve(document, field))) for name, field in props.items())
    return f"⟨{_literal_strings(required)}, {fields}, {str(open_fields).lower()}⟩"


def _calls(statements: Iterable[ast.AST], target: str) -> list[ast.Call]:
    return [
        n for statement in statements for n in ast.walk(statement)
        if isinstance(n, ast.Call) and ast.unparse(n.func) == target
    ]


def _case(
    operation: str, status: int, fields: Iterable[tuple[str, str]],
) -> str:
    if not 400 <= status <= 599:
        raise ValueError("Unsupported error HTTP status")
    return f"⟨{_q(operation)}, {status}, {_object(fields)}⟩"


def _payload(payload: ast.AST, allowed: tuple[str, ...] = (), variable: str = "") -> list[tuple[str, str]]:
    fields = _dict(payload)
    if "error" not in fields:
        raise ValueError("Missing error code field")
    if isinstance(fields["error"], ast.Name) and fields["error"].id == variable and allowed:
        error = _choices(allowed)
    else:
        error = _choices((_code(fields["error"]),))
    result = []
    for key, value in fields.items():
        wire = error if key == "error" else _literal_wire(value)
        if wire == ".null":
            raise ValueError("Unsupported null error-field projection")
        result.append((key, wire))
    return result


def _fixed(
    operation: str, statements: Iterable[ast.AST], consumed: frozenset[ast.Call] = frozenset(),
) -> list[str]:
    statements = tuple(statements)
    calls = _calls(statements, "self._send_json")
    bound = {n.func for n in calls}
    for statement in statements:
        for node in ast.walk(statement):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self"
                    and node.attr in {"_send_json", "_send_json_bytes", "send_error"} and node not in bound):
                raise ValueError(f"Unsupported indirect error reply for {operation}")
    for raw in _calls(statements, "self.send_response"):
        if not raw.args or not 200 <= _value(raw.args[0], int, "binary status") < 300:
            raise ValueError(f"Unsupported non-JSON error reply for {operation}")
    result = []
    for call in calls:
        if call in consumed:
            continue
        if len(call.args) != 2 or call.keywords:
            raise ValueError(f"Unsupported error reply call for {operation}")
        status = _value(call.args[0], int, "HTTP status")
        if status >= 400:
            result.append(_case(operation, status, _payload(call.args[1])))
        elif isinstance(call.args[1], ast.Dict) and "error" in _dict(call.args[1]):
            raise ValueError(f"Error encoded as a non-error status for {operation}")
    return result


def _http_try(
    branch: ast.If, catches: tuple[tuple[str, ...], ...], target: str,
) -> ast.Try:
    candidates = [
        node for node in ast.walk(branch)
        if isinstance(node, ast.Try) and _calls(node.body, target)
    ]
    if len(candidates) != 1 or len(_calls([branch], target)) != 1:
        raise ValueError(f"Unsupported exception boundary for {target}")
    block = candidates[0]
    _catch_types(block, catches, target)
    return block


def _catch_types(block: ast.Try, catches: tuple[tuple[str, ...], ...], label: str) -> None:
    def types(handler: ast.ExceptHandler) -> tuple[str, ...]:
        node = handler.type
        return tuple(ast.unparse(n) for n in node.elts) if isinstance(node, ast.Tuple) else (ast.unparse(node),)

    if (block.orelse or block.finalbody or any(handler.type is None for handler in block.handlers)
            or tuple(map(types, block.handlers)) != catches):
        raise ValueError(f"Unsupported exception classes or handler order for {label}")


def _dynamic_reply(
    operation: str, captures: dict[str, ast.AST], key: str, codes: tuple[str, ...] = (), variable: str = "",
) -> str:
    return _case(operation, _value(captures[key + "status"], int, "mapped status"),
                 _payload(captures[key + "payload"], codes, variable))


def _normalizer(branches: Iterable[tuple[tuple[str, ...], str]], fallback: str) -> str:
    rules = _list(f"({_literal_strings(codes)}, {reply})" for codes, reply in branches)
    return f"⟨{rules}, {fallback}⟩"


def _dynamic(
    branches: dict[str, ast.If],
) -> tuple[dict[str, str], frozenset[ast.Call]]:
    catchment = "createCatchmentRun"
    run = _http_try(branches[catchment], (("LookupError",), ("ValueError",)), "pg_repo.run_catchment")
    _block(run.body, """
        res = pg_repo.run_catchment(
            tenant_id=tenant_id, cutoff_minutes=cutoff, bridge_open=bridge_open,
            geometry_mode=geometry_mode, created_by=created_by, actor_role=principal.role,
            site_a_id=site_a, site_b_id=site_b, release_id=release,
            road_release_id=road_release, interpolation_mode=interpolation_mode,
            idempotency_key=self.headers.get("Idempotency-Key"),
        )
    """, "PostGIS catchment error call")
    missing, invalid = run.handlers
    if missing.name != "exc" or invalid.name != "exc":
        raise ValueError("Unsupported catchment exception binding")
    m = _block(missing.body, """
        code = str(exc)
        if code not in _CAP_allowed:
            code = _CAP_default
        self._send_json(_CAP_mstatus, {"error": code})
        return
    """, "catchment lookup error normalization")
    missing_codes = _codes(m["allowed"])
    missing_status = _value(m["mstatus"], int, "catchment lookup status")
    missing_reply = _case(catchment, missing_status, [("error", _choices(missing_codes))])
    missing_default = _case(catchment, missing_status, [("error", _choices((_code(m["default"]),)))])
    p = _block(invalid.body, """
        code = str(exc)
        if code == _CAP_conflict:
            self._send_json(_CAP_cstatus, {"error": code})
        else:
            if code not in _CAP_allowed:
                code = _CAP_default
            self._send_json(_CAP_istatus, {"error": code})
        return
    """, "catchment value error normalization")
    conflict = (_code(p["conflict"]),)
    invalid_codes = _codes(p["allowed"])
    invalid_status = _value(p["istatus"], int, "catchment value status")
    conflict_reply = _case(catchment, _value(p["cstatus"], int, "catchment conflict status"),
                           [("error", _choices(conflict))])
    invalid_reply = _case(catchment, invalid_status, [("error", _choices(invalid_codes))])
    invalid_default = _case(catchment, invalid_status, [("error", _choices((_code(p["default"]),)))])

    review = "reviewRun"
    submit = _http_try(branches[review], (("LookupError",), ("PermissionError",)), "pg_repo.submit_review")
    _block(submit.body, """
        review_entry = pg_repo.submit_review(
            tenant_id=tenant_id, run_id=run_id, reviewer_id=reviewer_id, decision=decision,
            comment=comment, actor_role="LICENSED_APPRAISER",
        )
    """, "PostGIS review call and role")
    rejected = submit.handlers[1]
    if rejected.name != "exc":
        raise ValueError("Unsupported review exception binding")
    r = _block(rejected.body, """
        err_code = str(exc)
        if err_code == _CAP_role:
            self._send_json(_CAP_rstatus, _CAP_rpayload)
            return
        if err_code not in _CAP_allowed:
            self.log_error(_CAP_message, type(exc).__name__)
            self._send_json(_CAP_fstatus, _CAP_fpayload)
            return
        self._send_json(_CAP_cstatus, _CAP_cpayload)
        return
    """, "review permission error normalization")
    role = (_code(r["role"]),)
    review_codes = _codes(r["allowed"])
    for key in ("rpayload", "cpayload"):
        _expr(_dict(r[key])["error"], "err_code", "review code projection")
    return {
        "catchmentLookup": _normalizer(((missing_codes, missing_reply),), missing_default),
        "catchmentValue": _normalizer(((conflict, conflict_reply), (invalid_codes, invalid_reply)), invalid_default),
        "reviewPermission": _normalizer(
            ((role, _dynamic_reply(review, r, "r", role, "err_code")),
             (review_codes, _dynamic_reply(review, r, "c", review_codes, "err_code"))),
            _dynamic_reply(review, r, "f"),
        ),
    }, frozenset(_calls([missing, invalid, rejected], "self._send_json"))


def _statement_return(body: list[ast.stmt]) -> ast.Return:
    if not body or not isinstance(body[-1], ast.Return):
        raise ValueError("Expected a terminal repository result")
    return body[-1]


def _explicit_codes(nodes: Iterable[ast.AST], supported: dict[str, int], label: str) -> list[tuple[str, str]]:
    errors = []
    for statement in nodes:
        for node in ast.walk(statement):
            match node:
                case ast.Raise(exc=None):
                    continue  # The enclosing remapping handler is checked separately.
                case ast.Raise(exc=ast.Call(func=ast.Name(id=kind), args=[argument], keywords=[])):
                    if kind not in supported:
                        raise ValueError(f"Unsupported {label} error type {kind}")
                    if isinstance(argument, ast.Constant):
                        errors.append((kind, _value(argument, str, f"{label} exception message")))
                    elif label != "review" or not isinstance(argument, ast.Name) or argument.id not in {"run_id", "code"}:
                        raise ValueError(f"Unsupported {label} error value")
                case ast.Raise():
                    raise ValueError(f"Unsupported {label} raise")
    return errors


def _business(repo_source: str, spatial_source: str) -> list[str]:
    repo_module = ast.parse(repo_source).body
    aliases = [
        node for node in repo_module if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "PostgisRepository" for target in node.targets)
    ]
    _block(aliases, "PostgisRepository = PostGISRepository", "effective PostGIS repository alias")
    _imported(repo_module, "api.domain.catchment", "compute_spatial_catchment")
    methods = _methods(repo_source, "PostGISRepository", (
        "run_catchment", "save_analysis_run", "submit_review",
    ))
    catchment = methods["run_catchment"]
    _block([_statement_return(catchment)], """
        return self.save_analysis_run(_bind_idempotency(_CAP_record, idempotency_key))
    """, "catchment persistence error boundary")
    if len(_calls(catchment, "compute_spatial_catchment")) != 1:
        raise ValueError("Missing repository-to-spatial error boundary")
    functions = ast.parse(spatial_source).body
    spatial, network = (
        _member(functions, ast.FunctionDef, name).body
        for name in ("compute_spatial_catchment", "_network_coverage")
    )
    if len(_calls(spatial, "_network_coverage")) != 1:
        raise ValueError("Missing spatial-to-network error boundary")
    save = methods["save_analysis_run"]
    insert = [n for s in save for n in ast.walk(s) if isinstance(n, ast.Try)]
    if len(insert) != 1:
        raise ValueError("Unsupported run persistence exception boundary")
    _catch_types(insert[0], (("psycopg.errors.InsufficientPrivilege",),), "run persistence")
    _block(insert[0].handlers[0].body, """
        if exc.diag.message_primary == _CAP_code:
            raise LookupError(_CAP_code) from exc
        raise
    """, "analysis-run entitlement SQL diagnostic binding")

    review = methods["submit_review"]
    if not isinstance(sql := review[-1], ast.Try) or len(_calls(sql.body, "self.insert_run_review")) != 1:
        raise ValueError("Missing review persistence error boundary")
    _catch_types(sql, (("psycopg.errors.InsufficientPrivilege",), ("psycopg.errors.RaiseException",)), "review SQL")
    _block(sql.handlers[0].body, """
        if exc.diag.message_primary == "RUN_REVIEW_NOT_ENTITLED":
            raise LookupError(run_id) from exc
        raise
    """, "review entitlement SQL diagnostic binding")
    review_sql = _block(sql.handlers[1].body, """
        code = (exc.diag.message_primary or "").partition(":")[0]
        if code in _CAP_codes:
            raise PermissionError(code) from exc
        raise
    """, "review integrity SQL diagnostic binding")["codes"]
    if any(handler.name != "exc" for handler in (insert[0].handlers[0], *sql.handlers)):
        raise ValueError("Unsupported repository exception binding")

    catchment_types = {"LookupError": 404, "ValueError": 400, "RuntimeError": 503}
    catchment_errors = _explicit_codes([*catchment, *save, *spatial, *network], catchment_types, "catchment")
    review_errors = _explicit_codes(review, {"LookupError": 404, "PermissionError": 409}, "review")
    rows = [
        ("catchmentLookup" if kind == "LookupError" else "catchmentValue", code,
         409 if code == "IDEMPOTENCY_PAYLOAD_MISMATCH" else catchment_types[kind])
        for kind, code in catchment_errors if kind != "RuntimeError"
    ]
    rows.extend(("reviewPermission", code, 403 if code == "REVIEW_ROLE_FORBIDDEN" else 409)
                for _, code in review_errors)
    rows.extend(("reviewPermission", code, 409) for code in _codes(review_sql))
    return [f"⟨{handler}, {_q(code)}, {status}⟩" for handler, code, status in dict.fromkeys(rows)]


def _imported(module: list[ast.stmt], source: str, name: str) -> None:
    bindings = [
        entry for node in module if isinstance(node, ast.ImportFrom) and node.module == source and node.level == 0
        for entry in node.names if entry.name == name and entry.asname is None
    ]
    if len(bindings) != 1:
        raise ValueError(f"Missing {source}.{name} import")


def _http_boundaries(
    source: str, methods: dict[str, list[ast.stmt]], branches: dict[str, ast.If],
) -> None:
    module = ast.parse(source).body
    for package, name in (
        ("api.repositories.postgis_repo", "PostgisRepository"),
        ("api.repositories.postgis_repo", "PiiErasurePendingError"),
        ("api.demo.fixtures_repo", "PiiShreddedError"),
        ("api.security.principal", "PrincipalAuthError"),
        ("api.security.principal", "authenticate_principal"),
        ("api.security.pii_keys", "KeyStoreUnavailable"),
        ("cryptography.exceptions", "InvalidTag"),
    ):
        _imported(module, package, name)
    _block([_statement_return(_member(module, ast.FunctionDef, "get_postgis_repository").body)], """
        return PostgisRepository(
            dsn=dsn, admin_dsn=os.environ.get("GIS_PLATFORM_DATABASE_URL"),
            managed_identity_client_id=client_id, admin_managed_identity_client_id=admin_client_id,
        )
    """, "runtime repository constructor")
    handler = _member(module, ast.ClassDef, "GisApiHandler")
    auth = _member(handler.body, ast.FunctionDef, "_principal").args
    if ([a.arg for a in auth.kwonlyargs] != ["body", "query", "roles", "platform"]
            or [_value(node, type(value), "principal argument default") for node, value in zip(
                auth.kw_defaults, (None, None, None, False), strict=True,
            )] != [None, None, None, False]):
        raise ValueError("Unsupported principal error-profile defaults")
    _block(methods["_send_json"], """
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_json_bytes(status_code, body)
    """, "API JSON error serialization")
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
    """, "API JSON error envelope")
    _block(methods["_backend_available"], """
        if repo is not None or demo_enabled():
            return True
        self._send_json(_CAP_status, _CAP_error)
        return False
    """, "unconfigured backend response")
    _block(branches["listTenantAudit"].body[:3], """
        qs = parse_qs(parsed.query)
        principal = self._principal(
            query={key: values[0] for key, values in qs.items()},
            roles={"COMPLIANCE_AUDITOR", "PRIVACY_OFFICER"},
            platform=demo_enabled(),
        )
        if principal is None:
            return
    """, "audit role error route")
    for operation in ("getRun", "getRunEvidence", "getVectorTile"):
        _block(branches[operation].body[:2], """
            principal = self._principal()
            if principal is None:
                return
        """, f"{operation} authentication error route")

    for operation, target, catches in (
        ("getVectorTile", "pg_repo.vector_tile", (("KeyError", "ValueError"), ("PermissionError",))),
        ("registerTenant", "pg_repo.provision_tenant", (("RuntimeError", "psycopg.Error"),)),
        ("registerTenant", "list", (("TypeError",),)),
        ("createValuationRun", "date.fromisoformat", (("ValueError", "OverflowError"),)),
        ("createValuationRun", "pg_repo.run_valuation", (("OverflowError",), ("LookupError",), ("ValueError",))),
        ("createCatchmentRun", "compute_catchment_grid", (("ValueError", "TypeError", "IndexError", "OverflowError"),)),
        ("decryptPii", "pg_repo.decrypt_pii",
         (("PiiErasurePendingError",), ("PiiShreddedError",), ("KeyError",), ("PermissionError",),
          ("KeyStoreUnavailable", "OSError", "InvalidTag", "ValueError", "psycopg.Error"))),
        ("shredPii", "pg_repo.shred_pii",
         (("KeyError",), ("PiiShreddedError",), ("PermissionError",),
          ("KeyStoreUnavailable", "OSError", "ValueError", "psycopg.Error"))),
    ):
        _http_try(branches[operation], catches, target)


def _outer(method: str, body: list[ast.stmt]) -> None:
    _block(body, f"""
        try:
            self._{method.lower()}()
        except (psycopg.Error, RuntimeError) as exc:
            self.log_error(_CAP_message, type(exc).__name__)
            self._send_json(_CAP_status, _CAP_payload)
    """, f"{method} outer exception mapping")


def _proxy_errors(source: str) -> str:
    *_, upstream_error = _bff(source)
    sender = _js_body(_tokens(source), "function sendJson(res, statusCode, data)")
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
        raise ValueError("Unsupported BFF error serialization")
    return upstream_error


def _principal_cases(
    source: str, methods: dict[str, list[ast.stmt]], branches: dict[str, ast.If],
) -> dict[str, list[tuple[int, str]]]:
    module = ast.parse(source).body
    principal_method = _member(module, ast.FunctionDef, "authenticate_principal")
    body = principal_method.body
    if len(_calls(body, "verify_signed_jwt")) != 1:
        raise ValueError("Missing JWT verifier error binding")
    # Platform calls omit the body and disable the tenant requirement. Check
    # why the two demo binding failures excluded by _principal_errors are absent.
    _block(body[2:3], "bdy = body or {}", "principal body binding")
    _block(body[11:14], """
        body_tenant = str(bdy.get("tenant_id") or "").strip()
        body_actor = str(bdy.get("actor_id") or "").strip()
        body_role = str(bdy.get("actor_role") or "").strip()
    """, "principal body context")
    exclusions = body[-10:-5]
    _block(exclusions, """
        if hdr_tenant and body_tenant and hdr_tenant != body_tenant:
            raise PrincipalAuthError(403, _CAP_tenant_mismatch)
        if hdr_actor and body_actor and hdr_actor != body_actor:
            raise PrincipalAuthError(403, _CAP_actor_mismatch)
        if hdr_role and body_role and hdr_role != body_role:
            raise PrincipalAuthError(403, _CAP_role_mismatch)
        resolved_tenant = hdr_tenant or body_tenant or qry_tenant
        if require_tenant and not resolved_tenant:
            raise PrincipalAuthError(403, _CAP_no_tenant)
    """, "platform principal exclusions")
    excluded_calls = set(_calls(exclusions, "PrincipalAuthError"))
    for name in ("verify_signed_jwt", "authenticate_principal"):
        for call in _calls(_member(module, ast.FunctionDef, name).body, "PrincipalAuthError"):
            arguments = _expr(call, "PrincipalAuthError(_CAP_status, _CAP_message)", "principal exception construction")
            message = arguments["message"]
            prefix = _value(message.values[0] if isinstance(message, ast.JoinedStr) else message, str, "principal code")
            if prefix.partition(":")[0] in {"PRINCIPAL_HEADER_BODY_MISMATCH", "TENANT_CONTEXT_MISSING"}:
                if call not in excluded_calls:
                    raise ValueError("Platform principal exclusion escaped its guard")
    return _principal_errors(source, methods, branches)


def _render(root: Path) -> str:
    def read(path: str) -> str:
        return (root / path).read_text(encoding="utf-8")

    operations: dict[str, dict[str, Any]] = {}
    contracts = []
    for path in (GIS, CP):
        document, specs, _ = _openapi(read(path))
        if operations.keys() & specs.keys():
            raise ValueError("Duplicate OpenAPI operations")
        operations.update(specs)
        for operation, spec in specs.items():
            for raw, response in spec["responses"].items():
                if not isinstance(raw, str) or not re.fullmatch(r"[1-5][0-9]{2}", raw):
                    raise ValueError(f"Unsupported OpenAPI status {raw!r} for {operation}")
                # RESPONSE_CONTRACT_VIOLATION is checked by the JSON success gate.
                if int(raw) < 400 or raw == "500":
                    continue
                schema = _error_schema(document, response)
                contracts.append(f"⟨{_q(operation)}, {raw}, {schema}⟩")

    runtime_source = read(API)
    methods = _methods(runtime_source, "GisApiHandler",
                       ("_get", "_post", "do_GET", "do_POST", "_backend_available", "_principal",
                        "_send_json", "_send_json_bytes"))
    _, branches, parser = _api_routes(methods)
    if operations.keys() != branches.keys() - {"health", "ready"}:
        raise ValueError("Incomplete HTTP operation binding")
    _http_boundaries(runtime_source, methods, branches)
    _post_body_limit(parser)
    auth = _principal_cases(read(PRINCIPAL), methods, branches)
    dynamic, consumed = _dynamic(branches)
    business = _business(read(POSTGIS), read(SPATIAL))
    upstream_error = _proxy_errors(read(BFF))
    fixed, outer = [], []
    for method in ("GET", "POST"):
        _outer(method, methods[f"do_{method}"])
    for operation, spec in operations.items():
        method = spec["httpMethod"]
        envelope = _fixed(operation, methods[f"do_{method}"])
        fixed.extend(envelope)
        outer.extend(envelope)
        fixed.extend(_fixed(operation, [branches[operation], *methods["_backend_available"]], consumed))
        if method == "POST":
            fixed.extend(_fixed(operation, [parser]))
            # The checked BFF catch has this additional origin for the same reply.
            fixed.append(_case(operation, 413, [("error", _choices(("PAYLOAD_TOO_LARGE",)))]))
        for status, code in auth[operation]:
            fixed.append(_case(operation, status, [("error", _choices((code,))), ("message", ".text")]))
        if operation in {"registerTenant", "listTenants", "listTenantAudit"}:
            fixed.extend(_fixed(operation, methods["_principal"],
                                frozenset(_calls([methods["_principal"][0]], "self._send_json"))))
        fixed.append(_case(operation, 502, [("error", _choices((upstream_error,))), ("message", ".text")]))

    declarations = [
        f"private def {name} : Normalizer := {mapping}" for name, mapping in dynamic.items()
    ]
    declarations.append(f"private def normalizers : List Normalizer := {_list(dynamic)}")
    for name, type_, items in (
        ("contracts", "Contract", contracts), ("businessErrors", "BusinessError", business),
        ("fixedReplies", "Reply", fixed), ("outerReplies", "Reply", outer),
    ):
        declarations.append(f"private def {name} : List {type_} :=\n  [" + ",\n   ".join(dict.fromkeys(items)) + "]")
    template = read(VERIFIER)
    if template.count(MARKER) != 1:
        raise ValueError("Expected one API error proof insertion point")
    return template.replace(MARKER, "\n".join(declarations))


def render(root: Path) -> str:
    try:
        return _render(root)
    except (AttributeError, IndexError, KeyError, TypeError, SyntaxError, yaml.YAMLError) as exc:
        raise ValueError(f"Unsupported API error source or contract: {exc}") from exc
