"""Translate the checked principal-binding branches, leaving signature verification outside the model."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from textwrap import dedent

SOURCE = "api/security/principal.py"
MISSING_TENANT = "runtime_principal_tenant_fails_closed"
CLAIM_BINDING = "runtime_principal_claims_refine_contract"
PROOF_SOURCES = {MISSING_TENANT: (SOURCE,), CLAIM_BINDING: (SOURCE,)}


def _shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _expect(actual: list[ast.stmt], template: str, label: str) -> None:
    if list(map(_shape, actual)) != list(map(_shape, ast.parse(dedent(template)).body)):
        raise ValueError(f"Unsupported principal {label}")


def _function(module: ast.Module, name: str) -> list[ast.stmt]:
    definitions = [node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == name]
    if len(definitions) != 1 or definitions[0].decorator_list:
        raise ValueError(f"Expected one undecorated principal function: {name}")
    function = definitions[0]
    return function.body[1:] if ast.get_docstring(function) is not None else function.body


def _raises(statement: ast.stmt, status: int, error: str) -> ast.expr:
    match statement:
        case ast.If(test=test, body=[ast.Raise(exc=ast.Call(
            func=ast.Name(id="PrincipalAuthError"),
            args=[ast.Constant(value=code), message], keywords=[],
        ), cause=None)], orelse=[]) if code == status:
            match message:
                case ast.Constant(value=str(text)) | ast.JoinedStr(values=[ast.Constant(value=str(text)), *_]):
                    if text.startswith(error + ":"):
                        return test
    raise ValueError(f"Unsupported principal rejection: {error}")


def _shape_expr(text: str) -> str:
    return _shape(ast.parse(text, mode="eval").body)


def _guard(test: ast.expr, atoms: dict[str, str]) -> str:
    if (found := atoms.get(_shape(test))) is not None:
        return found
    match test:
        case ast.UnaryOp(op=ast.Not(), operand=operand):
            return f"!({_guard(operand, atoms)})"
        case ast.BoolOp(op=op, values=values):
            return "(" + (" && " if isinstance(op, ast.And) else " || ").join(_guard(v, atoms) for v in values) + ")"
    raise ValueError("Unsupported principal predicate")


def _jwt_guards(body: list[ast.stmt]) -> str:
    if len(body) != 18:
        raise ValueError("JWT verification has no supported registered-claim suffix")
    _expect(body[:8], """
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise PrincipalAuthError(401, "INVALID_JWT_FORMAT: Token must have 3 dot-separated segments")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = _b64url_decode(sig_b64)
        except (ValueError, UnicodeError, binascii.Error) as exc:
            raise PrincipalAuthError(401, "INVALID_JWT_ENCODING: Invalid JWT encoding") from exc
        if not isinstance(header, dict) or not isinstance(payload, dict) or header.get("crit"):
            raise PrincipalAuthError(401, "INVALID_JWT_ENCODING: Invalid JWT header or claims")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        alg = header.get("alg")
        if alg == "RS256":
            try:
                _load_rsa_key().verify(provided_sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
            except (InvalidSignature, ValueError) as exc:
                raise PrincipalAuthError(401, "INVALID_JWT_SIGNATURE: Signature verification failed") from exc
        elif alg == "HS256" and not _production():
            key = secret if secret is not None else _jwt_secret()
            if len(key) < 32 or not hmac.compare_digest(provided_sig, hmac.digest(key, signing_input, "sha256")):
                raise PrincipalAuthError(401, "INVALID_JWT_SIGNATURE: Signature verification failed")
        else:
            raise PrincipalAuthError(401, "UNSUPPORTED_JWT_ALG: JWT signing algorithm not allowed")
    """, "JWT decoding and signed bytes binding")
    tail = body[-10:]
    _expect(tail[:4], """
        issuer = os.environ.get("GIS_JWT_ISSUER", "" if _production() else LOCAL_ISSUER)
        audience = os.environ.get("GIS_JWT_AUDIENCE", "" if _production() else LOCAL_AUDIENCE)
        audiences = payload.get("aud")
        if isinstance(audiences, str):
            audiences = [audiences]
    """, "issuer and audience binding")
    _expect(tail[5:7], """
        exp = payload.get("exp")
        now = time.time()
    """, "expiry and clock binding")
    _expect(tail[-1:], "return payload", "verified claims return")
    atoms = {
        _shape_expr(expr): term for expr, term in (
            ("issuer", "f.issuerConfigured"), ("audience", "f.audienceConfigured"),
            ('payload.get("iss") != issuer', "!f.issuerMatches"),
            ("isinstance(audiences, list)", "f.audiencesList"), ("audience not in audiences", "!f.audienceMatches"),
            ("type(exp) is not int", "!f.expiryInt"), ("exp <= now", "f.expired"),
            ('"nbf" in payload', "f.hasStart"), ('type(payload["nbf"]) is not int', "!f.startInt"),
            ('payload["nbf"] > now', "f.startsLater"),
        )
    }
    checks = [
        _guard(_raises(tail[idx], 401, reason), atoms)
        for idx, reason in ((4, "INVALID_JWT_CLAIMS"), (7, "EXPIRED_JWT_TOKEN"), (8, "INVALID_JWT_CLAIMS"))
    ]
    return "[" + ", ".join(checks) + "]"


def declaration(source: str) -> str:
    module = ast.parse(source)
    _expect(_function(module, "_production"),
            'return os.environ.get("APP_ENV", "").strip().lower() == "production"', "production flag")
    _expect(_function(module, "_get_header_case_insensitive"), """
        target = name.lower()
        for k, v in headers.items():
            if k.lower() == target and v is not None:
                return str(v).strip()
        return ""
    """, "case-insensitive request headers")
    _expect(_function(module, "demo_enabled"), """
        return os.environ.get("APP_ENV", "").strip().lower() != "production" and (
            os.environ.get("STORAGE_MODE", "").strip().lower() == "demo"
            or os.environ.get("APP_ENV", "").strip().lower() == "demo"
            or os.environ.get("DEMO_MODE", "").strip().lower() == "true"
        )
    """, "demo availability")
    # Signature checking is an external primitive, but keep the code path and inputs bound.
    jwt = _function(module, "verify_signed_jwt")
    if any(isinstance(node, ast.Return) for statement in jwt[:-1] for node in ast.walk(statement)):
        raise ValueError("JWT verification may return only after registered-claim validation")
    checks = _jwt_guards(jwt)
    body = _function(module, "authenticate_principal")
    _expect(body[:14], """
        hdrs = headers or {}
        bdy = body or {}
        qry = query or {}
        auth_mode_cfg = os.environ.get("AUTH_MODE", "auto").strip().lower()
        strict_jwt_required = not demo_enabled() or auth_mode_cfg == "jwt"
        auth_header = _get_header_case_insensitive(hdrs, "Authorization")
        hdr_tenant = _get_header_case_insensitive(hdrs, "X-Tenant-Id")
        hdr_actor = _get_header_case_insensitive(hdrs, "X-Actor-Id")
        hdr_role = _get_header_case_insensitive(hdrs, "X-Actor-Role")
        hdr_iso = _get_header_case_insensitive(hdrs, "X-Isolation-Mode")
        body_tenant = str(bdy.get("tenant_id") or "").strip()
        body_actor = str(bdy.get("actor_id") or "").strip()
        body_role = str(bdy.get("actor_role") or "").strip()
        qry_tenant = str(qry.get("tenant_id") or "").strip()
    """, "request hint bindings")
    if len(body) != 26 or not isinstance(bearer := body[14], ast.If) or bearer.orelse or len(bearer.body) != 15:
        raise ValueError("Unsupported principal authentication branch layout")
    if _shape(bearer.test) != _shape_expr('auth_header.lower().startswith("bearer ")'):
        raise ValueError("Unsupported bearer header classification")
    signed = bearer.body
    _expect(signed[:9], """
        raw_token = auth_header[7:].strip()
        claims = verify_signed_jwt(raw_token)
        claim_tenant = claims.get("tid")
        claim_actor = claims.get("sub")
        roles_list = claims.get("roles")
        roles = tuple(role for role in roles_list if isinstance(role, str) and role in VALID_ROLES) if isinstance(roles_list, list) else ()
        roles = roles or ("VIEWER",)
        claim_role = roles[0]
        claim_iso = str(claims.get("isolation_mode") or "DEPLOYMENT_STAMP").strip()
    """, "signed claim bindings")
    _signed_checks(signed)
    demo_guards = _demo_guards(body[15:])
    roles = [
        node.value for node in module.body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "VALID_ROLES" for t in node.targets)
    ]
    if len(roles) != 1 or not isinstance(roles[0], ast.Set) or not all(
        isinstance(r, ast.Constant) and isinstance(r.value, str) for r in roles[0].elts
    ):
        raise ValueError("Expected one set of recognized principal roles")
    allowed = ", ".join(sorted(json.dumps(r.value) for r in roles[0].elts if isinstance(r, ast.Constant)))
    return (
        f"private def runtimeJwtFailures (f : JwtClaimFacts) : List Bool := {checks}\n"
        f"private def runtimeRecognizedRoles : List String := [{allowed}]\n"
        + demo_guards
        + _signed_declarations(signed)
    )


def _signed_checks(signed: list[ast.stmt]) -> None:
    _expect(signed[13:], """
        claims_digest = hashlib.sha256(
            json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        return Principal(
            tenant_id=claim_tenant, actor_id=claim_actor, actor_role=claim_role, isolation_mode=claim_iso,
            auth_mode="verified_jwt", claims_hash=claims_digest, roles=frozenset(roles),
        )
    """, "signed identity return")


def _signed_declarations(signed: list[ast.stmt]) -> str:
    malformed = _raises(signed[9], 401, "INVALID_JWT_CLAIMS")
    atoms = {
        _shape_expr(expr): term for expr, term in (
            ("isinstance(claim_tenant, str)", "f.tenantText"), ("claim_tenant.strip()", "f.tenantNonblank"),
            ("isinstance(claim_actor, str)", "f.actorText"), ("claim_actor.strip()", "f.actorNonblank"),
        )
    }
    hints = {"hdr_tenant": "h.headerTenant", "body_tenant": "h.bodyTenant", "qry_tenant": "h.queryTenant",
             "hdr_actor": "h.headerActor", "body_actor": "h.bodyActor", "hdr_role": "h.headerRole", "body_role": "h.bodyRole"}
    rules = []
    for statement, kind, check in zip(
        signed[10:13], ("tenant", "actor", "role"),
        ("supplied_tenant != claim_tenant", "supplied_actor != claim_actor", "supplied_role not in roles"),
        strict=True,
    ):
        iterator = f"supplied_{kind}"
        match statement:
            case ast.For(target=ast.Name(id=name), iter=ast.Tuple(elts=elements), body=[branch], orelse=[]) if name == iterator:
                if not all(isinstance(elem, ast.Name) and elem.id in hints for elem in elements):
                    raise ValueError(f"Unsupported principal {kind} hint lookup")
                guard = _raises(branch, 403, "PRINCIPAL_CLAIM_MISMATCH")
                if _shape(guard) != _shape_expr(f"{iterator} and {check}"):
                    raise ValueError(f"Unsupported principal {kind} conflict predicate")
                values = ", ".join(hints[e.id] for e in elements if isinstance(e, ast.Name))
                rules.append(f"  {kind} := [{values}]")
            case _:
                raise ValueError(f"Unsupported principal {kind} hint checks")
    return (
        f"private def runtimePrincipalMalformed (f : SignedPrincipalFacts) : Bool := {_guard(malformed, atoms)}\n"
        "private def runtimePrincipalHints (h : PrincipalHints) : HintLists where\n"
        + "\n".join(rules) + "\n"
    )


def _demo_guards(body: list[ast.stmt]) -> str:
    _expect(body[6:], """
        resolved_actor = hdr_actor or body_actor or default_actor_id
        resolved_role = hdr_role or body_role or default_actor_role
        resolved_iso = hdr_iso or str(bdy.get("isolation_mode") or "DEPLOYMENT_STAMP")
        digest = hashlib.sha256(f"demo:{resolved_tenant}:{resolved_actor}:{resolved_role}".encode()).hexdigest()[:16]
        return Principal(
            tenant_id=resolved_tenant, actor_id=resolved_actor, actor_role=resolved_role,
            isolation_mode=resolved_iso, auth_mode="local_demo", claims_hash=digest, roles=frozenset({resolved_role}),
        )
    """, "demo identity return")
    for index, kind in enumerate(("tenant", "actor", "role"), start=1):
        guard = _raises(body[index], 403, "PRINCIPAL_HEADER_BODY_MISMATCH")
        if _shape(guard) != _shape_expr(f"hdr_{kind} and body_{kind} and hdr_{kind} != body_{kind}"):
            raise ValueError(f"Unsupported demo principal {kind} conflict")
    _expect(body[4:5], """
        resolved_tenant = hdr_tenant or body_tenant or qry_tenant
    """, "demo tenant resolution")
    missing = _raises(body[5], 403, "TENANT_CONTEXT_MISSING")
    required = _raises(body[0], 401, "MISSING_BEARER_TOKEN")
    atoms = {
        _shape_expr(expr): term for expr, term in (
            ("require_tenant", "requireTenant"), ("resolved_tenant", "hasTenant"),
            ("strict_jwt_required", "strict"), ("auth_header", "authorizationPresented"),
        )
    }
    return (
        "private def runtimeDemoTenantRejected (strict authorizationPresented requireTenant hasTenant : Bool) : Bool :=\n"
        f"  {_guard(required, atoms)} || {_guard(missing, atoms)}\n"
    )


def render(root: Path) -> str:
    template = (root / "formal/VerifyPrincipalBindings.lean").read_text(encoding="utf-8")
    marker = "-- PRINCIPAL_RUNTIME_DECLARATIONS"
    if template.count(marker) != 1:
        raise ValueError("Expected one principal proof insertion point")
    return template.replace(marker, declaration((root / SOURCE).read_text(encoding="utf-8")))
