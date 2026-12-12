#!/usr/bin/env python3
"""
Zero-Trust Principal Authentication & Claim Binding (GIS-01, GIS-02, GIS-AI02, GIS-AI05).

Responsibilities:
1. Verify cryptographically signed JWT Bearer tokens (HMAC-SHA256 / Entra ID claims).
2. Enforce strict claim-to-header and claim-to-body binding (`tid`, `sub`, `roles`).
3. Fail-closed in `APP_ENV=production` or `AUTH_MODE=jwt` when `Authorization: Bearer` is missing.
4. Provide explicit local/demo fallback ONLY when `APP_ENV != "production"` and `AUTH_MODE != "jwt"`,
   while still rejecting conflicting header vs body principal attributes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

VALID_ROLES = {
    "ANALYST",
    "LICENSED_APPRAISER",
    "COMPLIANCE_AUDITOR",
    "PRIVACY_OFFICER",
    "TENANT_ADMIN",
    "VIEWER",
}

PII_AUTHORIZED_ROLES = {"LICENSED_APPRAISER", "COMPLIANCE_AUDITOR", "PRIVACY_OFFICER"}
SHRED_AUTHORIZED_ROLES = {"PRIVACY_OFFICER"}


class PrincipalAuthError(PermissionError):
    """Raised when authentication or claim binding fails."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message

    @property
    def error_code(self) -> str:
        return self.message.split(":", 1)[0].strip() if ":" in self.message else "AUTH_FAILED"


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    actor_id: str
    actor_role: str
    isolation_mode: str
    auth_mode: str
    claims_hash: str

    @property
    def role(self) -> str:
        return self.actor_role


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _jwt_secret() -> bytes:
    secret = os.environ.get("GIS_JWT_HS256_SECRET", "gis-local-dev-jwt-signing-secret-2026-32b")
    return secret.encode("utf-8")


def mint_signed_jwt(
    tenant_id: str,
    actor_id: str,
    actor_role: str = "ANALYST",
    isolation_mode: str = "DEPLOYMENT_STAMP",
    ttl_seconds: int = 3600,
    secret: bytes | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Mints an RFC 7519 HS256 signed JWT for authenticated API calls and tests."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "iss": "https://login.microsoftonline.com/gis-entra-tenant/v2.0",
        "aud": "api://real-estate-gis-platform",
        "tid": tenant_id,
        "tenant_id": tenant_id,
        "sub": actor_id,
        "oid": actor_id,
        "roles": [actor_role],
        "role": actor_role,
        "isolation_mode": isolation_mode,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    if extra_claims:
        payload.update(extra_claims)

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret or _jwt_secret(), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_signed_jwt(token: str, secret: bytes | None = None) -> dict[str, Any]:
    """Verifies an HS256 JWT signature and expiration timestamp."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise PrincipalAuthError(401, "INVALID_JWT_FORMAT: Token must have 3 dot-separated segments")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise PrincipalAuthError(401, f"INVALID_JWT_ENCODING: {exc}") from exc

    if header.get("alg") != "HS256":
        raise PrincipalAuthError(401, f"UNSUPPORTED_JWT_ALG: {header.get('alg')}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret or _jwt_secret(), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise PrincipalAuthError(401, "INVALID_JWT_SIGNATURE: Signature verification failed")

    exp = payload.get("exp")
    if exp is None or int(exp) < int(time.time()):
        raise PrincipalAuthError(401, "EXPIRED_JWT_TOKEN: Token has expired")

    return payload


def _get_header_case_insensitive(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target and v is not None:
            return str(v).strip()
    return ""


def authenticate_principal(
    headers: Mapping[str, str] | None = None,
    body: Mapping[str, Any] | None = None,
    query: Mapping[str, str] | None = None,
    default_actor_id: str = "analyst-tanaka",
    default_actor_role: str = "ANALYST",
    require_tenant: bool = True,
) -> Principal:
    """
    Authenticates the caller and binds `tenant_id`, `actor_id`, and `actor_role`.

    - When `Authorization: Bearer <jwt>` is provided (or required by `APP_ENV=production` / `AUTH_MODE=jwt`),
      cryptographic JWT claims are authoritative; any conflicting header or body attribute is rejected (403).
    - When running in local/demo mode without a Bearer token, header/body/query attributes are validated
      for mutual consistency (rejecting header-vs-body spoofing).
    """
    hdrs = headers or {}
    bdy = body or {}
    qry = query or {}

    app_env = os.environ.get("APP_ENV", "demo").strip().lower()
    auth_mode_cfg = os.environ.get("AUTH_MODE", "auto").strip().lower()
    strict_jwt_required = (app_env == "production") or (auth_mode_cfg == "jwt")

    auth_header = _get_header_case_insensitive(hdrs, "Authorization")
    hdr_tenant = _get_header_case_insensitive(hdrs, "X-Tenant-Id")
    hdr_actor = _get_header_case_insensitive(hdrs, "X-Actor-Id")
    hdr_role = _get_header_case_insensitive(hdrs, "X-Actor-Role")
    hdr_iso = _get_header_case_insensitive(hdrs, "X-Isolation-Mode")

    body_tenant = str(bdy.get("tenant_id") or "").strip()
    body_actor = str(bdy.get("actor_id") or "").strip()
    body_role = str(bdy.get("actor_role") or "").strip()
    qry_tenant = str(qry.get("tenant_id") or "").strip()

    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
        claims = verify_signed_jwt(raw_token)
        claim_tenant = str(claims.get("tenant_id") or claims.get("tid") or "").strip()
        claim_actor = str(claims.get("sub") or claims.get("oid") or "").strip()
        roles_list = claims.get("roles")
        if isinstance(roles_list, list) and roles_list:
            claim_role = str(roles_list[0]).strip()
        else:
            claim_role = str(claims.get("role") or "VIEWER").strip()
        claim_iso = str(claims.get("isolation_mode") or "DEPLOYMENT_STAMP").strip()

        if not claim_tenant or not claim_actor:
            raise PrincipalAuthError(401, "INVALID_JWT_CLAIMS: Missing tenant_id/tid or sub/oid")

        for supplied_tenant in (hdr_tenant, body_tenant, qry_tenant):
            if supplied_tenant and supplied_tenant != claim_tenant:
                raise PrincipalAuthError(
                    403,
                    f"PRINCIPAL_CLAIM_MISMATCH: Supplied tenant '{supplied_tenant}' != token tenant '{claim_tenant}'",
                )

        for supplied_actor in (hdr_actor, body_actor):
            if supplied_actor and supplied_actor != claim_actor:
                raise PrincipalAuthError(
                    403,
                    f"PRINCIPAL_CLAIM_MISMATCH: Supplied actor '{supplied_actor}' != token actor '{claim_actor}'",
                )

        for supplied_role in (hdr_role, body_role):
            if supplied_role and supplied_role != claim_role:
                raise PrincipalAuthError(
                    403,
                    f"PRINCIPAL_CLAIM_MISMATCH: Supplied role '{supplied_role}' != token role '{claim_role}'",
                )

        claims_digest = hashlib.sha256(
            json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        return Principal(
            tenant_id=claim_tenant,
            actor_id=claim_actor,
            actor_role=claim_role,
            isolation_mode=claim_iso,
            auth_mode="verified_jwt",
            claims_hash=claims_digest,
        )

    if strict_jwt_required:
        raise PrincipalAuthError(
            401,
            "MISSING_BEARER_TOKEN: Authorization Bearer JWT is required when APP_ENV=production or AUTH_MODE=jwt",
        )

    # Local/Demo mode: verify mutual consistency between headers, body, and query
    if hdr_tenant and body_tenant and hdr_tenant != body_tenant:
        raise PrincipalAuthError(
            403,
            f"PRINCIPAL_HEADER_BODY_MISMATCH: X-Tenant-Id '{hdr_tenant}' != body tenant_id '{body_tenant}'",
        )
    if hdr_actor and body_actor and hdr_actor != body_actor:
        raise PrincipalAuthError(
            403,
            f"PRINCIPAL_HEADER_BODY_MISMATCH: X-Actor-Id '{hdr_actor}' != body actor_id '{body_actor}'",
        )
    if hdr_role and body_role and hdr_role != body_role:
        raise PrincipalAuthError(
            403,
            f"PRINCIPAL_HEADER_BODY_MISMATCH: X-Actor-Role '{hdr_role}' != body actor_role '{body_role}'",
        )

    resolved_tenant = hdr_tenant or body_tenant or qry_tenant
    if require_tenant and not resolved_tenant:
        raise PrincipalAuthError(
            403,
            "TENANT_CONTEXT_MISSING: Fail-closed policy rejected request without tenant_id",
        )

    resolved_actor = hdr_actor or body_actor or default_actor_id
    resolved_role = hdr_role or body_role or default_actor_role
    resolved_iso = hdr_iso or str(bdy.get("isolation_mode") or "DEPLOYMENT_STAMP")

    digest = hashlib.sha256(
        f"demo:{resolved_tenant}:{resolved_actor}:{resolved_role}".encode()
    ).hexdigest()[:16]
    return Principal(
        tenant_id=resolved_tenant,
        actor_id=resolved_actor,
        actor_role=resolved_role,
        isolation_mode=resolved_iso,
        auth_mode="local_demo",
        claims_hash=digest,
    )
