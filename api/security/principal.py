#!/usr/bin/env python3
"""Verify bearer tokens and bind request identity to a trusted principal."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

VALID_ROLES = {
    "ANALYST",
    "LICENSED_APPRAISER",
    "COMPLIANCE_AUDITOR",
    "PRIVACY_OFFICER",
    "TENANT_ADMIN",
    "PLATFORM_ADMIN",
    "VIEWER",
}

LOCAL_ISSUER = "urn:gis:local"
LOCAL_AUDIENCE = "api://real-estate-gis-platform"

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
    roles: frozenset[str]

    @property
    def role(self) -> str:
        return self.actor_role


def demo_enabled() -> bool:
    return os.environ.get("APP_ENV", "").strip().lower() != "production" and (
        os.environ.get("STORAGE_MODE", "").strip().lower() == "demo"
        or os.environ.get("APP_ENV", "").strip().lower() == "demo"
        or os.environ.get("DEMO_MODE", "").strip().lower() == "true"
    )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    suffix = "=" * (-len(segment) % 4)
    return base64.b64decode(segment + suffix, altchars=b"-_", validate=True)


def _jwt_secret() -> bytes:
    return os.environ.get("GIS_JWT_HS256_SECRET", "").encode("utf-8")


def _production() -> bool:
    return os.environ.get("APP_ENV", "").strip().lower() == "production"


def _load_rsa_key() -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(os.environ.get("GIS_JWT_RS256_PUBLIC_KEY", "").encode())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("GIS_JWT_RS256_PUBLIC_KEY must be an RSA public key of at least 2048 bits")
    return key


def validate_production_auth() -> None:
    if _production():
        if not all(os.environ.get(name, "").strip() for name in ("GIS_JWT_ISSUER", "GIS_JWT_AUDIENCE")):
            raise ValueError("Production requires GIS_JWT_ISSUER and GIS_JWT_AUDIENCE")
        _load_rsa_key()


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
        "iss": os.environ.get("GIS_JWT_ISSUER", LOCAL_ISSUER),
        "aud": os.environ.get("GIS_JWT_AUDIENCE", LOCAL_AUDIENCE),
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
    signing_key = secret if secret is not None else _jwt_secret()
    if len(signing_key) < 32:
        raise ValueError("HS256 requires an explicitly configured secret of at least 32 bytes")
    sig = hmac.new(signing_key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_signed_jwt(token: str, secret: bytes | None = None) -> dict[str, Any]:
    """Verify the configured signing algorithm and registered claims."""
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
        if len(key) < 32 or not hmac.compare_digest(
            provided_sig, hmac.digest(key, signing_input, "sha256")
        ):
            raise PrincipalAuthError(401, "INVALID_JWT_SIGNATURE: Signature verification failed")
    else:
        raise PrincipalAuthError(401, "UNSUPPORTED_JWT_ALG: JWT signing algorithm not allowed")

    issuer = os.environ.get("GIS_JWT_ISSUER", "" if _production() else LOCAL_ISSUER)
    audience = os.environ.get("GIS_JWT_AUDIENCE", "" if _production() else LOCAL_AUDIENCE)
    audiences = payload.get("aud")
    if isinstance(audiences, str):
        audiences = [audiences]
    if not issuer or not audience or payload.get("iss") != issuer or not isinstance(audiences, list) or audience not in audiences:
        raise PrincipalAuthError(401, "INVALID_JWT_CLAIMS: Incorrect issuer or audience")
    exp = payload.get("exp")
    now = time.time()
    if type(exp) is not int or exp <= now:
        raise PrincipalAuthError(401, "EXPIRED_JWT_TOKEN: Token has expired")
    if "nbf" in payload and (type(payload["nbf"]) is not int or payload["nbf"] > now):
        raise PrincipalAuthError(401, "INVALID_JWT_CLAIMS: Token is not yet valid")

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

    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
        claims = verify_signed_jwt(raw_token)
        claim_tenant = claims.get("tid")
        claim_actor = claims.get("sub")
        roles_list = claims.get("roles")
        roles = tuple(role for role in roles_list if isinstance(role, str) and role in VALID_ROLES) if isinstance(roles_list, list) else ()
        roles = roles or ("VIEWER",)
        claim_role = roles[0]
        claim_iso = str(claims.get("isolation_mode") or "DEPLOYMENT_STAMP").strip()

        if not isinstance(claim_tenant, str) or not claim_tenant.strip() or not isinstance(claim_actor, str) or not claim_actor.strip():
            raise PrincipalAuthError(401, "INVALID_JWT_CLAIMS: Missing tid or sub")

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
            if supplied_role and supplied_role not in roles:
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
            roles=frozenset(roles),
        )

    if strict_jwt_required or auth_header:
        raise PrincipalAuthError(
            401,
            "MISSING_BEARER_TOKEN: Authorization Bearer JWT is required",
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
        roles=frozenset({resolved_role}),
    )
