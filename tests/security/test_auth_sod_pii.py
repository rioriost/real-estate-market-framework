"""
Security, Principal Authentication, Server-Side SoD, and Real AES-256-GCM PII Crypto-Shredding Tests
(`tests/security/test_auth_sod_pii.py`, GIS-01, GIS-02, GIS-03, GIS-09).
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import api.server as api_server
from api.demo.fixtures_repo import (
    DEMO_FIXTURES_REPO,
    DemoFixturesRepository,
    PiiShreddedError,
    load_reference_fixtures,
)
from api.security.principal import (
    PrincipalAuthError,
    authenticate_principal,
    mint_signed_jwt,
    validate_production_auth,
    verify_signed_jwt,
)


def _http_call(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, Any]]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    payload = raw_body if raw_body is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
    req = urllib.request.Request(f"{base_url}{path}", data=payload, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        return err.code, (json.loads(raw) if raw else {})


def test_hs256_jwt_issue_and_verify_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = b"unit-test-hmac-secret-key-2026-32bytes"
    token = mint_signed_jwt(
        tenant_id="tenant-mitsui-stamp",
        actor_id="appraiser-sato",
        actor_role="LICENSED_APPRAISER",
        secret=secret,
        ttl_seconds=300,
    )
    claims = verify_signed_jwt(token, secret=secret)
    assert claims["tenant_id"] == "tenant-mitsui-stamp"
    assert claims["sub"] == "appraiser-sato"
    assert claims["role"] == "LICENSED_APPRAISER"

    # Malformed token
    with pytest.raises(PrincipalAuthError) as exc_info:
        verify_signed_jwt("not-a-jwt", secret=secret)
    assert exc_info.value.error_code == "INVALID_JWT_FORMAT"

    # Tampered signature
    parts = token.split(".")
    with pytest.raises(PrincipalAuthError) as exc_info:
        verify_signed_jwt(f"{parts[0]}.{parts[1]}.dGFtcGVyZWRfc2lnbmF0dXJl", secret=secret)
    assert exc_info.value.error_code == "INVALID_JWT_SIGNATURE"

    # Expired token
    expired_tok = mint_signed_jwt(
        tenant_id="tenant-mitsui-stamp",
        actor_id="appraiser-sato",
        actor_role="LICENSED_APPRAISER",
        secret=secret,
        ttl_seconds=-10,
    )
    with pytest.raises(PrincipalAuthError) as exc_info:
        verify_signed_jwt(expired_tok, secret=secret)
    assert exc_info.value.error_code == "EXPIRED_JWT_TOKEN"


def test_production_requires_pinned_rs256_and_claim_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.delenv("GIS_JWT_ISSUER", raising=False)
    with pytest.raises(ValueError, match="GIS_JWT_ISSUER"):
        validate_production_auth()
    monkeypatch.setenv("GIS_JWT_ISSUER", "https://issuer.example")
    monkeypatch.setenv("GIS_JWT_AUDIENCE", "gis-api")
    monkeypatch.setenv("GIS_JWT_RS256_PUBLIC_KEY", "not a PEM key")
    with pytest.raises(ValueError):
        validate_production_auth()
    with pytest.raises(PrincipalAuthError, match="MISSING_BEARER_TOKEN"):
        authenticate_principal(headers={"X-Tenant-Id": "t1"})

    secret = b"fixture-hmac-key-material-at-least-32-bytes"
    with pytest.raises(PrincipalAuthError, match="UNSUPPORTED_JWT_ALG"):
        verify_signed_jwt(mint_signed_jwt("t1", "actor-1", secret=secret), secret=secret)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("GIS_JWT_RS256_PUBLIC_KEY", pem.decode("ascii"))
    validate_production_auth()

    def encode(data: bytes) -> bytes:
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    def sign(**claims: Any) -> str:
        payload = {"iss": "https://issuer.example", "aud": ["gis-api"], "tid": "t1", "sub": "actor-1",
                   "roles": ["ANALYST"], "exp": int(time.time()) + 600, **claims}
        message = b".".join((encode(b'{"alg":"RS256"}'), encode(json.dumps(payload).encode())))
        signature = encode(key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
        return b".".join((message, signature)).decode("ascii")

    assert authenticate_principal(headers={"Authorization": f"Bearer {sign()}"}).actor_id == "actor-1"
    for substitutions in ({"iss": "wrong"}, {"aud": "wrong"}, {"nbf": int(time.time()) + 60}):
        with pytest.raises(PrincipalAuthError, match="INVALID_JWT_CLAIMS"):
            verify_signed_jwt(sign(**substitutions))
    with pytest.raises(PrincipalAuthError, match="INVALID_JWT_SIGNATURE"):
        verify_signed_jwt(sign().rsplit(".", 1)[0] + ".aW52YWxpZA")


def test_non_demo_does_not_start_or_serve_without_database(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("APP_ENV", "DEMO_MODE", "STORAGE_MODE", "GIS_DATABASE_URL", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit, match="DATABASE_URL"):
        api_server.run_server()
    with api_server.create_api_server(port=0) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}"
            assert _http_call(target, "GET", "/healthz")[1]["storage_backend"] == "unconfigured"
            assert _http_call(target, "GET", "/readyz") == (503, {"error": "DATABASE_NOT_CONFIGURED", "ready": False})
        finally:
            server.shutdown()
            worker.join()

def test_authenticate_principal_claim_binding_and_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "unit-test-hmac-secret-key-2026-32bytes"
    monkeypatch.setenv("GIS_JWT_HS256_SECRET", secret)

    token = mint_signed_jwt(
        tenant_id="tenant-mitsui-stamp",
        actor_id="analyst-tanaka",
        actor_role="ANALYST",
    )

    # Valid JWT with matching headers and body
    p = authenticate_principal(
        headers={
            "Authorization": f"Bearer {token}",
            "X-Tenant-Id": "tenant-mitsui-stamp",
            "X-Actor-Id": "analyst-tanaka",
            "X-Actor-Role": "ANALYST",
        },
        body={"tenant_id": "tenant-mitsui-stamp"},
    )
    assert p.tenant_id == "tenant-mitsui-stamp"
    assert p.role == "ANALYST"
    assert p.auth_mode == "verified_jwt"

    # Header tenant mismatch against JWT
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(
            headers={"Authorization": f"Bearer {token}", "X-Tenant-Id": "tenant-urban-rls"},
            body={},
        )
    assert exc_info.value.error_code == "PRINCIPAL_CLAIM_MISMATCH"

    # Body tenant mismatch against JWT
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(
            headers={"Authorization": f"Bearer {token}"},
            body={"tenant_id": "tenant-urban-rls"},
        )
    assert exc_info.value.error_code == "PRINCIPAL_CLAIM_MISMATCH"

    # Actor header mismatch against JWT
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(
            headers={"Authorization": f"Bearer {token}", "X-Actor-Id": "spoofed-actor"},
            body={},
        )
    assert exc_info.value.error_code == "PRINCIPAL_CLAIM_MISMATCH"

    # Role header mismatch against JWT
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(
            headers={"Authorization": f"Bearer {token}", "X-Actor-Role": "PRIVACY_OFFICER"},
            body={},
        )
    assert exc_info.value.error_code == "PRINCIPAL_CLAIM_MISMATCH"

    # Strict JWT mode in production
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(headers={"X-Tenant-Id": "tenant-mitsui-stamp"}, body={})
    assert exc_info.value.status_code == 401
    assert exc_info.value.error_code == "MISSING_BEARER_TOKEN"

    # Demo mode: header vs body tenant mismatch
    monkeypatch.setenv("APP_ENV", "demo")
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(
            headers={"X-Tenant-Id": "tenant-mitsui-stamp"},
            body={"tenant_id": "tenant-urban-rls"},
        )
    assert exc_info.value.error_code == "PRINCIPAL_HEADER_BODY_MISMATCH"

    # Demo mode: missing tenant context
    with pytest.raises(PrincipalAuthError) as exc_info:
        authenticate_principal(headers={}, body={}, require_tenant=True)
    assert exc_info.value.error_code == "TENANT_CONTEXT_MISSING"


def test_demo_fixtures_repository_encryption_sod_and_shredding() -> None:
    fixtures = load_reference_fixtures()
    assert len(fixtures["tenants"]) >= 2
    assert len(fixtures["comparable_sales"]) >= 5
    assert "catchment_grid" in fixtures

    repo = DemoFixturesRepository()
    sales = repo.get_comparable_sales_for_tenant("tenant-mitsui-stamp")
    assert len(sales) >= 5
    assert repo.pii_vault["parcel-p-001"]["ciphertext_b64"] != ""

    # Provision tenant
    new_t = repo.provision_tenant(
        tenant_id="tenant-test-01",
        display_name="Test Corp",
        isolation_mode="SHARED_RLS",
    )
    assert new_t["isolation_mode"] == "SHARED_RLS"
    assert any(t["tenant_id"] == "tenant-test-01" for t in repo.list_tenants())

    # Save & retrieve run
    saved = repo.save_run(
        {
            "run_id": "val-unit-01",
            "tenant_id": "tenant-mitsui-stamp",
            "created_by": "analyst-tanaka",
            "status": "completed",
        }
    )
    assert repo.get_run("val-unit-01") == saved
    assert repo.get_run("val-missing") is None

    # Real AES-256-GCM decrypt & crypto-shred
    dec = repo.decrypt_parcel_pii(
        tenant_id="tenant-mitsui-stamp",
        parcel_pseudo_id="parcel-p-001",
        actor_id="officer-suzuki",
        actor_role="PRIVACY_OFFICER",
        access_reason="監査検証のための復号リクエスト",
    )
    assert dec["owner_name_cleartext"] != ""
    assert dec["lot_number_cleartext"] != ""

    with pytest.raises(KeyError):
        repo.decrypt_parcel_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id="parcel-999",
            actor_id="officer-suzuki",
            actor_role="PRIVACY_OFFICER",
            access_reason="監査検証のための復号リクエスト",
        )

    shred = repo.shred_parcel_pii(
        tenant_id="tenant-mitsui-stamp",
        parcel_pseudo_id="parcel-p-001",
        actor_id="officer-suzuki",
        actor_role="PRIVACY_OFFICER",
        reason="GDPR/APPI 削除請求",
    )
    assert shred["shredded"] is True

    sales_after = repo.get_comparable_sales_for_tenant("tenant-mitsui-stamp")
    assert any(s["lot_number_masked"] == "[CRYPTO-SHREDDED]" for s in sales_after)

    with pytest.raises(PiiShreddedError):
        repo.decrypt_parcel_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id="parcel-p-001",
            actor_id="officer-suzuki",
            actor_role="PRIVACY_OFFICER",
            access_reason="削除後の再復号試行テスト",
        )


def test_http_api_server_end_to_end_and_negative_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("APP_ENV", "demo")
    monkeypatch.setenv("GIS_JWT_HS256_SECRET", "isolated-demo-test-hmac-key-material")
    monkeypatch.setenv("GIS_API_QUIET", "1")
    DEMO_FIXTURES_REPO.reset()

    httpd = api_server.create_api_server("127.0.0.1", 0)
    port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Health & Readiness & OPTIONS
        st, health = _http_call(base_url, "GET", "/healthz")
        assert st == 200 and health["status"] == "healthy"

        st, ready = _http_call(base_url, "GET", "/readyz")
        assert st == 200 and ready["ready"] is True

        st, _ = _http_call(base_url, "OPTIONS", "/v1/valuations/runs")
        assert st == 200

        # 2. Unknown GET and POST routes (404) & malformed JSON (400)
        st, _ = _http_call(base_url, "GET", "/v1/unknown")
        assert st == 404

        st, _ = _http_call(
            base_url,
            "POST",
            "/v1/valuations/runs",
            headers={"X-Tenant-Id": "tenant-mitsui-stamp"},
            raw_body=b"{not-valid-json",
        )
        assert st == 400

        st, _ = _http_call(
            base_url,
            "POST",
            "/v1/unknown-endpoint",
            headers={"X-Tenant-Id": "tenant-mitsui-stamp"},
            body={},
        )
        assert st == 404

        # 3. Tenant provisioning (201 & 400 invalid mode)
        st, bad_t = _http_call(
            base_url,
            "POST",
            "/cp/v1/tenants",
            body={"tenant_id": "t-bad", "isolation_mode": "INVALID_MODE"},
        )
        assert st == 400 and bad_t["error"] == "INVALID_ISOLATION_MODE"

        st, new_t = _http_call(
            base_url,
            "POST",
            "/cp/v1/tenants",
            body={"tenant_id": "tenant-api-test", "display_name": "API Test", "isolation_mode": "DEPLOYMENT_STAMP"},
        )
        assert st == 201 and new_t["tenant_id"] == "tenant-api-test"

        st, tenants_res = _http_call(base_url, "GET", "/cp/v1/tenants")
        assert st == 200 and any(t["tenant_id"] == "tenant-api-test" for t in tenants_res["tenants"])

        # 4. Valuation & Catchment
        jwt_analyst = mint_signed_jwt(
            tenant_id="tenant-mitsui-stamp",
            actor_id="analyst-tanaka",
            actor_role="ANALYST",
        )
        st, val_res = _http_call(
            base_url,
            "POST",
            "/v1/valuations/runs",
            headers={"Authorization": f"Bearer {jwt_analyst}"},
            body={"as_of": "2026-10-01", "known_at": "2026-10-01", "radius_m": 600, "area_m2": 150},
        )
        assert st == 200 and val_res["total_man_yen"] == 2992.5
        run_id = val_res["run_id"]

        st, cat_res = _http_call(
            base_url,
            "POST",
            "/v1/catchments/runs",
            headers={"Authorization": f"Bearer {jwt_analyst}"},
            body={"cutoff_minutes": 10, "bridge_open": True, "interpolation_mode": "areal"},
        )
        assert st == 200 and cat_res["conservation_holds"] is True

        # 5. Review: unknown run (404), cross-tenant block (403), SoD self-approval block (409), valid approval (200), duplicate block (409)
        jwt_tanaka_appraiser = mint_signed_jwt(
            tenant_id="tenant-mitsui-stamp",
            actor_id="analyst-tanaka",
            actor_role="LICENSED_APPRAISER",
        )
        st, sod_err = _http_call(
            base_url,
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_tanaka_appraiser}"},
            body={"created_by": "spoofed-other-user", "decision": "approved"},
        )
        assert st == 409 and sod_err["error"] == "SOD_SELF_APPROVAL_FORBIDDEN"

        jwt_other_tenant = mint_signed_jwt(
            tenant_id="tenant-urban-rls",
            actor_id="appraiser-sato",
            actor_role="LICENSED_APPRAISER",
        )
        st, cross_err = _http_call(
            base_url,
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_other_tenant}"},
            body={"decision": "approved"},
        )
        assert st == 403 and cross_err["error"] == "CROSS_TENANT_RUN_FORBIDDEN"

        jwt_sato = mint_signed_jwt(
            tenant_id="tenant-mitsui-stamp",
            actor_id="appraiser-sato",
            actor_role="LICENSED_APPRAISER",
        )
        st, not_found_err = _http_call(
            base_url,
            "POST",
            "/v1/runs/val-unknown/reviews",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"decision": "approved"},
        )
        assert st == 404 and not_found_err["error"] == "RUN_NOT_FOUND"

        st, rev_ok = _http_call(
            base_url,
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"decision": "approved"},
        )
        assert st == 200 and rev_ok["decision"] == "approved"

        st, dup_err = _http_call(
            base_url,
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"decision": "approved"},
        )
        assert st == 409 and dup_err["error"] == "RUN_ALREADY_REVIEWED"

        # 6. PII Decrypt & Shred & 410 Gone
        st, short_err = _http_call(
            base_url,
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"parcel_pseudo_id": "parcel-p-001", "access_reason": "abc"},
        )
        assert st == 403 and short_err["error"] == "PII_DECRYPT_FORBIDDEN"

        st, dec_missing = _http_call(
            base_url,
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"parcel_pseudo_id": "parcel-missing", "access_reason": "不動産鑑定評価書の作成に伴う権利関係照会"},
        )
        assert st == 404 and dec_missing["error"] == "PARCEL_NOT_FOUND"

        st, dec_ok = _http_call(
            base_url,
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"parcel_pseudo_id": "parcel-p-001", "access_reason": "不動産鑑定評価書の作成に伴う権利関係照会"},
        )
        assert st == 200 and "owner_name_cleartext" in dec_ok

        st, shred_forbid = _http_call(
            base_url,
            "POST",
            "/v1/pii/shred",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"parcel_pseudo_id": "parcel-p-001"},
        )
        assert st == 403 and shred_forbid["error"] == "PII_SHRED_FORBIDDEN"

        jwt_officer = mint_signed_jwt(
            tenant_id="tenant-mitsui-stamp",
            actor_id="officer-suzuki",
            actor_role="PRIVACY_OFFICER",
        )
        st, shred_missing = _http_call(
            base_url,
            "POST",
            "/v1/pii/shred",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-missing"},
        )
        assert st == 404 and shred_missing["error"] == "PARCEL_NOT_FOUND"

        st, shred_ok = _http_call(
            base_url,
            "POST",
            "/v1/pii/shred",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-001"},
        )
        assert st == 200 and shred_ok["shredded"] is True

        st, gone_err = _http_call(
            base_url,
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-001", "access_reason": "削除後の復号試行検証テスト"},
        )
        assert st == 410 and gone_err["error"] == "PII_CRYPTO_SHREDDED"

        # 7. NL-to-DSL & Audit logs
        st, dsl_res = _http_call(
            base_url,
            "POST",
            "/v1/ai/nl-filter",
            headers={"Authorization": f"Bearer {jwt_analyst}"},
            body={"query_text": "半径500mの商業地で建付地を検索"},
        )
        assert st == 200 and dsl_res["dsl_ast"]["zone_category"] == "commercial"

        st, logs_res = _http_call(
            base_url,
            "GET",
            "/v1/audit-logs",
            headers={"Authorization": f"Bearer {jwt_officer}"},
        )
        assert st == 200
        assert len(logs_res["pii_audit_logs"]) >= 1
        assert len(logs_res["reviews"]) >= 1
    finally:
        httpd.shutdown()
        httpd.server_close()
        DEMO_FIXTURES_REPO.reset()
