"""
Security, Principal Authentication, Server-Side SoD, and Real AES-256-GCM PII Crypto-Shredding Tests
(`tests/security/test_auth_sod_pii.py`, GIS-01, GIS-02, GIS-03, GIS-09).
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any

import pytest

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
