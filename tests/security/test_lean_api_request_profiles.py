from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from api import server
from tests.security.lean_api_contract import API, CP, GIS, render
from tests.security.test_lean_api_contract import ROOT, _lean, _mutate


@pytest.mark.parametrize(("text", "accepted"), (
    ("\ufeff\u3000 \t", False),
    ("\x85", False),
    ("\ufeff鑑定\u3000", True),
))
def test_request_nonblank_rejects_ecmascript_whitespace_without_weakening_python_trim(text: str, accepted: bool) -> None:
    assert server._schema_nonblank(text) is accepted


def _demo_post(monkeypatch: pytest.MonkeyPatch, path: str, body: dict | None) -> tuple[str | None, int, dict]:
    payload = b"" if body is None else json.dumps(body).encode()
    handler = object.__new__(server.GisApiHandler)
    handler.path = path
    handler.headers = {"Content-Length": str(len(payload))} if payload else {}
    handler.rfile = io.BytesIO(payload)
    handler._principal = lambda **_: SimpleNamespace(tenant_id="demo", actor_id="actor", role="ANALYST")
    recorded = []
    handler._send_checked_json = lambda operation, code, result: recorded.append((operation, code, result))
    handler._send_json = lambda code, result: recorded.append((None, code, result))
    monkeypatch.setattr(server, "get_postgis_repository", lambda: None)
    monkeypatch.setattr(server, "demo_enabled", lambda: True)
    monkeypatch.setattr(server, "DEMO_FIXTURES_REPO", SimpleNamespace(
        save_run=lambda _: None,
        provision_tenant=lambda **fields: fields,
    ))
    monkeypatch.setattr(server, "compute_catchment_grid", lambda **fields: fields)
    monkeypatch.setattr(server, "translate_nl_to_dsl", lambda text: {"query_text": text})

    handler._post()

    [response] = recorded
    return response


def test_demo_catchment_accepts_omitted_postgis_ids_and_passes_compatibility_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    operation, code, result = _demo_post(
        monkeypatch, "/v1/catchments", {"geometry_mode": "geodesic", "interpolation_mode": "areal"},
    )
    assert (operation, code) == ("createCatchmentRun", 200)
    assert (result["store_a"], result["store_b"]) == ((3, 3), (1, 5))
    assert (result["geometry_mode"], result["interpolation_mode"]) == ("geodesic", "areal_polygon")


@pytest.mark.parametrize("bad_store", (None, [1], ["x", 2], [-1, 2], [5, 0], [0, 8]))
def test_demo_catchment_rejects_unusable_coordinate_inputs(monkeypatch: pytest.MonkeyPatch, bad_store) -> None:
    assert _demo_post(monkeypatch, "/v1/catchments", {"store_a": bad_store}) == (
        None, 400, {"error": "INVALID_CATCHMENT_PARAMETERS"},
    )


def test_demo_catchment_retains_iterable_coordinate_coercion(monkeypatch: pytest.MonkeyPatch) -> None:
    operation, code, result = _demo_post(monkeypatch, "/v1/catchments", {"store_a": ["4", 7, "ignored"], "store_b": "03"})
    assert (operation, code, result["store_a"], result["store_b"]) == ("createCatchmentRun", 200, (4, 7), (0, 3))


@pytest.mark.parametrize(("raw", "expected"), (
    (0, ["13101", "13102"]),
    (["13103"], ["13103"]),
    ({"13104": True}, ["13104"]),
))
def test_demo_registration_keeps_convertible_region_inputs(monkeypatch: pytest.MonkeyPatch, raw, expected) -> None:
    operation, code, result = _demo_post(monkeypatch, "/cp/v1/tenants", {
        "tenant_id": "demo-tenant", "display_name": "Demo", "allowed_regions": raw,
    })
    assert (operation, code, result["allowed_regions"]) == ("registerTenant", 201, expected)


def test_demo_registration_rejects_truthy_noniterable_region_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _demo_post(monkeypatch, "/cp/v1/tenants", {
        "tenant_id": "demo-tenant", "display_name": "Demo", "allowed_regions": 7,
    }) == (None, 400, {"error": "INVALID_DEMO_ALLOWED_REGIONS"})


@pytest.mark.parametrize(("body", "status", "result"), (
    (None, 200, {"query_text": ""}),
    ({}, 200, {"query_text": ""}),
    ({"query_text": "土地"}, 200, {"query_text": "土地"}),
    ({"query_text": None}, 400, {"error": "INVALID_NL_QUERY_TEXT"}),
    ({"query_text": 5}, 400, {"error": "INVALID_NL_QUERY_TEXT"}),
))
def test_nl_request_only_defaults_missing_text(monkeypatch: pytest.MonkeyPatch, body, status, result) -> None:
    assert _demo_post(monkeypatch, "/v1/ai/nl-filter", body) == (
        "parseNaturalLanguageFilter" if status == 200 else None, status, result,
    )


def test_absent_demo_body_uses_empty_object_but_still_enforces_required_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    operation, status, catchment = _demo_post(monkeypatch, "/v1/catchments", None)
    assert (operation, status, catchment["store_a"], catchment["store_b"]) == (
        "createCatchmentRun", 200, (3, 3), (1, 5),
    )
    assert _demo_post(monkeypatch, "/cp/v1/tenants", None) == (
        None, 400, {"error": "TENANT_ID_AND_DISPLAY_NAME_REQUIRED"},
    )


def test_body_absence_proof_rejects_required_flag_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    _mutate(monkeypatch, GIS, "requestBody:\n        required: true", "requestBody:\n        required: false")
    result = _lean(render(ROOT))
    assert result.returncode != 0
    assert "requestBodies" in result.stdout + result.stderr


@pytest.mark.parametrize(("path", "old", "new"), (
    (API, "0x3000, 0xFEFF,", "0x3000, 0x0085,"),
    (GIS, "ignored: [subject_site_id]", "optional: [subject_site_id]"),
    (GIS, "enum: [network, euclidean, geodesic]", "enum: [network, euclidean]"),
    (GIS, "default: [3, 3]", "default: [3, 4]"),
    (GIS, "grid: [5, 8]", "grid: [6, 8]"),
    (GIS, "query_text: {type: string, default: ''}", "query_text: {type: string, default: 'other'}"),
    (CP, "fabric_mirror_enabled: {type: boolean, default: true}", "fabric_mirror_enabled: {type: boolean, default: false}"),
))
def test_request_proof_rejects_whitespace_and_demo_contract_drift(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str,
) -> None:
    _mutate(monkeypatch, path, old, new)
    result = _lean(render(ROOT))
    assert result.returncode != 0
    assert "requestFields" in result.stdout + result.stderr


def test_matching_but_invalid_demo_defaults_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    original = "GDPR/APPI 削除請求に基づく暗号学的消去"
    _mutate(monkeypatch, API, original, "abc")
    _mutate(monkeypatch, GIS, original, "abc")
    result = _lean(render(ROOT))
    assert result.returncode != 0
    assert "requestFields" in result.stdout + result.stderr
