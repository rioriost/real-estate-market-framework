"""Exercise the operator's stamp HTTP check without making network calls."""

import json
from http.client import HTTPConnection, HTTPResponse, HTTPSConnection
from io import BytesIO
from typing import Any
from unittest.mock import MagicMock, Mock, call

import pytest

from tests.security import stamp_http_acceptance

HOST = "stamp.example.invalid"
ORIGIN = f"https://{HOST}"
RUN_ID = "Run_abc-123"
RUN_PATH = f"/v1/runs/{RUN_ID}"
TOKEN = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJmaXh0dXJlLW9wZXJhdG9yIn0."
    "c3ludGhldGljLXNpZ25hdHVyZQ"
)
PRIVATE_PAYLOAD = "fixture-private-payload"
EXPECTED_CALLS = [call("/readyz", None), call(RUN_PATH, None), call(RUN_PATH, f"Bearer {TOKEN}")]
CHECK_NAMES = ["postgis_readiness", "bearer_required", "synthetic_run_read"]


@pytest.fixture
def http_get(monkeypatch: pytest.MonkeyPatch) -> Mock:
    responses = Mock(side_effect=AssertionError("Unexpected HTTP GET"))

    def connect(host: str, port: int | None, *, timeout: float) -> Mock:
        assert host == HOST
        assert port in (None, 443)
        assert timeout == 5
        connection = Mock(spec=HTTPSConnection)

        def request(method: str, path: str, *, headers: dict[str, str]) -> None:
            assert method == "GET"
            authorization = next((value for key, value in headers.items() if key.lower() == "authorization"), None)
            connection.getresponse.return_value = responses(path, authorization)

        connection.request.side_effect = request
        return connection

    def no_network(self: HTTPConnection) -> None:
        pytest.fail("An HTTP request bypassed the mocked connection")

    monkeypatch.setattr(stamp_http_acceptance, "HTTPSConnection", connect)
    monkeypatch.setattr(HTTPConnection, "connect", no_network)
    return responses


def _response(
    status: int, *, content_type: str = "application/json", padding: int = 0, **payload: object,
) -> MagicMock:
    headers = {"content-type": content_type}
    if status == 302:
        headers["location"] = "https://redirect.example.invalid/elsewhere"
    body = BytesIO(json.dumps({**payload, "message": PRIVATE_PAYLOAD}).encode() + b" " * padding)
    response = MagicMock(spec=HTTPResponse)
    response.status = status
    response.getheader.side_effect = lambda name, default=None: headers.get(name.lower(), default)
    response.__enter__.return_value = response

    def read(amt: int) -> bytes:
        assert amt > 0
        return body.read(amt)

    response.read.side_effect = read
    return response


def _passing_responses() -> list[MagicMock]:
    return [
        _response(200, ready=True, backend="postgis"),
        _response(401, error="MISSING_BEARER_TOKEN"),
        _response(200, run_id=RUN_ID),
    ]


def _assert_result(result: dict[str, Any], status: str, http_statuses: list[int | None]) -> None:
    assert set(result) == {"status", "checks"}
    assert result["status"] == status
    checks = result["checks"]
    assert isinstance(checks, list)
    assert all(isinstance(check, dict) for check in checks)
    assert [check["check"] for check in checks] == CHECK_NAMES[: len(http_statuses)]
    assert [check["status"] for check in checks] == ["PASS"] * (len(http_statuses) - 1) + [status]
    assert [check["http_status"] for check in checks] == http_statuses
    for check in checks:
        assert set(check) <= {"check", "status", "http_status", "reason"}
    output = json.dumps(result)
    assert TOKEN not in output
    assert PRIVATE_PAYLOAD not in output


@pytest.mark.parametrize("origin", [ORIGIN, f"{ORIGIN}/"])
def test_accepts_ready_postgis_and_authenticated_run(origin: str, http_get: Mock) -> None:
    http_get.side_effect = _passing_responses()

    result = stamp_http_acceptance.verify_stamp_http(origin, RUN_ID, TOKEN)

    assert http_get.call_args_list == EXPECTED_CALLS
    _assert_result(result, "PASS", [200, 401, 200])


@pytest.mark.parametrize(
    ("step", "status", "payload"),
    [
        pytest.param(0, 200, {"ready": True, "backend": "demo_fixtures"}, id="demo-backend"),
        pytest.param(0, 200, {"ready": 1, "backend": "postgis"}, id="non-boolean-readiness"),
        pytest.param(1, 200, {"run_id": RUN_ID}, id="anonymous-access"),
        pytest.param(1, 401, {"error": "INVALID_BEARER_TOKEN"}, id="wrong-401-error"),
        pytest.param(2, 200, {"run_id": RUN_ID.lower()}, id="wrong-run-id"),
        pytest.param(2, 302, {"run_id": RUN_ID}, id="authenticated-redirect"),
    ],
)
def test_stops_on_first_failed_check(step: int, status: int, payload: dict[str, object], http_get: Mock) -> None:
    passed = _passing_responses()[:step]
    failure = _response(status, **payload)
    http_get.side_effect = [*passed, failure]

    result = stamp_http_acceptance.verify_stamp_http(ORIGIN, RUN_ID, TOKEN)

    assert http_get.call_args_list == EXPECTED_CALLS[: step + 1]
    _assert_result(result, "FAIL", [*(response.status for response in passed), status])
    if status == 302:
        failure.read.assert_not_called()


@pytest.mark.parametrize(
    ("content_type", "padding"),
    [
        pytest.param("text/html", 0, id="untrusted-content-type"),
        pytest.param("application/json", 2 * 1024 * 1024, id="oversized-json"),
    ],
)
def test_refuses_untrusted_readiness_response(content_type: str, padding: int, http_get: Mock) -> None:
    http_get.side_effect = [_response(200, content_type=content_type, padding=padding, ready=True, backend="postgis")]

    result = stamp_http_acceptance.verify_stamp_http(ORIGIN, RUN_ID, TOKEN)

    assert http_get.call_args_list == EXPECTED_CALLS[:1]
    _assert_result(result, "FAIL", [200])


@pytest.mark.parametrize(
    ("origin", "run_id", "token"),
    [
        pytest.param(ORIGIN.replace("https:", "http:"), RUN_ID, TOKEN, id="http-origin"),
        pytest.param("https://", RUN_ID, TOKEN, id="missing-host"),
        pytest.param("https://user:password@stamp.example.invalid", RUN_ID, TOKEN, id="userinfo"),
        pytest.param(f"{ORIGIN}/api", RUN_ID, TOKEN, id="origin-path"),
        pytest.param(f"{ORIGIN}?name=value", RUN_ID, TOKEN, id="origin-query"),
        pytest.param(f"{ORIGIN}?", RUN_ID, TOKEN, id="empty-query"),
        pytest.param(f"{ORIGIN}#fragment", RUN_ID, TOKEN, id="origin-fragment"),
        pytest.param(f"{ORIGIN}#", RUN_ID, TOKEN, id="empty-fragment"),
        pytest.param(ORIGIN, "", TOKEN, id="empty-run-id"),
        pytest.param(ORIGIN, "run/other", TOKEN, id="run-id-path"),
        pytest.param(ORIGIN, "run%2Fother", TOKEN, id="encoded-run-id-path"),
        pytest.param(ORIGIN, "run-é", TOKEN, id="non-ascii-run-id"),
        pytest.param(ORIGIN, RUN_ID, "opaque-token", id="non-jwt-token"),
        pytest.param(ORIGIN, RUN_ID, "header..signature", id="empty-jwt-segment"),
        pytest.param(ORIGIN, RUN_ID, f"{TOKEN}\r\nX-Extra: value", id="jwt-header-injection"),
    ],
)
def test_rejects_invalid_inputs_before_http(origin: str, run_id: str, token: str, http_get: Mock) -> None:
    with pytest.raises(ValueError):
        stamp_http_acceptance.verify_stamp_http(origin, run_id, token)

    http_get.assert_not_called()


def test_transport_failure_does_not_leak_token_or_diagnostics(
    http_get: Mock, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str],
) -> None:
    diagnostic = "fixture-private-transport-detail"
    failure = TimeoutError(f"{diagnostic}: {TOKEN}")
    http_get.side_effect = [*_passing_responses()[:2], failure]

    result = stamp_http_acceptance.verify_stamp_http(ORIGIN, RUN_ID, TOKEN)

    assert http_get.call_args_list == EXPECTED_CALLS
    _assert_result(result, "FAIL", [200, 401, None])
    captured = capsys.readouterr()
    for output in (json.dumps(result), caplog.text, captured.out, captured.err):
        assert diagnostic not in output
        assert TOKEN not in output
