"""Perform read-only HTTP acceptance checks on an approved stamp BFF origin."""

from __future__ import annotations

import argparse
import json
import re
import sys
import warnings
from contextlib import closing
from getpass import GetPassWarning, getpass
from http.client import HTTPException, HTTPResponse, HTTPSConnection
from typing import Literal, NotRequired, TypedDict
from urllib.parse import urlsplit

_MAX_TOKEN_CHARS = 16_384
_MAX_JSON_BYTES = 1_048_576


class Check(TypedDict):
    check: str
    status: Literal["PASS", "FAIL"]
    http_status: int | None
    reason: NotRequired[str]


class Report(TypedDict):
    status: Literal["PASS", "FAIL"]
    checks: list[Check]


def _validate_origin(origin: str) -> tuple[str, int]:
    error = "Origin must be an approved HTTPS DNS origin without a path, credentials, query, or fragment"
    if any(character.isspace() or ord(character) < 32 for character in origin) or "?" in origin or "#" in origin:
        raise ValueError(error)
    try:
        url = urlsplit(origin)
        hostname, port = url.hostname, url.port
    except ValueError:
        raise ValueError(error) from None
    if (
        url.scheme != "https"
        or url.path not in ("", "/")
        or not hostname
        or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", url.netloc)
        or port == 0
    ):
        raise ValueError(error)
    return hostname, port if port is not None else 443


def _read_json(response: HTTPResponse) -> object:
    if response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise ValueError("Expected JSON")
    body = response.read(_MAX_JSON_BYTES + 1)
    if len(body) > _MAX_JSON_BYTES:
        raise ValueError("Response too large")
    return json.loads(body)


def verify_stamp_http(origin: str, run_id: str, token: str) -> Report:
    host, port = _validate_origin(origin)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id):
        raise ValueError("Run ID must contain 1 to 128 ASCII letters, digits, hyphens, or underscores")
    if len(token) > _MAX_TOKEN_CHARS or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token):
        raise ValueError("Supply a compact signed JWT without a Bearer prefix")

    run_path = f"/v1/runs/{run_id}"
    probes = (
        ("postgis_readiness", "/readyz", 200, {"backend": "postgis", "ready": True}, False),
        ("bearer_required", run_path, 401, {"error": "MISSING_BEARER_TOKEN"}, False),
        ("synthetic_run_read", run_path, 200, {"run_id": run_id}, True),
    )
    results: list[Check] = []
    for name, path, expected_status, fields, authenticated in probes:
        headers = {"Accept": "application/json"}
        if authenticated:
            headers["Authorization"] = f"Bearer {token}"
        result: Check = {"check": name, "status": "FAIL", "http_status": None}
        try:
            with closing(HTTPSConnection(host, port, timeout=5)) as conn:
                conn.request("GET", path, headers=headers)
                with conn.getresponse() as response:
                    result["http_status"] = response.status
                    if response.status != expected_status:
                        result["reason"] = f"Expected HTTP {expected_status}"
                    else:
                        payload = _read_json(response)
                        if isinstance(payload, dict) and all(
                            type(payload.get(key)) is type(value) and payload[key] == value
                            for key, value in fields.items()
                        ):
                            result["status"] = "PASS"
                        else:
                            result["reason"] = "Response did not match the expected JSON contract"
        except (OSError, HTTPException):
            result.update(status="FAIL", http_status=None, reason="HTTPS request failed")
        except (ValueError, RecursionError):
            result.update(status="FAIL", reason="Expected a bounded JSON response")
        results.append(result)
        if result["status"] == "FAIL":
            return {"status": "FAIL", "checks": results}
    return {"status": "PASS", "checks": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="Approved stamp BFF HTTPS origin")
    parser.add_argument("--run-id", required=True, help="Existing synthetic valuation run ID visible to the bearer token")
    args = parser.parse_args()
    try:
        if sys.stdin.isatty():
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                token = getpass("Bearer token: ")
        else:
            token = sys.stdin.readline(_MAX_TOKEN_CHARS + 2).rstrip("\r\n")
        report = verify_stamp_http(args.origin, args.run_id, token)
    except (EOFError, GetPassWarning):
        parser.error("Could not read the bearer token without echo; supply it on stdin")
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
