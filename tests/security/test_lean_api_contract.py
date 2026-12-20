from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.security.lean_api_contract import (
    API,
    BFF,
    CP,
    GIS,
    MARKER,
    POSTGIS,
    PROOF_SOURCES,
    RESPONSE_VALIDATORS,
    render,
)

ROOT = Path(__file__).resolve().parents[2]


def _lean(source: str) -> subprocess.CompletedProcess[str]:
    if shutil.which("lake") is None:
        pytest.skip("Lean is required for the API contract proof")
    return subprocess.run(  # noqa: S603
        ["lake", "env", "lean", "--stdin"],  # noqa: S607
        cwd=ROOT / "formal",
        input=source,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _mutate(monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str) -> None:
    read = Path.read_text
    target = ROOT / path
    baseline = read(target, encoding="utf-8")
    assert old in baseline

    def changed(file: Path, *args, **kwargs) -> str:
        return baseline.replace(old, new, 1) if file == target else read(file, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", changed)


def test_api_contract_proofs_are_checked_against_both_openapi_documents() -> None:
    source = render(ROOT)
    assert MARKER not in source
    result = _lean(source)
    assert result.returncode == 0, result.stdout + result.stderr
    audited = json.loads(result.stdout)
    assert set(audited) == set(PROOF_SOURCES)
    assert all(set(axioms) <= {"propext", "Quot.sound"} for axioms in audited.values())


@pytest.mark.parametrize(("path", "old", "new"), (
    (API, "self._get()", "self._post()"),
    (API, 'parts[:2] == ["v1", "runs"]', 'parts[:2] == ("v1", "runs")'),
    (BFF, 'const forwardHeaders = {\n          Accept: "application/json",',
     'const forwardHeaders = {\n          Accept: "application/json", "authorization": "test-value",'),
    (POSTGIS, '"ledger_transaction_id": r[9]', '"ledger_transaction_id": r[8]'),
    (GIS, 'parameters: [{$ref: \'#/components/parameters/RunId\'}]',
     'parameters: [{name: another, in: path, required: true, schema: {type: string}}]'),
    (API, 'self._send_checked_json("createValuationRun", 200, res)', 'self._send_json(200, res)'),
    (API, 'validator.is_valid(json.loads(body))', 'validator.is_valid(payload)'),
    (API, 'idempotency_key=self.headers.get("Idempotency-Key")', 'idempotency_key=None'),
    (API, 'get_analysis_run(principal.tenant_id, parts[2])', 'get_analysis_run(principal.tenant_id, parts[1])'),
    (RESPONSE_VALIDATORS, '["application/json"]["schema"]', '["application/json"]'),
    (BFF, 'res.end(payload);', 'res.end("{}");'),
))
def test_unsupported_contract_edits_fail_during_extraction(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str,
) -> None:
    _mutate(monkeypatch, path, old, new)
    with pytest.raises(ValueError, match=path):
        render(ROOT)


@pytest.mark.parametrize(("path", "old", "new"), (
    (API, 'parts[3] == "evidence"', 'parts[3] == "details"'),
    (BFF, 'pathname.startsWith("/control-plane/v1/")', 'pathname.startsWith("/catalog/v1/")'),
    (CP, "enum: [DEPLOYMENT_STAMP, SHARED_RLS]", "enum: [DEPLOYMENT_STAMP]"),
    (API, "not 1 <= cutoff <= 120", "not 0 <= cutoff <= 120"),
    (GIS, "[centroid, areal_polygon, areal]", "[centroid, areal_polygon]"),
    (GIS, "minLength: 1, description: Census release", "minLength: 2, description: Census release"),
    (GIS, "'private, no-store'", "'public'"),
    (GIS, "shredded: {const: true}", "shredded: {const: false}"),
    (CP, "const: UPSTREAM_UNAVAILABLE", "const: API_UNAVAILABLE"),
    (API, 'self._send_checked_json("createValuationRun", 200, res)',
     'self._send_checked_json("createCatchmentRun", 200, res)'),
    (GIS, "const: RESPONSE_CONTRACT_VIOLATION", "const: SERVER_FAILED"),
    (GIS, "name: Idempotency-Key, in: header, schema:", "name: Idempotency-Key, in: header, required: true, schema:"),
))
def test_supported_contract_edits_incompatible_with_runtime_fail_in_lean(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str,
) -> None:
    _mutate(monkeypatch, path, old, new)
    result = _lean(render(ROOT))
    assert result.returncode != 0
    assert "error:" in result.stdout + result.stderr
