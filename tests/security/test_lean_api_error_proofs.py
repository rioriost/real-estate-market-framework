from __future__ import annotations

import json

import pytest

from tests.security.lean_api_error_proofs import (
    API,
    GIS,
    MARKER,
    POSTGIS,
    PRINCIPAL,
    PROOF_SOURCES,
    SPATIAL,
    render,
)
from tests.security.test_lean_api_contract import ROOT, _lean, _mutate


def test_shipped_api_error_proofs_use_only_approved_axioms() -> None:
    source = render(ROOT)
    assert MARKER not in source
    result = _lean(source)
    assert result.returncode == 0, result.stdout + result.stderr
    audited = json.loads(result.stdout)
    assert set(audited) == set(PROOF_SOURCES)
    assert all(set(axioms) <= {"propext", "Quot.sound"} for axioms in audited.values())


@pytest.mark.parametrize(("path", "old", "new", "reason"), (
    (API, 'except (psycopg.Error, RuntimeError) as exc:', 'except psycopg.Error as exc:', "GET entrypoint"),
    (API, 'self._send_json_bytes(status_code, body)', 'self._send_json_bytes(200, body)', "JSON error serialization"),
    (API, 'err_code = str(exc)', 'err_code = str(exc) or "SOD_SELF_APPROVAL_FORBIDDEN"', "review permission"),
    (API, 'except (ValueError, TypeError, IndexError, OverflowError):',
     'except (ValueError, IndexError, OverflowError):', "handler order for compute_catchment_grid"),
    (POSTGIS, 'code = (exc.diag.message_primary or "").partition(":")[0]',
     'code = (exc.diag.message_primary or "").partition(":")[2]', "SQL diagnostic binding"),
    (PRINCIPAL, 'if require_tenant and not resolved_tenant:',
     'if not resolved_tenant:', "platform principal exclusions"),
    (GIS, 'description: Invalid JSON or catchment parameters\n          content:\n            application/json:\n',
     'description: Invalid JSON or catchment parameters\n          content:\n            text/plain:\n',
     "documented JSON error response"),
    (GIS, 'const: INVALID_TILE_PARAMETERS',
     'const: DIAGNOSTIC, enum: [INVALID_TILE_PARAMETERS]', "combined wire enum and constant"),
))
def test_error_extractor_rejects_unmodeled_bindings(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str, reason: str,
) -> None:
    _mutate(monkeypatch, path, old, new)
    with pytest.raises(ValueError, match=reason):
        render(ROOT)


@pytest.mark.parametrize(("path", "old", "new"), (
    (API, 'self._send_json(404, {"error": code})', 'self._send_json(400, {"error": code})'),
    (API, '"RUN_ALREADY_REVIEWED", "UNFROZEN_RELEASE_REVIEW_FORBIDDEN",',
     '"RUN_ALREADY_REVIEWED",'),
    (API, '"message": "職務分掌（SoD）違反または二重承認禁止により拒否されました。",', '"message": False,'),
    (SPATIAL, 'raise LookupError("MESH_RELEASE_HAS_NO_ENTITLED_CELLS")',
     'raise LookupError("MESH_HAS_NO_CELLS")'),
    (GIS, 'const: INVALID_TILE_PARAMETERS', 'const: INVALID_TILE_QUERY'),
))
def test_lean_refutes_wrong_status_code_message_or_repository_mapping(
    monkeypatch: pytest.MonkeyPatch, path: str, old: str, new: str,
) -> None:
    _mutate(monkeypatch, path, old, new)
    result = _lean(render(ROOT))
    assert result.returncode != 0
    assert "tactic 'decide' proved that the proposition" in result.stdout + result.stderr
