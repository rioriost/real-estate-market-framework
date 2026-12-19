"""The access certificate binds effective SQL and the shipped tile query."""

from __future__ import annotations

import json
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

from tests.security import lean_access_rls as access

ROOT = Path(__file__).resolve().parents[2]


def _compile(verifier):
    if shutil.which("lake") is None:
        pytest.skip("Lean toolchain is not installed")
    result = subprocess.run(
        ["lake", "env", "lean", verifier],
        cwd=ROOT / "formal",
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def certificate():
    return _compile(access.VERIFIER)


@pytest.fixture(scope="module")
def review_certificate():
    return _compile(access.REVIEW_VERIFIER)


@pytest.fixture(scope="module")
def sources():
    return (
        {path.name: path.read_bytes() for path in (ROOT / access.MIGRATION_DIR).glob("*.sql")},
        (ROOT / access.REPOSITORY_SOURCE).read_bytes(),
    )


def test_access_certificate_compiles_and_matches_sources(certificate):
    assert certificate.keys() == {"proof_axioms", "program"}
    assert certificate["proof_axioms"].keys() == set(access.THEOREMS)
    assert all(set(deps) <= {"propext", "Quot.sound"} for deps in certificate["proof_axioms"].values())
    assert certificate["program"].encode() == access.read_program(ROOT)


def test_review_certificate_compiles_and_matches_sources(review_certificate):
    assert review_certificate.keys() == {"proof_axioms", "program"}
    assert review_certificate["proof_axioms"].keys() == {access.REVIEW}
    assert set(review_certificate["proof_axioms"][access.REVIEW]) <= {"propext", "Quot.sound"}
    assert review_certificate["program"].encode() == access.read_review_program(ROOT)


@pytest.mark.parametrize(("before", "after"), [
    (b"SELECT set_config('app.current_tenant_id', %s, true)", b"SELECT set_config('app.current_tenant_id', '', true)"),
    (b"'tile', %s) AS allowed", b"'tile', NULL) AS allowed"),
    (b"(release_id, region, z, z, x, y, release_id, region, layer)",
     b"(release_id, region, 0, z, x, y, release_id, region, layer)"),
    (b"CASE WHEN allowed THEN (", b"CASE WHEN TRUE THEN ("),
    (b"raise PermissionError(\"TILE_NOT_ENTITLED\")", b"return bytes(row[1])"),
])
def test_access_certificate_detects_tile_control_drift(certificate, sources, before, after):
    migrations, repository = sources
    assert repository.count(before) == 1
    assert access.access_program(migrations, repository.replace(before, after)) != certificate["program"].encode()


@pytest.mark.parametrize(("filename", "before", "after"), [
    ("003_rls_and_entitlements.sql", b"AND gis_core.has_region_entitlement", b"OR gis_core.has_region_entitlement"),
    ("005_quality_hardening.sql", b"AND r.is_frozen = TRUE", b"AND TRUE"),
    ("005_quality_hardening.sql", b"AND e.expires_at >= CURRENT_DATE", b"AND TRUE"),
    ("005_quality_hardening.sql", b"p_requested_zoom <= e.max_zoom", b"p_requested_zoom < e.max_zoom"),
    ("007_gis_runtime.sql", b"FOR SELECT TO gis_app_role", b"FOR SELECT"),
    ("020_mesh_count_visibility.sql", b"AND gis_core.has_region_entitlement", b"OR gis_core.has_region_entitlement"),
])
def test_access_extractor_detects_effective_migration_drift(sources, filename, before, after):
    migrations, repository = sources
    assert before in migrations[filename]
    changed = {**migrations, filename: migrations[filename].replace(before, after, 1)}
    with pytest.raises(ValueError, match="Unreviewed change to access migration"):
        access.access_program(changed, repository)


def test_access_extractor_detects_unreviewed_migrations(sources):
    migrations, repository = sources
    with pytest.raises(ValueError, match="Unreviewed access migration sequence"):
        access.access_program({**migrations, "023_new_migration.sql": b"SELECT 1;\n"}, repository)


def test_access_extractor_rejects_rebound_tile_method(sources):
    migrations, repository = sources
    with pytest.raises(ValueError, match="Unreviewed executable repository module statement"):
        access.access_program(migrations, repository + b"\nPostGISRepository.vector_tile = None\n")


@pytest.mark.parametrize(("filename", "before", "after"), [
    ("005_quality_hardening.sql", b"AND e.expires_at >= CURRENT_DATE", b"AND e.expires_at > CURRENT_DATE"),
    ("019_analysis_run_read_scope.sql", b"COALESCE(bool_and", b"COALESCE(bool_or"),
    ("020_mesh_count_visibility.sql", b"AND gis_core.has_region_entitlement", b"OR gis_core.has_region_entitlement"),
])
def test_access_certificate_detects_changed_ddl_after_context_repin(certificate, sources, monkeypatch,
                                                                 filename, before, after):
    migrations, repository = sources
    assert before in migrations[filename]
    changed = {**migrations, filename: migrations[filename].replace(before, after, 1)}
    monkeypatch.setitem(access._MIGRATIONS, filename, sha256(changed[filename]).hexdigest())
    assert access.access_program(changed, repository) != certificate["program"].encode()


@pytest.mark.parametrize(("filename", "before", "after"), [
    ("005_quality_hardening.sql", b"BEFORE INSERT OR UPDATE OR DELETE ON gis_core.run_review",
     b"AFTER INSERT OR UPDATE OR DELETE ON gis_core.run_review"),
    ("006_release_safety.sql", b"NEW.reviewer_id IS DISTINCT FROM gis_core.current_actor_id()",
     b"NEW.created_by IS DISTINCT FROM gis_core.current_actor_id()"),
    ("012_review_run_integrity.sql", b"IF v_is_frozen IS DISTINCT FROM TRUE", b"IF v_is_frozen IS FALSE"),
    ("012_review_run_integrity.sql", b"IF NEW.reviewer_id = v_run_creator", b"IF NEW.reviewer_id <> v_run_creator"),
])
def test_review_certificate_detects_changed_ddl_after_context_repin(review_certificate, sources, monkeypatch,
                                                                 filename, before, after):
    migrations, _ = sources
    assert before in migrations[filename]
    changed = {**migrations, filename: migrations[filename].replace(before, after, 1)}
    monkeypatch.setitem(access._MIGRATIONS, filename, sha256(changed[filename]).hexdigest())
    assert access.review_program(changed) != review_certificate["program"].encode()
