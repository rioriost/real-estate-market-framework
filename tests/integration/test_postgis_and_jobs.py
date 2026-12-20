"""
Live PostGIS 17 Repository, Dataset Staging, and Lease-Fenced Worker Queue Integration Tests
(`tests/integration/test_postgis_and_jobs.py`, GIS-05, GIS-06, GIS-07, GIS-10, GIS-12, GIS-13, GIS-16).
"""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from statistics import median
from threading import Thread
from time import monotonic, sleep
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import psycopg
import pytest
from azure.confidentialledger import ConfidentialLedgerClient
from azure.confidentialledger.receipt import compute_claims_digest
from azure.core.credentials import AccessToken
from azure.core.exceptions import ServiceResponseError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from psycopg.conninfo import make_conninfo
from requests import Response, Session

from api.demo.fixtures_repo import PiiShreddedError
from api.repositories.postgis_repo import PiiErasurePendingError, PostGISRepository
from api.security import pii_keys
from api.security.principal import mint_signed_jwt, validate_production_auth
from api.server import create_api_server
from jobs import anchor_audit_ledger as ledger
from jobs.ingest_and_worker import (
    DatasetStagingManager,
    LeaseFencedJobQueue,
    PostGISDatasetStaging,
    inspect_and_subdivide_feature,
    subdivide_geometry_preserving_area,
)
from tests.integration import benchmark_postgis_http as benchmark
from tests.integration import compare_postgis_benchmarks as benchmark_comparison
from tests.jwt_fixtures import sign_rs256_test_jwt
from tests.security import postgis_preflight

ADMIN_DSN = os.environ.get("GIS_ADMIN_DATABASE_URL", "")
APP_DSN = os.environ.get("GIS_TEST_DATABASE_URL", "")
PLATFORM_DSN = os.environ.get("GIS_TEST_PLATFORM_DATABASE_URL", "")
LEDGER_DSN = os.environ.get("GIS_TEST_LEDGER_DATABASE_URL", "")
LEDGER_ENDPOINT = "https://synthetic.confidential-ledger.azure.com"
KEY_URL = "https://synthetic-pii.vault.azure.net/keys/parcel-kek/"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture()
def postgis_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verified_postgis_fixture: None,
) -> Generator[PostGISRepository, None, None]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("GIS_PII_KEY_DIRECTORY", str(tmp_path))
    monkeypatch.delenv("GIS_PII_KEY_VOLUME_ID", raising=False)
    monkeypatch.delenv("GIS_PII_KEY_VAULT_KEY_ID", raising=False)
    monkeypatch.delenv("GIS_PII_MANAGED_IDENTITY_CLIENT_ID", raising=False)
    monkeypatch.setenv("GIS_JWT_HS256_SECRET", "synthetic-tests-only-hmac-key-material")
    seed_sql = (REPO_ROOT / "db" / "seed" / "seed_synthetic_tokyo.sql").read_text(encoding="utf-8")
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(
            "TRUNCATE gis_core.run_review, gis_core.comparable_evidence, "
            "gis_core.mesh_contribution, gis_core.analysis_run, gis_core.async_job, "
            "owner_pii.parcel_owner_vault, owner_pii.pii_decryption_audit, "
            "gis_audit.ledger_outbox, gis_audit.ledger_destination CASCADE;"
        )
        conn.execute(seed_sql)
    repo = PostGISRepository(dsn=APP_DSN, admin_dsn=PLATFORM_DSN)
    for parcel in ("parcel-p-001", "parcel-p-002"):
        repo.store_pii("tenant-mitsui-stamp", parcel, "Synthetic lot", "Synthetic owner", "MASKED", "MASKED")
    yield repo
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(
            "TRUNCATE gis_core.run_review, gis_core.comparable_evidence, "
            "gis_core.mesh_contribution, gis_core.analysis_run, gis_core.async_job, "
            "owner_pii.parcel_owner_vault, owner_pii.pii_decryption_audit, "
            "gis_audit.ledger_outbox, gis_audit.ledger_destination CASCADE;"
        )
        conn.execute(seed_sql)


@pytest.fixture(scope="session")
def verified_postgis_fixture() -> None:
    evidence = postgis_preflight.verify_postgis_environment()
    if evidence["status"] != "PASS":
        pytest.fail(f"Disposable PostGIS fixture preflight: {evidence['error']}")


@pytest.mark.parametrize(("publication", "setup", "allowed"), [
    ("pub_fabric_onelake_gis", "", True),
    (
        "fabric_fixture_multi",
        "CREATE PUBLICATION fabric_fixture_multi FOR TABLE gis_core.fabric_sales_snapshot, gis_core.dataset_release;",
        False,
    ),
    ("fabric_fixture_all", "CREATE PUBLICATION fabric_fixture_all FOR ALL TABLES;", False),
    ("fabric_fixture_schema", "CREATE PUBLICATION fabric_fixture_schema FOR TABLES IN SCHEMA gis_core;", False),
    ("fabric_fixture_empty", "CREATE PUBLICATION fabric_fixture_empty;", False),
    ("fabric_fixture_untracked", "", False),
    (None, "", False),
])
def test_fabric_publication_verifier_requires_the_selected_snapshot_only(
    verified_postgis_fixture: None, publication: str | None, setup: str, allowed: bool,
) -> None:
    args = ["psql", ADMIN_DSN, "-XqAt", "-v", "ON_ERROR_STOP=1"]
    if publication is not None:
        args.extend(("-v", f"fabric_publication={publication}"))
    result = subprocess.run(
        [
            *args,
            "-c", f"BEGIN; {setup}",
            "-f", str(REPO_ROOT / "infra/fabric/verify-onelake-publication.sql"),
            "-c", "ROLLBACK;",
        ],
        capture_output=True, text=True, check=False, timeout=10,
    )
    if allowed:
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "PASS"
    else:
        assert result.returncode == 3
        assert "FABRIC_PUBLICATION_NOT_SNAPSHOT_ONLY" in result.stderr
        assert not result.stdout.strip()


def _mark_key_volume(directory: Path) -> str:
    volume_id = uuid4().hex
    marker = directory / pii_keys.VOLUME_ID_FILE
    marker.write_text(f"{volume_id}\n", encoding="ascii")
    marker.chmod(0o600)
    return volume_id


def test_release_safety_migration_preserves_legacy_keys_hidden_from_owner(verified_postgis_fixture: None) -> None:
    migration = (REPO_ROOT / "db" / "migrations" / "006_release_safety.sql").read_bytes()
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn, conn.transaction(force_rollback=True):
        conn.execute(
            """
            CREATE ROLE gis_pii_migration_test_owner NOLOGIN NOBYPASSRLS;
            GRANT USAGE ON SCHEMA gis_core TO gis_pii_migration_test_owner;
            GRANT USAGE, CREATE ON SCHEMA owner_pii TO gis_pii_migration_test_owner;
            SET LOCAL ROLE gis_pii_migration_test_owner;
            CREATE TABLE owner_pii.parcel_encryption_key (tenant_id TEXT NOT NULL, dek_secret TEXT);
            ALTER TABLE owner_pii.parcel_encryption_key ENABLE ROW LEVEL SECURITY;
            ALTER TABLE owner_pii.parcel_encryption_key FORCE ROW LEVEL SECURITY;
            CREATE POLICY p_tenant_parcel_key ON owner_pii.parcel_encryption_key
                USING (tenant_id = gis_core.current_tenant_id())
                WITH CHECK (tenant_id = gis_core.current_tenant_id());
            SET LOCAL app.current_tenant_id = 'synthetic-key-tenant';
            INSERT INTO owner_pii.parcel_encryption_key VALUES ('synthetic-key-tenant', 'fixture-key');
            RESET app.current_tenant_id;
            """
        )
        assert conn.execute("SELECT dek_secret FROM owner_pii.parcel_encryption_key").fetchall() == []
        with pytest.raises(psycopg.errors.RaiseException) as blocked, conn.transaction():
            conn.execute(migration)
        assert blocked.value.diag.message_primary == (
            "LEGACY_PII_REQUIRES_MIGRATION: re-import from a trusted source and retire legacy snapshots before enabling PII"
        )
        assert conn.execute(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'owner_pii.parcel_encryption_key'::regclass"
        ).fetchone() == (True, True)
        conn.execute("SET LOCAL app.current_tenant_id = 'synthetic-key-tenant'")
        assert conn.execute("SELECT dek_secret FROM owner_pii.parcel_encryption_key").fetchall() == [("fixture-key",)]


@pytest.mark.parametrize("ledger_login", ["ledger", "application", "admin"])
def test_postgis_preflight_requires_dedicated_non_owner_logins(ledger_login: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if ledger_login != "ledger":
        monkeypatch.setenv("GIS_TEST_LEDGER_DATABASE_URL", APP_DSN if ledger_login == "application" else ADMIN_DSN)
    evidence = postgis_preflight.verify_postgis_environment()
    if ledger_login == "ledger":
        assert evidence["status"] == "PASS", evidence
        assert evidence["same_database_verified"] is True
        assert evidence["fixture_inputs_verified"] is True
        assert evidence["roles_verified"] == ["admin", "application", "platform", "ledger"]
    else:
        assert evidence["status"] == "FAIL"
        assert "ledger DSN must use a separate non-owner gis_ledger_worker_role login" in evidence["error"]


def test_postgis_preflight_rejects_another_database_on_the_same_server(monkeypatch: pytest.MonkeyPatch) -> None:
    assert APP_DSN and os.environ.get("GIS_TEST_ISOLATED") == "1"
    with psycopg.connect(APP_DSN) as conn:
        other_database = "postgres" if conn.info.dbname != "postgres" else "template1"
    monkeypatch.setenv("GIS_TEST_DATABASE_URL", make_conninfo(APP_DSN, dbname=other_database))
    evidence = postgis_preflight.verify_postgis_environment()
    assert evidence["same_database_verified"] is False
    if evidence["status"] == "BLOCKED":
        assert evidence["error"] == "Could not connect to or probe the application database login"
    else:
        assert evidence["status"] == "FAIL"
        assert evidence["error"] == "The application DSN did not resolve to the admin database"


def test_postgis_preflight_rejects_a_changed_fixture_input(monkeypatch: pytest.MonkeyPatch) -> None:
    scripts = postgis_preflight.fixture_scripts()
    path, body = scripts[0]
    monkeypatch.setattr(postgis_preflight, "fixture_scripts", lambda: [(path, body + b"\n"), *scripts[1:]])
    evidence = postgis_preflight.verify_postgis_environment()
    assert evidence["status"] == "FAIL"
    assert evidence["same_database_verified"] is True
    assert evidence["fixture_inputs_verified"] is False
    assert "Applied fixture inputs do not match" in evidence["error"]


def test_postgis_sets_transaction_context_in_one_statement(verified_postgis_fixture: None) -> None:
    repo = PostGISRepository(APP_DSN)
    tenant = "tenant-mitsui-stamp"
    actor = "fixture 'actor;"
    role = "LICENSED_APPRAISER"
    query = "SELECT gis_core.current_tenant_id(), gis_core.current_actor_id(), gis_core.current_actor_role()"
    with psycopg.connect(repo.dsn, autocommit=True) as conn:
        assert conn.execute(query).fetchone() == (None, None, "VIEWER")
        for transaction in (conn.transaction(), conn.transaction(force_rollback=True)):
            with transaction:
                recorder = Mock(wraps=conn)
                repo._set_tx_context(recorder, tenant, actor, role)
                assert recorder.execute.call_count == 1
                assert conn.execute(query).fetchone() == (tenant, actor, role)
                assert conn.execute("SELECT DISTINCT tenant_id FROM gis_core.site_point").fetchall() == [(tenant,)]
            assert conn.execute(query).fetchone() == (None, None, "VIEWER")
            assert conn.execute("SELECT count(*) FROM gis_core.site_point").fetchone() == (0,)


def test_valuation_benchmark_requires_a_complete_finite_baseline(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    query_settings = {
        "effective_io_concurrency": "1", "hash_mem_multiplier": "2", "max_parallel_workers": "8",
        "max_worker_processes": "8", "shared_buffers": "128MB", "temp_buffers": "8MB", "work_mem": "4MB",
        "enable_seqscan": "on", "jit": "on", "jit_above_cost": "100000", "plan_cache_mode": "auto",
    }
    conditions = {
        "requests": 200, "valuation_fixture_sha256": "fixture", "workload": benchmark_comparison.REPLAY_WORKLOAD,
        "fixture_verification": benchmark_comparison.FIXTURE_VERIFICATION, "query_settings": query_settings,
    }
    report = {
        "scope": "synthetic_local_postgis", "conditions": conditions, "errors": 0,
        "successful_requests": 200, "p95_ms": 100.0, "warmed_run_id": "warmed-valuation",
        "applied_fixture_inputs_sha256": "a" * 64,
    }
    for overrides in (
        {"p95_ms": float("nan")}, {"p95_ms": float("inf")}, {"p95_ms": 0}, {"successful_requests": 199},
        {"scope": "production"}, {"conditions": {**conditions, "valuation_fixture_sha256": "other"}},
        {"conditions": {**conditions, "workload": benchmark_comparison.LEGACY_CREATE_WORKLOAD, "starting_visible_runs": 0}},
        {"conditions": {key: value for key, value in conditions.items() if key != "fixture_verification"}},
        {"conditions": {key: value for key, value in conditions.items() if key != "query_settings"}},
        {"conditions": {**conditions, "query_settings": {**query_settings, "enable_seqscan": "off"}}},
        {"applied_fixture_inputs_sha256": None},
        {"warmed_run_id": " "},
    ):
        path.write_text(json.dumps({**report, **overrides}), encoding="utf-8")
        with pytest.raises(ValueError, match="Report must|Report p95_ms|verified warmed run"):
            benchmark._read_baseline(path, conditions)
    path.write_text(json.dumps(report), encoding="utf-8")
    p95 = benchmark._read_baseline(path, conditions)
    assert not benchmark_comparison.requires_review(110.0, p95)
    assert benchmark_comparison.requires_review(110.001, p95)

    incomplete_conditions = {**conditions, "query_settings": {key: value for key, value in query_settings.items() if key != "work_mem"}}
    path.write_text(json.dumps({**report, "conditions": incomplete_conditions}), encoding="utf-8")
    with pytest.raises(ValueError, match="Incomplete PostgreSQL planner or query resource settings"):
        benchmark._read_baseline(path, incomplete_conditions)

    create_conditions = {**conditions, "workload": benchmark_comparison.CREATE_WORKLOAD}
    path.write_text(json.dumps({**report, "conditions": create_conditions}), encoding="utf-8")
    with pytest.raises(ValueError, match="requires recorded PostgreSQL write configuration"):
        benchmark._read_baseline(path, create_conditions)


@pytest.mark.parametrize("workload", [benchmark_comparison.LEGACY_CREATE_WORKLOAD, benchmark_comparison.CREATE_WORKLOAD])
def test_valuation_creation_benchmark_baseline_requires_verified_writes(tmp_path: Path, workload: str) -> None:
    conditions: dict[str, object] = {"requests": 200, "workload": workload, "starting_visible_runs": 0}
    if workload == benchmark_comparison.CREATE_WORKLOAD:
        conditions["write_configuration"] = {
            "settings": {
                "fsync": "on", "full_page_writes": "on", "synchronous_commit": "on", "wal_level": "replica",
                "wal_sync_method": "fdatasync", "wal_compression": "off", "commit_delay": "0", "commit_siblings": "5",
            },
            "synchronous_standbys_configured": False,
            "relation_persistence": {"analysis_run": "p", "comparable_evidence": "p"},
        }
    report = {
        "scope": benchmark_comparison.SCOPE, "conditions": conditions, "errors": 0,
        "successful_requests": 200, "p95_ms": 100.0,
    }
    path = tmp_path / "create-baseline.json"
    for incomplete in (report, {**report, "verified_new_runs": 0}, {**report, "verified_new_runs": 200.0}):
        path.write_text(json.dumps(incomplete), encoding="utf-8")
        with pytest.raises(ValueError, match="verified new run for every measured request"):
            benchmark._read_baseline(path, conditions)
    valid_result = {**report, "verified_new_runs": 200}
    for expected, reported in ((1, 1), (0, False)):
        bad_conditions = {**conditions, "starting_visible_runs": reported}
        path.write_text(json.dumps({**valid_result, "conditions": bad_conditions}), encoding="utf-8")
        with pytest.raises(ValueError, match="start with zero visible runs"):
            benchmark._read_baseline(path, {**conditions, "starting_visible_runs": expected})
    path.write_text(json.dumps(valid_result), encoding="utf-8")
    assert benchmark._read_baseline(path, conditions) == 100.0


def _write_repeat_group(tmp_path: Path, group: str, p95s: list[float]) -> list[Path]:
    conditions = {
        "environment": "postgres-fixture", "host": "local", "python": "3.12", "database": ["PostgreSQL 17", "PostGIS 3.5"],
        "valuation_fixture_sha256": "a" * 64, "seed_file_sha256": "b" * 64,
        "workload": benchmark_comparison.REPLAY_WORKLOAD, "request": {"method": "POST", "path": benchmark.PATH},
        "warmup": 20, "requests": 200, "concurrency": 8,
    }
    paths = []
    for i, p95 in enumerate(p95s):
        path = tmp_path / f"{group}-{i}.json"
        path.write_text(json.dumps({
            "scope": benchmark_comparison.SCOPE, "conditions": conditions, "errors": 0, "successful_requests": 200,
            "p95_ms": p95, "measurement_id": uuid4().hex, "source_sha256": ("c" if group == "baseline" else "d") * 64,
            "warmed_run_id": f"{group}-{i}",
        }), encoding="utf-8")
        paths.append(path)
    return paths


@pytest.mark.parametrize(("p95s", "status", "exit_code"), [
    ([105, 109, 110], "WITHIN_THRESHOLD", 0),
    ([104, 108, 118], "INCONCLUSIVE", 3),
    ([115.5, 117, 118], "INCONCLUSIVE", 3),
    ([115.501, 117, 118], "REVIEW", 2),
])
def test_valuation_benchmark_repeat_comparison(
    p95s: list[float], status: str, exit_code: int, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write_repeat_group(tmp_path, "baseline", [100, 102, 105])
    candidate = _write_repeat_group(tmp_path, "candidate", p95s)
    argv = ["--baseline", *map(str, baseline), "--candidate", *map(str, candidate)]
    assert benchmark_comparison.main(argv) == exit_code
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == status
    assert [sample["p95_ms"] for sample in report["candidate"]] == p95s


@pytest.mark.parametrize(("invalid", "error"), [
    ("few", "at least 3 independent reports"),
    ("duplicate", "Repeated measurement_id"),
    ("legacy", "valid measurement_id"),
    ("source", "Source fingerprint changed"),
    ("conditions", "identical conditions"),
    ("failed", "zero errors"),
    ("missing_warmed_run", "verified warmed run"),
])
def test_valuation_benchmark_repeat_comparison_rejects_invalid_reports(
    invalid: str, error: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = _write_repeat_group(tmp_path, "baseline", [100, 102, 104])
    candidate = _write_repeat_group(tmp_path, "candidate", [110, 111, 112])
    report = json.loads(candidate[1].read_text(encoding="utf-8"))
    if invalid == "few":
        baseline, candidate = baseline[:2], candidate[:2]
    elif invalid == "duplicate":
        candidate[1].write_bytes(baseline[0].read_bytes())
    else:
        if invalid == "legacy":
            del report["measurement_id"]
        elif invalid == "source":
            report["source_sha256"] = "e" * 64
        elif invalid == "conditions":
            report["conditions"]["concurrency"] = 4
        elif invalid == "failed":
            report["errors"] = 1
        elif invalid == "missing_warmed_run":
            del report["warmed_run_id"]
        candidate[1].write_text(json.dumps(report), encoding="utf-8")
    argv = ["--baseline", *map(str, baseline), "--candidate", *map(str, candidate)]
    assert benchmark_comparison.main(argv) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert error in captured.err


def test_valuation_benchmark_source_fingerprint_tracks_local_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    migration = tmp_path / "db/migrations/023_fixture.sql"
    migration.parent.mkdir(parents=True)
    before = benchmark._source_sha256()
    migration.write_text("SELECT 1;\n", encoding="utf-8")
    after = benchmark._source_sha256()
    assert after != before
    subprocess.run(["git", "add", str(migration)], cwd=tmp_path, check=True)
    assert benchmark._source_sha256() == after
    migration.write_text("SELECT 2;\n", encoding="utf-8")
    assert benchmark._source_sha256() != after
    migration.unlink()
    assert benchmark._source_sha256() == before


def test_valuation_benchmark_detects_subject_site_drift(postgis_repo: PostGISRepository) -> None:
    before = benchmark._database_snapshot(postgis_repo.dsn)
    site = ("tenant-mitsui-stamp", "subj-101")
    with psycopg.connect(ADMIN_DSN) as conn:
        original = conn.execute(
            "SELECT ST_AsEWKB(geom) FROM gis_core.site_point WHERE tenant_id = %s AND site_id = %s", site,
        ).fetchone()
        assert original is not None
        assert conn.execute(
            "UPDATE gis_core.site_point SET geom = ST_Translate(geom, 0.001, 0) WHERE tenant_id = %s AND site_id = %s", site,
        ).rowcount == 1
    try:
        after = benchmark._database_snapshot(postgis_repo.dsn)
        assert before[:2] == after[:2]
        assert before[2] != after[2]
    finally:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.site_point SET geom = ST_GeomFromEWKB(%s) WHERE tenant_id = %s AND site_id = %s",
                (original[0], *site),
            )
    assert benchmark._database_snapshot(postgis_repo.dsn) == before


def test_valuation_benchmark_rejects_a_different_replay_run(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgis_repo.dsn)
    monkeypatch.setenv("STORAGE_MODE", "postgis")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GIS_API_QUIET", "1")
    monkeypatch.setattr(sys, "argv", ["benchmark_postgis_http", "--environment", "pytest"])
    monkeypatch.setattr(benchmark, "WARMUP", 2)
    monkeypatch.setattr(benchmark, "REQUESTS", 2)
    monkeypatch.setattr(benchmark, "CONCURRENCY", 1)
    run_valuation = PostGISRepository.run_valuation
    calls = 0

    def run_valuation_with_drift(self: PostGISRepository, **kwargs):
        nonlocal calls
        calls += 1
        result = run_valuation(self, **kwargs)
        return {**result, "run_id": "unexpected-run"} if calls > benchmark.WARMUP else result

    monkeypatch.setattr(PostGISRepository, "run_valuation", run_valuation_with_drift)
    assert benchmark.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["successful_requests"] == 0
    assert report["errors"] == 2
    assert report["p95_ms"] is None
    assert report["first_error"] == "Valuation response did not match the warmed run"


def _configure_valuation_creation_benchmark(dsn: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn)
    monkeypatch.setenv("STORAGE_MODE", "postgis")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GIS_API_QUIET", "1")
    monkeypatch.setattr(sys, "argv", ["benchmark_postgis_http", "--environment", "pytest", "--workload", "create"])
    monkeypatch.setattr(benchmark, "WARMUP", 2)
    monkeypatch.setattr(benchmark, "REQUESTS", 2)
    monkeypatch.setattr(benchmark, "CONCURRENCY", 1)


@pytest.mark.parametrize("when", ["before", "after"])
def test_valuation_creation_benchmark_requires_current_fixture(
    when: str, postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    _configure_valuation_creation_benchmark(postgis_repo.dsn, monkeypatch)
    scripts = postgis_preflight.fixture_scripts()
    checks = 0

    def fixture_scripts() -> list[tuple[str, bytes]]:
        nonlocal checks
        checks += 1
        return scripts if when == "after" and checks == 1 else scripts[:-1]

    monkeypatch.setattr(postgis_preflight, "fixture_scripts", fixture_scripts)
    if when == "before":
        def unexpected(*_args, **_kwargs) -> None:
            pytest.fail("The HTTP server started with a mismatched fixture receipt")

        monkeypatch.setattr(benchmark, "create_api_server", unexpected)
        with pytest.raises(SystemExit) as rejection:
            benchmark.main()
        assert rejection.value.code == 2
        assert "Applied fixture inputs do not match" in capsys.readouterr().err
    else:
        with pytest.raises(RuntimeError, match="Cannot reverify benchmark fixture: Applied fixture inputs do not match"):
            benchmark.main()
        assert capsys.readouterr().out == ""


@pytest.mark.parametrize("damage_projection", [None, "missing", "corrupt"])
def test_valuation_creation_benchmark_requires_committed_evidence(
    damage_projection: str | None, postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    _configure_valuation_creation_benchmark(postgis_repo.dsn, monkeypatch)
    run_valuation = PostGISRepository.run_valuation
    calls = 0

    def run_valuation_with_optional_projection_damage(self: PostGISRepository, **kwargs):
        nonlocal calls
        calls += 1
        result = run_valuation(self, **kwargs)
        if damage_projection and calls > benchmark.WARMUP:
            mutation = (
                "DELETE FROM gis_core.comparable_evidence" if damage_projection == "missing"
                else "UPDATE gis_core.comparable_evidence SET reason = 'wrong reason'"
            )
            with psycopg.connect(ADMIN_DSN) as conn:
                conn.execute("ALTER TABLE gis_core.comparable_evidence DISABLE TRIGGER trg_comparable_evidence_immutability")
                assert conn.execute(
                    mutation + " WHERE tenant_id = %s AND run_id = %s AND sale_id = 'D'",
                    (result["tenant_id"], result["run_id"]),
                ).rowcount == 1
                conn.execute("ALTER TABLE gis_core.comparable_evidence ENABLE TRIGGER trg_comparable_evidence_immutability")
        return result

    monkeypatch.setattr(PostGISRepository, "run_valuation", run_valuation_with_optional_projection_damage)
    assert benchmark.main() == int(damage_projection is not None)
    report = json.loads(capsys.readouterr().out)
    assert report["conditions"]["starting_visible_runs"] == 0
    assert report["conditions"]["workload"] == benchmark_comparison.CREATE_WORKLOAD
    assert report["conditions"]["write_configuration"] == benchmark._write_configuration(postgis_repo.dsn)
    if damage_projection:
        assert report["verified_new_runs"] == 0
        assert report["errors"] == 2
        assert report["p95_ms"] is None
        assert report["first_error"] == "Created valuation or its evidence did not match the persisted records"
    else:
        assert report["verified_new_runs"] == 2
        assert report["errors"] == 0
        with pytest.raises(SystemExit) as rejection:
            benchmark.main()
        assert rejection.value.code == 2
        assert "freshly seeded disposable database" in capsys.readouterr().err


@pytest.mark.parametrize("unsafe", ["asynchronous_commit", "unlogged_evidence"])
def test_valuation_creation_benchmark_refuses_weaker_writes(
    unsafe: str, postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    dsn = postgis_repo.dsn
    if unsafe == "asynchronous_commit":
        dsn = make_conninfo(dsn, options="-c synchronous_commit=off")
        error = "requires synchronous_commit=on or local"
    else:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("ALTER TABLE gis_core.comparable_evidence SET UNLOGGED")
        error = "requires WAL-logged analysis run and comparable evidence tables"
    _configure_valuation_creation_benchmark(dsn, monkeypatch)

    def unexpected(*_args, **_kwargs) -> None:
        pytest.fail("The HTTP server started when write configuration was unsafe")

    monkeypatch.setattr(benchmark, "create_api_server", unexpected)
    try:
        with pytest.raises(SystemExit) as rejection:
            benchmark.main()
        assert rejection.value.code == 2
        captured = capsys.readouterr()
        assert captured.out == "" and error in captured.err
    finally:
        if unsafe == "unlogged_evidence":
            with psycopg.connect(ADMIN_DSN) as conn:
                conn.execute("ALTER TABLE gis_core.comparable_evidence SET LOGGED")


def test_valuation_creation_benchmark_refuses_write_configuration_drift(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    _configure_valuation_creation_benchmark(make_conninfo(postgis_repo.dsn, options="-c synchronous_commit=on"), monkeypatch)
    read_configuration = benchmark._write_configuration
    calls = 0

    def read_changed_configuration(dsn: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return read_configuration(dsn if calls == 1 else make_conninfo(dsn, options="-c synchronous_commit=local"))

    monkeypatch.setattr(benchmark, "_write_configuration", read_changed_configuration)
    with pytest.raises(RuntimeError, match="write configuration changed"):
        benchmark.main()
    assert capsys.readouterr().out == ""


def test_valuation_creation_benchmark_refuses_query_settings_drift(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    _configure_valuation_creation_benchmark(make_conninfo(postgis_repo.dsn, options="-c enable_seqscan=on"), monkeypatch)
    read_settings = benchmark._query_settings
    calls = 0

    def read_changed_settings(dsn: str) -> dict[str, str]:
        nonlocal calls
        calls += 1
        return read_settings(dsn if calls == 1 else make_conninfo(dsn, options="-c enable_seqscan=off"))

    monkeypatch.setattr(benchmark, "_query_settings", read_changed_settings)
    with pytest.raises(RuntimeError, match="query settings changed"):
        benchmark.main()
    assert capsys.readouterr().out == ""


@pytest.fixture()
def fake_key_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mock:
    key_versions = {version * 32: rsa.generate_private_key(public_exponent=65537, key_size=2048) for version in ("a", "b")}
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    control = Mock(offline=False, wrong_key=False)

    class FixtureIdentity:
        def __init__(self, *, client_id: str | None) -> None:
            assert client_id == "fixture-identity"

        def get_token(self, scope: str, **_kwargs) -> AccessToken:
            assert scope == "https://vault.azure.net/.default"
            return AccessToken("fixture-token", 4102444800)

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            pass

    def send(_session, request, **_kwargs):
        url = urlsplit(request.url)
        assert url.netloc == "synthetic-pii.vault.azure.net" and request.method == "POST"
        assert parse_qs(url.query) == {"api-version": ["2025-07-01"]}
        _, keys, name, version, operation = url.path.split("/")
        assert (keys, name) == ("keys", "parcel-kek")
        response = Response()
        response.headers["Content-Type"] = "application/json"
        response.request = request
        response.url = request.url
        body = b"{}"
        if "Authorization" not in request.headers:
            assert not request.body
            response.status_code = 401
            response.headers["WWW-Authenticate"] = (
                'Bearer authorization="https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111", '
                'resource="https://vault.azure.net"'
            )
        else:
            assert request.headers["Authorization"] == "Bearer fixture-token"
            control.operation(version, operation)
            if control.offline:
                raise ServiceResponseError("synthetic Vault outage")
            data = json.loads(request.body)
            assert data.keys() == {"alg", "value"} and data["alg"] == "RSA-OAEP-256"
            material = base64.urlsafe_b64decode(data["value"] + "=" * (-len(data["value"]) % 4))
            key = key_versions[version]
            if operation == "wrapkey":
                assert len(material) == 32
                result = key.public_key().encrypt(material, oaep)
            else:
                assert operation == "unwrapkey"
                result = key.decrypt(material, oaep)
            response.status_code = 200
            # The REST examples include standard base64 as well as base64url.
            body = json.dumps({
                "kid": KEY_URL + ("c" * 32 if control.wrong_key else version),
                "value": base64.b64encode(result).decode().rstrip("="),
            }).encode()
        response.raw = io.BytesIO(body)
        return response

    monkeypatch.setattr(pii_keys, "ManagedIdentityCredential", FixtureIdentity)
    monkeypatch.setattr(Session, "send", send)
    monkeypatch.setenv("GIS_PII_MANAGED_IDENTITY_CLIENT_ID", "fixture-identity")
    monkeypatch.setenv("GIS_PII_KEY_VAULT_KEY_ID", KEY_URL + "a" * 32)
    monkeypatch.setenv("GIS_PII_KEY_VOLUME_ID", _mark_key_volume(tmp_path))
    return control


def test_managed_parcel_keys_rotate_and_refuse_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_key_vault: Mock,
) -> None:
    monkeypatch.setenv("GIS_PII_KEY_DIRECTORY", str(tmp_path))
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("GIS_PII_KEY_VAULT_KEY_ID")
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="required"):
        pii_keys.ParcelKeyStore.from_environment()
    monkeypatch.setenv("GIS_PII_KEY_VAULT_KEY_ID", KEY_URL.rstrip("/"))
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="versioned"):
        pii_keys.ParcelKeyStore.from_environment()

    monkeypatch.setenv("GIS_PII_KEY_VAULT_KEY_ID", KEY_URL + "a" * 32)
    with monkeypatch.context() as patch:
        patch.delenv("GIS_PII_KEY_VOLUME_ID")
        with pytest.raises(pii_keys.KeyStoreUnavailable, match="GIS_PII_KEY_VOLUME_ID"):
            pii_keys.ParcelKeyStore.from_environment()
    active = pii_keys.ParcelKeyStore.from_environment()
    key_id, dek = uuid4().hex, os.urandom(32)
    active.persist_new(key_id, dek)
    envelope = (tmp_path / key_id).read_bytes()
    assert dek not in envelope and active.get(key_id) == dek

    monkeypatch.setenv("GIS_PII_KEY_VAULT_KEY_ID", KEY_URL + "b" * 32)
    rotated = pii_keys.ParcelKeyStore.from_environment()
    assert rotated.get(key_id) == dek
    fake_key_vault.operation.assert_called_with("a" * 32, "unwrapkey")
    rotated.persist_new(uuid4().hex, os.urandom(32))
    fake_key_vault.operation.assert_called_with("b" * 32, "wrapkey")
    before_outage = set(tmp_path.iterdir())
    fake_key_vault.offline = True
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="operation failed"):
        rotated.persist_new(uuid4().hex, os.urandom(32))
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="operation failed"):
        rotated.get(key_id)
    assert set(tmp_path.iterdir()) == before_outage

    (tmp_path / key_id).write_bytes(envelope.replace(b"/parcel-kek/", b"/other-kek/"))
    fake_key_vault.operation.reset_mock()
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="different wrapping key"):
        rotated.get(key_id)
    fake_key_vault.operation.assert_not_called()


def test_existing_parcel_key_is_replaced_only_after_successful_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_key_vault: Mock,
) -> None:
    monkeypatch.setenv("GIS_PII_KEY_DIRECTORY", str(tmp_path))
    key_id, dek = uuid4().hex, os.urandom(32)
    pii_keys.ParcelKeyStore(str(tmp_path)).persist_new(key_id, dek)
    managed = pii_keys.ParcelKeyStore.from_environment()
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="not a managed envelope"):
        managed.get(key_id)

    fake_key_vault.wrong_key = True
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="different wrapping key"):
        managed.wrap_existing()
    assert (tmp_path / key_id).read_bytes() == dek

    fake_key_vault.wrong_key = False
    assert managed.wrap_existing() == 1
    assert managed.wrap_existing() == 0
    assert managed.get(key_id) == dek
    assert dek not in (tmp_path / key_id).read_bytes()
    assert {p.name for p in tmp_path.iterdir()} == {key_id, pii_keys.VOLUME_ID_FILE}


@pytest.mark.parametrize(("target", "mode", "expected"), [
    ("volume", 0o500, "key volume must be owned"),
    ("marker", 0o644, "volume identity marker must be owned"),
])
def test_managed_key_volume_refuses_permission_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_key_vault: Mock, target: str, mode: int, expected: str,
) -> None:
    monkeypatch.setenv("GIS_PII_KEY_DIRECTORY", str(tmp_path))
    store = pii_keys.ParcelKeyStore.from_environment()
    key_id, dek = uuid4().hex, os.urandom(32)
    store.persist_new(key_id, dek)
    changed_path, original_mode = (
        (tmp_path, 0o700) if target == "volume" else (tmp_path / pii_keys.VOLUME_ID_FILE, 0o600)
    )
    changed_path.chmod(mode)
    fake_key_vault.operation.reset_mock()
    try:
        with pytest.raises(pii_keys.KeyStoreUnavailable, match=expected):
            store.get(key_id)
        with pytest.raises(pii_keys.KeyStoreUnavailable, match=expected):
            store.destroy(key_id)
        fake_key_vault.operation.assert_not_called()
    finally:
        changed_path.chmod(original_mode)
    assert store.get(key_id) == dek


def test_key_erasure_uses_the_verified_directory_after_path_replacement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    volume, original, substitute = (tmp_path / name for name in ("mounted", "original", "substitute"))
    volume.mkdir(mode=0o700)
    substitute.mkdir(mode=0o700)
    store = pii_keys.ParcelKeyStore(str(volume), volume_id=_mark_key_volume(volume))
    key_id = uuid4().hex
    store.persist_new(key_id, os.urandom(32))
    (substitute / key_id).write_bytes(b"unrelated key")
    read_file = store._read_file

    def replace_path(fd: int, name: str, limit: int) -> bytes:
        marker = read_file(fd, name, limit)
        volume.rename(original)
        substitute.rename(volume)
        return marker

    monkeypatch.setattr(store, "_read_file", replace_path)
    store.destroy(key_id)
    assert not (original / key_id).exists()
    assert (volume / key_id).read_bytes() == b"unrelated key"


def test_rejected_pii_insert_does_not_persist_a_key(
    postgis_repo: PostGISRepository, tmp_path: Path, fake_key_vault: Mock,
) -> None:
    tenant, parcel = "tenant-mitsui-stamp", "parcel-intake-rejected"
    before = set(tmp_path.iterdir())
    with psycopg.connect(ADMIN_DSN) as conn:
        conn.execute(
            "ALTER TABLE owner_pii.parcel_owner_vault ADD CONSTRAINT fixture_reject_intake "
            "CHECK (parcel_pseudo_id <> 'parcel-intake-rejected')"
        )
    try:
        with pytest.raises(psycopg.errors.CheckViolation, match="fixture_reject_intake"):
            postgis_repo.store_pii(tenant, parcel, "synthetic lot", "synthetic owner", "MASKED", "MASKED")
        with pytest.raises(ValueError, match="PII record already exists"):
            postgis_repo.store_pii(tenant, "parcel-p-001", "synthetic lot", "synthetic owner", "MASKED", "MASKED")
        assert set(tmp_path.iterdir()) == before
        fake_key_vault.operation.assert_not_called()
    finally:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("ALTER TABLE owner_pii.parcel_owner_vault DROP CONSTRAINT fixture_reject_intake")


def test_pii_store_preserves_the_key_of_a_committed_row(
    postgis_repo: PostGISRepository, tmp_path: Path, fake_key_vault: Mock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, parcel = "tenant-mitsui-stamp", "parcel-intake"
    args = (tenant, parcel, "synthetic lot", "synthetic owner", "MASKED", "MASKED")
    before = set(tmp_path.iterdir())
    fake_key_vault.offline = True
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="operation failed"):
        postgis_repo.store_pii(*args)
    with psycopg.connect(ADMIN_DSN) as conn:
        assert conn.execute(
            "SELECT 1 FROM owner_pii.parcel_owner_vault WHERE tenant_id = %s AND parcel_pseudo_id = %s", (tenant, parcel),
        ).fetchone() is None
    assert set(tmp_path.iterdir()) == before

    fake_key_vault.offline = False
    commit = psycopg.Connection.commit

    def commit_without_acknowledgement(conn: psycopg.Connection) -> None:
        assert conn.execute("SHOW synchronous_commit").fetchone() == ("on",)
        commit(conn)
        raise psycopg.OperationalError("synthetic commit acknowledgement lost")

    repo = PostGISRepository(make_conninfo(APP_DSN, options="-c synchronous_commit=off"))
    with monkeypatch.context() as patch:
        patch.setattr(psycopg.Connection, "commit", commit_without_acknowledgement)
        with pytest.raises(psycopg.OperationalError, match="commit acknowledgement lost"):
            repo.store_pii(*args)
    result = postgis_repo.decrypt_pii(tenant, parcel, "test-officer", "PRIVACY_OFFICER", "verify committed PII")
    assert result["owner_name_cleartext"] == "synthetic owner"
    assert result["lot_number_cleartext"] == "synthetic lot"


def _restore_pre_erasure_row(tenant: str, parcel: str, snapshot: tuple[str, str]) -> None:
    # Simulate a database-only restore; do not restore the separately stored parcel key.
    with psycopg.connect(ADMIN_DSN) as conn:
        conn.execute("ALTER TABLE owner_pii.parcel_owner_vault DISABLE TRIGGER trg_guard_parcel_erasure")
        conn.execute(
            """
            UPDATE owner_pii.parcel_owner_vault
               SET aead_ciphertext_b64 = %s, key_vault_kid = %s, shredded_at = NULL, shred_request_audit_id = NULL
             WHERE tenant_id = %s AND parcel_pseudo_id = %s
            """,
            (*snapshot, tenant, parcel),
        )
        conn.execute("ALTER TABLE owner_pii.parcel_owner_vault ENABLE TRIGGER trg_guard_parcel_erasure")


def test_managed_pii_shred_survives_database_restore_and_vault_outage(
    postgis_repo: PostGISRepository, fake_key_vault: Mock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, parcel = "tenant-mitsui-stamp", "parcel-managed"
    access = (tenant, parcel, "test-privacy-officer", "PRIVACY_OFFICER")
    postgis_repo.store_pii(tenant, parcel, "synthetic lot", "synthetic owner", "MASKED", "MASKED")
    assert postgis_repo.decrypt_pii(*access, "verify managed key")["owner_name_cleartext"] == "synthetic owner"
    with psycopg.connect(ADMIN_DSN) as conn:
        snapshot = conn.execute(
            "SELECT aead_ciphertext_b64, key_vault_kid FROM owner_pii.parcel_owner_vault WHERE parcel_pseudo_id = %s",
            (parcel,),
        ).fetchone()
        assert snapshot is not None
    directory = Path(os.environ["GIS_PII_KEY_DIRECTORY"])
    envelope = directory / snapshot[1]
    staged = directory / f".wrap-{snapshot[1]}"
    staged.write_bytes(envelope.read_bytes())
    fake_key_vault.offline = True
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="operation failed"):
        postgis_repo.decrypt_pii(*access, "attempt during Vault outage")
    wrong_volume = directory / "wrong-volume"
    wrong_volume.mkdir(mode=0o700)
    _mark_key_volume(wrong_volume)
    with monkeypatch.context() as patch:
        patch.setenv("GIS_PII_KEY_DIRECTORY", str(wrong_volume))
        with pytest.raises(pii_keys.KeyStoreUnavailable, match="identity does not match"):
            postgis_repo.shred_pii(*access, "attempt with wrong key volume")
    assert envelope.exists() and staged.exists()
    with pytest.raises(PiiErasurePendingError):
        postgis_repo.decrypt_pii(*access, "attempt while erasure is pending")
    request, decryption = postgis_repo.get_audit_logs(tenant)["pii_access_logs"]
    assert request["access_reason"] == "CRYPTO_SHRED_REQUEST: attempt with wrong key volume"
    assert decryption["access_reason"] == "verify managed key"

    copy = directory / "linked-envelope"
    copy.hardlink_to(envelope)
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="linked file"):
        postgis_repo.shred_pii(*access, "attempt with a linked envelope")
    assert envelope.exists() and staged.exists()
    copy.unlink()
    result = postgis_repo.shred_pii(*access, "verify erase during Vault outage")
    assert result["shredded"] is True and result["request_audit_id"] == request["audit_id"]
    assert not envelope.exists() and not staged.exists()
    fake_key_vault.offline = False
    fake_key_vault.operation.reset_mock()
    _restore_pre_erasure_row(tenant, parcel, snapshot)
    with pytest.raises(pii_keys.KeyStoreUnavailable, match="Parcel key is missing"):
        postgis_repo.decrypt_pii(*access, "attempt after database restore")
    fake_key_vault.operation.assert_not_called()
    assert len(postgis_repo.get_audit_logs(tenant)["pii_access_logs"]) == 3


def test_erasure_request_survives_rollback_after_key_deletion(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, parcel = "tenant-mitsui-stamp", "parcel-p-001"
    access = (tenant, parcel, "test-privacy-officer", "PRIVACY_OFFICER")
    audit = postgis_repo._audit_pii

    def fail_completion(conn, tenant_id, parcel_id, actor, role, reason):
        if reason.startswith("CRYPTO_SHRED: "):
            conn.execute("SELECT 1 / 0")
        return audit(conn, tenant_id, parcel_id, actor, role, reason)

    with monkeypatch.context() as patch:
        patch.setattr(postgis_repo, "_audit_pii", fail_completion)
        with pytest.raises(psycopg.errors.DivisionByZero):
            postgis_repo.shred_pii(*access, "synthetic erasure")

    with psycopg.connect(ADMIN_DSN) as conn:
        key_id, shredded_at, request_id = conn.execute(
            "SELECT key_vault_kid, shredded_at, shred_request_audit_id "
            "FROM owner_pii.parcel_owner_vault WHERE tenant_id = %s AND parcel_pseudo_id = %s",
            (tenant, parcel),
        ).fetchone()
        assert shredded_at is None and request_id is not None
    assert not (Path(os.environ["GIS_PII_KEY_DIRECTORY"]) / key_id).exists()
    logs = postgis_repo.get_audit_logs(tenant)["pii_audit_logs"]
    assert [(row["audit_id"], row["ledger_anchor_status"]) for row in logs] == [(request_id, "pending")]
    assert logs[0]["access_reason"] == "CRYPTO_SHRED_REQUEST: synthetic erasure"
    with pytest.raises(PiiErasurePendingError):
        postgis_repo.decrypt_pii(*access, "attempt after database rollback")

    with psycopg.connect(APP_DSN) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (tenant,))
        assert conn.execute(
            "SELECT lot_number_display, owner_name_display, is_shredded FROM gis_core.v_parcel_owner_masked "
            "WHERE tenant_id = %s AND parcel_pseudo_id = %s",
            (tenant, parcel),
        ).fetchone() == ("[ERASURE-PENDING]", "[ERASURE-PENDING]", False)
        with pytest.raises(psycopg.errors.RaiseException, match="PII_ERASURE_INTENT_IMMUTABLE"), conn.transaction():
            conn.execute(
                "UPDATE owner_pii.parcel_owner_vault SET shred_request_audit_id = NULL "
                "WHERE tenant_id = %s AND parcel_pseudo_id = %s",
                (tenant, parcel),
            )

    res = postgis_repo.shred_pii(*access, "retry interrupted erasure")
    assert res["shredded"] is True and res["request_audit_id"] == request_id
    with pytest.raises(PiiShreddedError, match="already erased"):
        postgis_repo.shred_pii(*access, "another retry")
    logs = postgis_repo.get_audit_logs(tenant)["pii_audit_logs"]
    assert {row["audit_id"] for row in logs} == {request_id, res["audit_id"]}
    assert next(row["access_reason"] for row in logs if row["audit_id"] == res["audit_id"]) == (
        f"CRYPTO_SHRED: retry interrupted erasure (request {request_id})"
    )


def _signed_ledger_receipt(transaction_id: str, commitment: bytes) -> tuple[dict, str]:
    def certificate(name: str, key: ec.EllipticCurvePrivateKey, issuer: str, signer: ec.EllipticCurvePrivateKey) -> str:
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))
            .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer)]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=1))
            .sign(signer, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    service_key = ec.generate_private_key(ec.SECP256R1())
    node_key = ec.generate_private_key(ec.SECP256R1())
    pin = certificate("test-root", service_key, "test-root", service_key)
    claims = [{
        "kind": "LedgerEntry",
        "ledgerEntry": {
            "protocol": "LedgerEntryV1", "collectionId": ledger.COLLECTION, "contents": commitment.hex(),
            "secretKey": base64.b64encode(b"\x01" * 32).decode(),
        },
    }]
    evidence = f"ce:{transaction_id}:" + "ab" * 32
    writes = sha256(b"test write set").digest()
    claim_digest = compute_claims_digest(claims)
    leaf = sha256(writes + sha256(evidence.encode()).digest() + bytes.fromhex(claim_digest)).digest()
    sibling = sha256(b"another test leaf").digest()
    root = sha256(sibling + leaf).digest()
    signature = node_key.sign(root, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return {
        "transactionId": transaction_id,
        "state": "Ready",
        "applicationClaims": claims,
        "receipt": {
            "cert": certificate("test-node", node_key, "test-root", service_key),
            "leafComponents": {"writeSetDigest": writes.hex(), "commitEvidence": evidence, "claimsDigest": claim_digest},
            "proof": [{"left": sibling.hex()}],
            "signature": base64.b64encode(signature).decode(),
        },
    }, pin


def test_ledger_receipt_binds_commitment_transaction_and_signer() -> None:
    commitment = sha256(b"synthetic commitment").digest()
    response, pin = _signed_ledger_receipt("2.13", commitment)
    assert ledger._verified_receipt(response, "2.13", commitment, pin)["receipt"] == response["receipt"]

    extended = deepcopy(response)
    extended["receipt"]["proof"][0]["futureField"] = "metadata"
    assert ledger._verified_receipt(extended, "2.13", commitment, pin)["receipt"] == response["receipt"]

    with pytest.raises(ledger.LedgerProtocolError, match="claim does not match"):
        ledger._verified_receipt(response, "2.13", sha256(b"other commitment").digest(), pin)
    with pytest.raises(ledger.LedgerProtocolError, match="does not bind the transaction ID"):
        ledger._verified_receipt({**response, "transactionId": "2.14"}, "2.14", commitment, pin)
    with pytest.raises(ledger.LedgerProtocolError, match="one application claim"):
        ledger._verified_receipt({**response, "applicationClaims": []}, "2.13", commitment, pin)

    forged_claims = deepcopy(response)
    forged_claims["applicationClaims"][0]["ledgerEntry"]["secretKey"] = "AAAA"
    with pytest.raises(ledger.LedgerProtocolError, match="digest or signature"):
        ledger._verified_receipt(forged_claims, "2.13", commitment, pin)
    _, wrong_pin = _signed_ledger_receipt("2.13", commitment)
    with pytest.raises(ledger.LedgerProtocolError, match="digest or signature"):
        ledger._verified_receipt(response, "2.13", commitment, wrong_pin)


def test_ledger_outbox_transactions_privileges_and_retry(postgis_repo: PostGISRepository) -> None:
    assert LEDGER_DSN, "Explicit disposable Ledger worker DSN is required"
    tenant = "tenant-mitsui-stamp"
    other_tenant = "tenant-shared-fixture"
    with psycopg.connect(APP_DSN) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (tenant,))
        conn.execute(
            "INSERT INTO owner_pii.pii_decryption_audit "
            "(audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason) "
            "VALUES ('rollback-audit', %s, 'test-parcel', 'test-actor', 'PRIVACY_OFFICER', 'rollback test')",
            (tenant,),
        )
        assert conn.execute("SELECT event_id FROM gis_audit.ledger_outbox").fetchall() == [("rollback-audit",)]
        conn.rollback()

    event_id = postgis_repo.decrypt_pii(tenant, "parcel-p-001", "test-officer", "PRIVACY_OFFICER", "sensitive reason")["audit_id"]
    with psycopg.connect(ADMIN_DSN) as conn:
        assert conn.execute("SELECT event_id FROM gis_audit.ledger_outbox").fetchall() == [(event_id,)]
        conn.execute("ALTER TABLE owner_pii.pii_decryption_audit DISABLE TRIGGER trg_enqueue_pii_commitment")
        conn.execute(
            "INSERT INTO owner_pii.pii_decryption_audit "
            "(audit_id, tenant_id, parcel_pseudo_id, actor_id, actor_role, access_reason, ledger_receipt_id) "
            "VALUES ('legacy-audit', %s, 'test-parcel', 'test-actor', 'PRIVACY_OFFICER', 'legacy audit', 'fake-id')",
            (tenant,),
        )
        conn.execute("ALTER TABLE owner_pii.pii_decryption_audit ENABLE TRIGGER trg_enqueue_pii_commitment")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        commitment, = conn.execute(
            """
            SELECT o.commitment
              FROM gis_audit.ledger_outbox o JOIN owner_pii.pii_decryption_audit a ON o.event_id = a.audit_id
             WHERE o.commitment = sha256(o.salt || convert_to(
                   jsonb_build_array('gis-audit-v1', 'pii_access', to_jsonb(a) - 'ledger_receipt_id')::text, 'UTF8'))
            """
        ).fetchone()

    with psycopg.connect(APP_DSN, autocommit=True) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, FALSE)", (other_tenant,))
        assert conn.execute("SELECT event_id FROM gis_audit.ledger_outbox").fetchall() == []
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE gis_audit.ledger_outbox SET verified_at = clock_timestamp()")
    with psycopg.connect(LEDGER_DSN, autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT tenant_id, salt FROM gis_audit.ledger_outbox")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM owner_pii.pii_decryption_audit")

    def audit(event: str = event_id) -> dict:
        return next(row for row in postgis_repo.get_audit_logs(tenant)["pii_access_logs"] if row["audit_id"] == event)

    def retry_due() -> None:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("UPDATE gis_audit.ledger_outbox SET next_attempt_at = clock_timestamp() WHERE event_id = %s", (event_id,))

    response, pin = _signed_ledger_receipt("2.13", commitment)
    client = Mock(spec=ConfidentialLedgerClient)
    client.create_ledger_entry.side_effect = ServiceResponseError("synthetic failed append")
    with pytest.raises(RuntimeError, match="dedicated"):
        ledger.drain_due(APP_DSN, client, LEDGER_ENDPOINT, pin)
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="LEDGER_DESTINATION_NOT_APPROVED"):
        ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin)
    pin_sha256 = x509.load_pem_x509_certificate(pin.encode()).fingerprint(hashes.SHA256()).hex()
    with psycopg.connect(ADMIN_DSN) as conn:
        conn.execute(
            "INSERT INTO gis_audit.ledger_destination (endpoint, service_certificate_sha256) VALUES (%s, %s)",
            (LEDGER_ENDPOINT, pin_sha256),
        )
    with psycopg.connect(LEDGER_DSN, autocommit=True) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("UPDATE gis_audit.ledger_destination SET service_certificate_sha256 = %s", ("0" * 64,))

    other_endpoint = "https://other-fixture.confidential-ledger.azure.com"
    _, other_pin = _signed_ledger_receipt("2.13", commitment)
    for endpoint, certificate in ((other_endpoint, pin), (LEDGER_ENDPOINT, other_pin)):
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="LEDGER_DESTINATION_NOT_APPROVED"):
            ledger.drain_due(LEDGER_DSN, client, endpoint, certificate)
    assert client.mock_calls == []
    assert audit()["ledger_anchor_status"] == "pending"
    assert ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin) == 1
    assert audit()["ledger_anchor_status"] == "pending"
    assert audit("legacy-audit")["ledger_anchor_status"] == "not_anchored"
    assert audit("legacy-audit")["ledger_receipt_id"] is None

    retry_due()

    def append_with_pin_locked(_entry, **kwargs):
        with pytest.raises(psycopg.errors.LockNotAvailable), psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("SELECT 1 FROM gis_audit.ledger_destination FOR UPDATE NOWAIT")
        return kwargs["cls"](None, {}, {"x-ms-ccf-transaction-id": "2.13"})

    client.create_ledger_entry.side_effect = append_with_pin_locked
    client.get_receipt.return_value = {"transactionId": "2.13", "state": "Loading"}
    assert ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin) == 0
    assert client.create_ledger_entry.call_args.args == ({"contents": commitment.hex()},)
    assert client.create_ledger_entry.call_args.kwargs["collection_id"] == ledger.COLLECTION
    assert audit()["ledger_anchor_status"] == "submitted"
    assert audit()["ledger_transaction_id"] is None
    with pytest.raises(psycopg.errors.ForeignKeyViolation), psycopg.connect(ADMIN_DSN) as conn:
        conn.execute("UPDATE gis_audit.ledger_destination SET endpoint = %s", (other_endpoint,))

    retry_due()
    client.get_receipt.return_value = {**response, "transactionId": "2.14"}
    assert ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin) == 1
    assert audit()["ledger_anchor_status"] == "submitted"
    assert audit()["ledger_transaction_id"] is None

    retry_due()
    later_event_id = postgis_repo.decrypt_pii(
        tenant, "parcel-p-002", "test-officer", "PRIVACY_OFFICER", "separate audit event",
    )["audit_id"]
    malformed = deepcopy(response)
    malformed["receipt"]["proof"] = [{"left": "00", "futureField": "metadata"}]
    client.create_ledger_entry.side_effect = lambda _entry, **kwargs: kwargs["cls"](
        None, {}, {"x-ms-ccf-transaction-id": "2.15"},
    )
    client.get_receipt.side_effect = lambda tx_id: (
        malformed if tx_id == "2.13" else {"transactionId": tx_id, "state": "Loading"}
    )
    assert ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin) == 1
    assert audit()["ledger_anchor_status"] == "submitted"
    assert audit()["ledger_transaction_id"] is None
    assert audit(later_event_id)["ledger_anchor_status"] == "submitted"
    with psycopg.connect(ADMIN_DSN) as conn:
        assert conn.execute(
            "SELECT next_attempt_at > clock_timestamp() AND receipt IS NULL FROM gis_audit.ledger_outbox WHERE event_id = %s",
            (event_id,),
        ).fetchone() == (True,)

    retry_due()
    client.get_receipt.side_effect = lambda tx_id: (
        response if tx_id == "2.13" else {"transactionId": tx_id, "state": "Loading"}
    )
    assert ledger.drain_due(LEDGER_DSN, client, LEDGER_ENDPOINT, pin) == 0
    assert audit()["ledger_anchor_status"] == "verified"
    assert audit()["ledger_transaction_id"] == "2.13"
    assert client.create_ledger_entry.call_count == 3  # one failed attempt, two distinct accepted appends
    with psycopg.connect(ADMIN_DSN) as conn:
        proof, = conn.execute("SELECT receipt FROM gis_audit.ledger_outbox WHERE event_id = %s", (event_id,)).fetchone()
        assert proof["receipt"] == response["receipt"]


def test_review_migration_validates_legacy_decisions_outside_the_owners_tenant(postgis_repo: PostGISRepository) -> None:
    migration = (REPO_ROOT / "db" / "migrations" / "012_review_run_integrity.sql").read_text(encoding="utf-8")
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn, conn.transaction(force_rollback=True):
        conn.execute("CREATE ROLE gis_review_migration_test_owner NOLOGIN NOBYPASSRLS")
        conn.execute("GRANT USAGE, CREATE ON SCHEMA gis_core TO gis_review_migration_test_owner")
        conn.execute(
            "ALTER TABLE gis_core.analysis_run DROP CONSTRAINT analysis_run_requires_review, DROP COLUMN review_outcome"
        )
        conn.execute("ALTER TABLE gis_core.run_review DROP CONSTRAINT run_review_outcome_key")
        conn.execute("DROP TRIGGER trg_finalize_reviewed_run ON gis_core.run_review")
        conn.execute("ALTER TABLE gis_core.analysis_run OWNER TO gis_review_migration_test_owner")
        conn.execute("ALTER TABLE gis_core.run_review OWNER TO gis_review_migration_test_owner")
        conn.execute("ALTER FUNCTION gis_core.enforce_review_integrity() OWNER TO gis_review_migration_test_owner")
        conn.execute("SET LOCAL app.current_tenant_id = 'tenant-mitsui-stamp'")
        conn.execute(
            """
            INSERT INTO gis_core.analysis_run (
                tenant_id, run_id, run_kind, idempotency_key, input_hash, as_of, known_at,
                release_id, rule_version, status, created_by, result_json
            ) VALUES (
                'tenant-mitsui-stamp', 'legacy-unmatched', 'valuation', 'idem-legacy-unmatched', 'fixture',
                DATE '2026-10-01', DATE '2026-10-01', 'rel-2026-q4', 'fixture', 'approved', 'creator', '{"region_code":"13101"}'
            )
            """
        )
        conn.execute("SET LOCAL ROLE gis_review_migration_test_owner")
        conn.execute("SET LOCAL app.current_tenant_id = 'tenant-urban-rls'")
        assert conn.execute("SELECT run_id FROM gis_core.analysis_run WHERE run_id = 'legacy-unmatched'").fetchone() is None
        with pytest.raises(psycopg.errors.ForeignKeyViolation) as unreviewed, conn.transaction():
            conn.execute(migration)
        assert unreviewed.value.diag.constraint_name == "analysis_run_requires_review"
        assert conn.execute(
            "SELECT bool_and(relforcerowsecurity) FROM pg_class "
            "WHERE oid IN ('gis_core.analysis_run'::regclass, 'gis_core.run_review'::regclass)"
        ).fetchone() == (True,)


def test_review_rechecks_road_entitlement_after_api_precheck(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, road = "tenant-mitsui-stamp", "roads-tokyo-fixture"
    run = postgis_repo.run_catchment(
        tenant, site_a_id="store-A", site_b_id="store-B", release_id="estat-2025-r2", road_release_id=road,
    )
    with psycopg.connect(PLATFORM_DSN) as conn:
        original = conn.execute(
            "SELECT allowed_regions FROM gis_core.dataset_entitlement WHERE tenant_id = %s AND release_id = %s",
            (tenant, road),
        ).fetchone()
        assert original is not None
    check = postgis_repo.run_is_entitled

    def check_then_revoke(*args):
        assert check(*args)
        with psycopg.connect(PLATFORM_DSN) as conn:
            assert conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = array_remove(allowed_regions, %s) "
                "WHERE tenant_id = %s AND release_id = %s",
                (run["region_code"], tenant, road),
            ).rowcount == 1
        return True

    try:
        with monkeypatch.context() as patch:
            patch.setattr(postgis_repo, "run_is_entitled", check_then_revoke)
            with pytest.raises(LookupError, match=run["run_id"]):
                postgis_repo.submit_review(tenant, run["run_id"], "appraiser-sato", actor_role="LICENSED_APPRAISER")
        assert postgis_repo.get_analysis_run(tenant, run["run_id"]) is None
    finally:
        with psycopg.connect(PLATFORM_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = %s WHERE tenant_id = %s AND release_id = %s",
                (original[0], tenant, road),
            )
    unchanged = postgis_repo.get_analysis_run(tenant, run["run_id"])
    assert unchanged is not None and unchanged["status"] == "completed"
    assert postgis_repo.submit_review(tenant, run["run_id"], "appraiser-sato", actor_role="LICENSED_APPRAISER")["decision"] == "approved"


def test_valuation_uses_one_read_connection_before_saving(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant = "tenant-mitsui-stamp"
    connect = psycopg.connect
    connections: list[psycopg.Connection] = []

    def track_connection(*args, **kwargs) -> psycopg.Connection:
        assert all(conn.closed for conn in connections)
        conn = connect(*args, **kwargs)
        connections.append(conn)
        return conn

    with monkeypatch.context() as patch:
        patch.setattr(psycopg, "connect", track_connection)
        run = postgis_repo.run_valuation(tenant, subject_site_id="subj-101")
    assert len(connections) == 2
    assert all(conn.closed for conn in connections)
    assert run["adopted_ids"] == ["A", "B", "C"]
    assert postgis_repo.get_analysis_run(tenant, run["run_id"]) == json.loads(json.dumps(run))


def test_valuation_evidence_is_projected_atomically(postgis_repo: PostGISRepository) -> None:
    tenant = "tenant-mitsui-stamp"
    run = postgis_repo.run_valuation(tenant, subject_site_id="subj-101")
    with psycopg.connect(APP_DSN) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant,))
        evidence = conn.execute(
            "SELECT sale_id, adopted FROM gis_core.comparable_evidence WHERE tenant_id = %s AND run_id = %s ORDER BY sale_id",
            (tenant, run["run_id"]),
        ).fetchall()
    assert evidence == [("A", True), ("B", True), ("C", True), ("D", False)]

    with pytest.raises(ValueError, match="IDEMPOTENCY_PAYLOAD_MISMATCH"):
        postgis_repo.save_analysis_run({**run, "region_code": "13102"})

    invalid = {**run, "run_id": "run-with-duplicate-evidence", "evidence": [*run["evidence"], run["evidence"][0]]}
    with pytest.raises(psycopg.errors.UniqueViolation) as duplicate:
        postgis_repo.save_analysis_run(invalid)
    assert duplicate.value.diag.constraint_name == "comparable_evidence_pkey"
    assert postgis_repo.get_analysis_run(tenant, invalid["run_id"]) is None

    invalid = {**run, "run_id": "run-with-null-reason", "evidence": [{**run["evidence"][0], "reason": None}]}
    with pytest.raises(psycopg.errors.NotNullViolation) as null_reason:
        postgis_repo.save_analysis_run(invalid)
    assert null_reason.value.diag.column_name == "reason"
    assert postgis_repo.get_analysis_run(tenant, invalid["run_id"]) is None


@pytest.mark.parametrize("kind", ["valuation", "catchment"])
@pytest.mark.parametrize("replay", [False, True])
def test_result_is_not_returned_when_a_grant_is_revoked_before_save(
    postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch, kind: str, replay: bool,
) -> None:
    tenant = "tenant-mitsui-stamp"
    release = "rel-2026-q4" if kind == "valuation" else "roads-tokyo-fixture"
    source = (tenant, release)

    def run() -> dict:
        if kind == "valuation":
            return postgis_repo.run_valuation(tenant, subject_site_id="subj-101")
        return postgis_repo.run_catchment(
            tenant, site_a_id="store-A", site_b_id="store-B", release_id="estat-2025-r2", road_release_id=release,
        )

    previous = postgis_repo.get_analysis_run(tenant, run()["run_id"]) if replay else None
    assert not replay or previous is not None
    with psycopg.connect(PLATFORM_DSN) as conn:
        original = conn.execute(
            "SELECT allowed_regions FROM gis_core.dataset_entitlement WHERE tenant_id = %s AND release_id = %s", source,
        ).fetchone()
        assert original is not None
    attempted: list[str] = []
    save = postgis_repo.save_analysis_run

    def revoke_then_save(result: dict) -> dict:
        attempted.append(result["run_id"])
        with psycopg.connect(PLATFORM_DSN) as conn:
            assert conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = array_remove(allowed_regions, %s) "
                "WHERE tenant_id = %s AND release_id = %s", (result["region_code"], *source),
            ).rowcount == 1
        return save(result)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(postgis_repo, "save_analysis_run", revoke_then_save)
            with pytest.raises(LookupError, match="ANALYSIS_RUN_NOT_ENTITLED"):
                run()
        run_id, = attempted
        assert postgis_repo.get_analysis_run(tenant, run_id) is None
    finally:
        with psycopg.connect(PLATFORM_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = %s WHERE tenant_id = %s AND release_id = %s",
                (original[0], *source),
            )
    assert postgis_repo.get_analysis_run(tenant, run_id) == previous
    assert run()["run_id"] == run_id


@pytest.mark.parametrize("kind", ["valuation", "catchment"])
def test_revoking_a_release_hides_saved_run_and_evidence(postgis_repo: PostGISRepository, kind: str) -> None:
    tenant = "tenant-mitsui-stamp"
    if kind == "valuation":
        run = postgis_repo.run_valuation(tenant, subject_site_id="subj-101")
        release, evidence = "rel-2026-q4", "comparable_evidence"
    else:
        release, evidence = "roads-tokyo-fixture", "mesh_contribution"
        run = postgis_repo.run_catchment(
            tenant, site_a_id="store-A", site_b_id="store-B", release_id="estat-2025-r2", road_release_id=release,
        )
    scope = (tenant, run["run_id"])
    source = (tenant, release)

    def counts(dsn: str) -> tuple[int, ...]:
        with psycopg.connect(dsn) as conn:
            conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (tenant,))
            return tuple(
                conn.execute(psycopg.sql.SQL(
                    "SELECT count(*) FROM gis_core.{} WHERE tenant_id = %s AND run_id = %s",
                ).format(psycopg.sql.Identifier(table)), scope).fetchone()[0]
                for table in ("analysis_run", evidence)
            )

    before = counts(APP_DSN)
    assert before[0] == 1 and before[1] > 0
    assert counts(PLATFORM_DSN) == before
    with psycopg.connect(PLATFORM_DSN) as conn:
        original = conn.execute(
            "SELECT allowed_regions, allow_export FROM gis_core.dataset_entitlement WHERE tenant_id = %s AND release_id = %s", source,
        ).fetchone()
        assert original is not None
    try:
        with psycopg.connect(PLATFORM_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allow_export = FALSE WHERE tenant_id = %s AND release_id = %s", source,
            )
        assert postgis_repo.run_is_entitled(tenant, run, "query")
        assert not postgis_repo.run_is_entitled(tenant, run, "export")
        assert counts(APP_DSN) == before
        with psycopg.connect(PLATFORM_DSN) as conn:
            assert conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = array_remove(allowed_regions, %s) "
                "WHERE tenant_id = %s AND release_id = %s", (run["region_code"], *source),
            ).rowcount == 1
        assert counts(APP_DSN) == counts(PLATFORM_DSN) == (0, 0)
        assert counts(ADMIN_DSN) == before
        assert postgis_repo.get_analysis_run(*scope) is None
        assert not postgis_repo.run_is_entitled(tenant, run, "query")
    finally:
        with psycopg.connect(PLATFORM_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.dataset_entitlement SET allowed_regions = %s, allow_export = %s "
                "WHERE tenant_id = %s AND release_id = %s", (*original, *source),
            )
    assert counts(APP_DSN) == counts(PLATFORM_DSN) == before


def test_postgis_repository_lifecycle_rls_sod_pii_and_jobs(postgis_repo: PostGISRepository) -> None:
    readiness = postgis_repo.check_readiness()
    assert readiness["ready"] is True
    assert "3." in readiness["postgis_version"]
    with pytest.raises(RuntimeError, match="non-owner"):
        PostGISRepository(ADMIN_DSN).check_readiness()

    # Provision tenant & list tenants
    created = postgis_repo.provision_tenant(
        tenant_id="tenant-pg-int",
        display_name="PostGIS Integration Tenant",
        isolation_mode="DEPLOYMENT_STAMP",
    )
    assert created["tenant_id"] == "tenant-pg-int"
    assert created["provisioning_status"] == "catalog_only"
    assert postgis_repo.get_tenant("tenant-pg-int")["allowed_regions"] == []
    tenants = postgis_repo.list_tenants()
    assert any(t["tenant_id"] == "tenant-pg-int" for t in tenants)

    # Valuation run (as_of=2026-10-01, known_at=2026-10-01 -> A, B, C adopted, 2,992.5 man yen)
    val = postgis_repo.run_valuation(
        tenant_id="tenant-mitsui-stamp",
        as_of="2026-10-01",
        known_at="2026-10-01",
        radius_m=600.0,
        area_m2=150.0,
        created_by="analyst-tanaka",
        subject_site_id="subj-101",
    )
    assert val["status"] == "completed"
    assert val["adopted_ids"] == ["A", "B", "C"]
    assert val["total_man_yen"] == 2992.5

    # Idempotent save_analysis_run returns existing run
    val_again = postgis_repo.save_analysis_run(val)
    assert val_again["run_id"] == val["run_id"]

    # Catchment run
    cat = postgis_repo.run_catchment(
        tenant_id="tenant-mitsui-stamp",
        cutoff_minutes=10,
        bridge_open=True,
        geometry_mode="network",
        site_a_id="store-A",
        site_b_id="store-B",
        release_id="estat-2025-r2",
        road_release_id="roads-tokyo-fixture",
        created_by="analyst-tanaka",
    )
    assert cat["conservation_holds"] is True
    assert 0 < cat["pop_union"] < 3000
    assert any(0 < cell["weight_a"] < 1 for cell in cat["cells"])
    assert cat["pop_union"] == cat["pop_a"] + cat["pop_added_b"]
    assert cat["pop_union"] + cat["pop_overlap"] == cat["pop_a"] + cat["pop_b"]
    assert cat["pop_added_b"] <= cat["pop_b"]

    # Review: SoD self-approval rejected, valid approval succeeds, duplicate review rejected
    with pytest.raises(LookupError):
        postgis_repo.submit_review("tenant-mitsui-stamp", "val-missing", "appraiser-sato", actor_role="LICENSED_APPRAISER")

    with pytest.raises(PermissionError, match="SOD_SELF_APPROVAL_FORBIDDEN"):
        postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "analyst-tanaka", actor_role="LICENSED_APPRAISER")

    rev = postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "appraiser-sato", actor_role="LICENSED_APPRAISER")
    assert rev["decision"] == "approved" and rev["ledger_receipt_id"] is None

    with pytest.raises(PermissionError, match="RUN_ALREADY_REVIEWED"):
        postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "appraiser-sato-2", actor_role="LICENSED_APPRAISER")

    # get_tenant & verify_tile_entitlement
    t_info = postgis_repo.get_tenant("tenant-mitsui-stamp")
    assert t_info is not None and t_info["tenant_id"] == "tenant-mitsui-stamp"
    assert postgis_repo.get_tenant("tenant-nonexistent") is None
    allowed_ok, max_z = postgis_repo.verify_tile_entitlement("tenant-mitsui-stamp", "rel-2026-q4", "13101", 16)
    assert allowed_ok is True and max_z >= 16

    # pgcrypto PII decryption & crypto-shredding
    target_parcel = "parcel-p-001"

    with pytest.raises(PermissionError):
        postgis_repo.decrypt_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id=target_parcel,
            actor_id="viewer-01",
            actor_role="VIEWER",
            access_reason="不正ロールによる復号試行テスト",
        )

    dec = postgis_repo.decrypt_pii(
        tenant_id="tenant-mitsui-stamp",
        parcel_pseudo_id=target_parcel,
        actor_id="officer-suzuki",
        actor_role="PRIVACY_OFFICER",
        access_reason="監査検証のための復号リクエスト",
    )
    assert dec["parcel_pseudo_id"] == target_parcel
    assert dec["owner_name_cleartext"] == "Synthetic owner" and dec["ledger_receipt_id"] is None
    with psycopg.connect(ADMIN_DSN) as conn:
        snapshot = conn.execute(
            "SELECT aead_ciphertext_b64, key_vault_kid FROM owner_pii.parcel_owner_vault WHERE parcel_pseudo_id = %s",
            (target_parcel,),
        ).fetchone()
        assert snapshot is not None

    with pytest.raises(PermissionError):
        postgis_repo.shred_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id=target_parcel,
            actor_id="analyst-tanaka",
            actor_role="ANALYST",
            reason="権限外消去試行",
        )

    shred_res = postgis_repo.shred_pii(
        tenant_id="tenant-mitsui-stamp",
        parcel_pseudo_id=target_parcel,
        actor_id="officer-suzuki",
        actor_role="PRIVACY_OFFICER",
        reason="GDPR/APPI 削除請求",
    )
    assert shred_res["shredded"] is True
    _restore_pre_erasure_row("tenant-mitsui-stamp", target_parcel, snapshot)

    with pytest.raises(pii_keys.KeyStoreUnavailable, match="Parcel key is missing"):
        postgis_repo.decrypt_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id=target_parcel,
            actor_id="officer-suzuki",
            actor_role="PRIVACY_OFFICER",
            access_reason="削除後の再復号試行テスト",
        )
    saved_valuation = postgis_repo.get_analysis_run("tenant-mitsui-stamp", val["run_id"])
    assert saved_valuation is not None and saved_valuation["total_price_yen"] == val["total_price_yen"]

    # Spatial k-Anonymity aggregation
    k_stats = postgis_repo.query_k_anonymous_sales_stats(
        tenant_id="tenant-mitsui-stamp",
        release_id="rel-2026-q4",
        region_code="13101",
    )
    assert len(k_stats) >= 1
    assert all(row["is_suppressed"] and row["avg_unit_man_yen"] is None and row["sale_count"] is None for row in k_stats)

    # Audit logs
    logs = postgis_repo.get_audit_logs("tenant-mitsui-stamp")
    assert {row["audit_id"] for row in logs["pii_access_logs"]} == {dec["audit_id"], shred_res["request_audit_id"], shred_res["audit_id"]}
    assert [row["review_id"] for row in logs["review_logs"]] == [rev["review_id"]]
    assert all(
        row["ledger_anchor_status"] == "pending" and row["ledger_transaction_id"] is None
        for row in logs["pii_access_logs"] + logs["review_logs"]
    )

    # DB-backed Async Job Queue with payload hash & fencing token via LeaseFencedJobQueue
    db_queue = LeaseFencedJobQueue(dsn=APP_DSN)
    j1 = db_queue.enqueue(
        tenant_id="tenant-mitsui-stamp",
        idempotency_key="idem-db-1",
        job_kind="valuation",
        payload={"site_id": "subj-101"},
    )
    j1_dup = db_queue.enqueue(
        tenant_id="tenant-mitsui-stamp",
        idempotency_key="idem-db-1",
        job_kind="valuation",
        payload={"site_id": "subj-101"},
    )
    assert j1["job_id"] == j1_dup["job_id"]

    for kind, payload in (("valuation", {"site_id": "DIFFERENT_PAYLOAD"}), ("catchment", j1["payload"])):
        with pytest.raises(psycopg.Error, match="IDEMPOTENCY_PAYLOAD_MISMATCH"):
            db_queue.enqueue("tenant-mitsui-stamp", "idem-db-1", kind, payload)

    claim1 = db_queue.claim(j1["job_id"], lease_seconds=1, tenant_id="tenant-mitsui-stamp")
    import time

    time.sleep(1.1)
    claim2 = db_queue.claim(j1["job_id"], lease_seconds=60, tenant_id="tenant-mitsui-stamp")
    with pytest.raises(psycopg.Error, match="FENCING_TOKEN_REJECTED"):
        db_queue.complete(
            j1["job_id"],
            claim1["attempt_token"],
            {"tampered": True},
            tenant_id="tenant-mitsui-stamp",
        )
    done = db_queue.complete(
        j1["job_id"],
        claim2["attempt_token"],
        {"total_man_yen": 2992.5},
        tenant_id="tenant-mitsui-stamp",
    )
    assert done["status"] == "completed"


@pytest.mark.parametrize(("signature", "migration"), [
    ("enqueue_async_job(text,text,text,text,jsonb,text)", "007_gis_runtime.sql"),
    ("complete_async_job(text,text,text,jsonb)", "022_job_completion_deadline.sql"),
], ids=["enqueue", "complete"])
def test_installed_job_function_matches_formal_source(
    verified_postgis_fixture: None, signature: str, migration: str,
) -> None:
    source = (REPO_ROOT / "db" / "migrations" / migration).read_text(encoding="utf-8")
    name = signature.split("(", 1)[0]
    function = source.split(f"CREATE OR REPLACE FUNCTION gis_core.{name}(", 1)[1]
    body = function.split("$$", 2)[1]
    with psycopg.connect(APP_DSN) as conn:
        actual = conn.execute(
            """
            SELECT prosrc, provolatile::text, prosecdef, proconfig, proretset, prorettype = 'gis_core.async_job'::regtype
              FROM pg_catalog.pg_proc WHERE oid = to_regprocedure(%s)
            """,
            (f"gis_core.{signature}",),
        ).fetchone()
    assert actual == (body, "v", False, None, False, True)


def test_job_expiring_before_completion_update_is_rejected(postgis_repo: PostGISRepository) -> None:
    tenant, key, payload = "tenant-mitsui-stamp", "idem-expiring", {"site_id": "subj-101"}
    queue = LeaseFencedJobQueue(postgis_repo.dsn)
    job = queue.enqueue(tenant, key, "valuation", payload)
    claim = queue.claim(job["job_id"], tenant_id=tenant)

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute("""
            CREATE SCHEMA fixture_lease_clock;
            GRANT USAGE ON SCHEMA fixture_lease_clock TO gis_app_role;

            CREATE FUNCTION fixture_lease_clock.clock_timestamp()
            RETURNS TIMESTAMPTZ LANGUAGE plpgsql VOLATILE AS $$
            BEGIN
                -- Active during the initial check; exactly expired when the UPDATE runs.
                IF current_setting('fixture_lease_clock.checked', TRUE) = 'yes' THEN
                    RETURN current_setting('fixture_lease_clock.deadline')::timestamptz;
                END IF;
                PERFORM set_config('fixture_lease_clock.checked', 'yes', TRUE);
                RETURN current_setting('fixture_lease_clock.deadline')::timestamptz - interval '1 second';
            END;
            $$;
        """)
    try:
        delayed = LeaseFencedJobQueue(make_conninfo(
            postgis_repo.dsn, options=(
                "-c search_path=fixture_lease_clock,pg_catalog,public "
                f"-c fixture_lease_clock.deadline={claim['lease_until'].isoformat()}"
            ),
        ))
        with pytest.raises(psycopg.errors.RaiseException, match="JOB_LEASE_EXPIRED"):
            delayed.complete(job["job_id"], claim["attempt_token"], {"ok": True}, tenant_id=tenant)
        unchanged = queue.enqueue(tenant, key, "valuation", payload)
        assert unchanged["status"] == "running"
        assert unchanged["attempt_token"] == claim["attempt_token"]
        assert unchanged["result"] is None
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute("DROP FUNCTION fixture_lease_clock.clock_timestamp(); DROP SCHEMA fixture_lease_clock")


def test_frozen_catchment_sources_without_staging_cannot_be_changed(postgis_repo: PostGISRepository) -> None:
    with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn:
        assert conn.execute(
            "SELECT count(*) FROM gis_core.dataset_stage WHERE release_id IN ('roads-tokyo-fixture', 'estat-2025-r2')"
        ).fetchone() == (0,)
        with conn.transaction(force_rollback=True), pytest.raises(
            psycopg.errors.RaiseException, match="FROZEN_RELEASE_FEATURES_IMMUTABLE: roads-tokyo-fixture",
        ):
            conn.execute(
                """
                INSERT INTO gis_core.road_edge (release_id, edge_id, region_code, from_node, to_node, travel_minutes, geom)
                SELECT release_id, 'late-synthetic-edge', region_code, from_node, to_node, 1, geom
                FROM gis_core.road_edge WHERE release_id = 'roads-tokyo-fixture' AND edge_id = 'M-1-1-M-1-2'
                """
            )
        with conn.transaction(force_rollback=True), pytest.raises(
            psycopg.errors.RaiseException, match="FROZEN_RELEASE_FEATURES_IMMUTABLE: estat-2025-r2",
        ):
            conn.execute(
                "UPDATE gis_core.mesh_stat SET population = population + 1 "
                "WHERE release_id = 'estat-2025-r2' AND mesh_code = 'M-1-1'"
            )
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        for table in ("road_edge", "mesh_stat"):
            with conn.transaction(force_rollback=True), pytest.raises(
                psycopg.errors.RaiseException, match=f"RELEASE_FEATURE_TRUNCATE_FORBIDDEN: {table}",
            ):
                conn.execute(psycopg.sql.SQL("TRUNCATE gis_core.{}").format(psycopg.sql.Identifier(table)))


def test_zoning_subdivision_numbers_each_piece_before_freeze(postgis_repo: PostGISRepository) -> None:
    release = f"zones-{uuid4().hex}"
    with psycopg.connect(ADMIN_DSN) as conn, conn.transaction(force_rollback=True):
        conn.execute(
            """
            INSERT INTO gis_core.dataset_release
                (release_id, source_provider, dataset_kind, srid, raw_sha256, is_frozen, valid_from, published_at, license_summary)
            VALUES (%s, 'fixture', 'zoning', 4326, 'fixture', FALSE, CURRENT_DATE, CURRENT_DATE, 'fixture')
            """, (release,),
        )
        # One simple polygon and another with more than 256 vertices in the same zone.
        conn.execute(
            """
            INSERT INTO gis_core.zone_polygon
                (release_id, zone_id, region_code, zone_category, zone_name, effective_from, published_at, geom)
            VALUES (%s, 'multipart', '13101', 'residential', 'fixture', CURRENT_DATE, CURRENT_DATE,
                    ST_Collect(ST_MakeEnvelope(139.740, 35.680, 139.745, 35.684, 4326),
                               ST_Buffer(ST_SetSRID(ST_Point(139.753, 35.68), 4326), 0.003, 100)))
            """, (release,),
        )
        refresh = "SELECT gis_core.refresh_subdivided_zones(%s)"
        (count,) = conn.execute(refresh, (release,)).fetchone()
        assert count >= 3
        assert conn.execute(refresh, (release,)).fetchone() == (count,)
        assert conn.execute(
            """
            SELECT array_agg(p.sub_idx ORDER BY p.sub_idx), max(ST_NPoints(p.geom)) <= 256,
                   ST_Equals(ST_Union(p.geom), z.geom)
              FROM gis_core.zone_polygon z JOIN gis_core.zone_polygon_subdivided p USING (release_id, zone_id)
             WHERE z.release_id = %s GROUP BY z.geom
            """, (release,),
        ).fetchone() == (list(range(1, count + 1)), True, True)

        conn.execute("UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = %s", (release,))
        for statement in (
            refresh,
            "UPDATE gis_core.zone_polygon SET region_code = '13103' WHERE release_id = %s",
            "DELETE FROM gis_core.zone_polygon_subdivided WHERE release_id = %s",
            "INSERT INTO gis_core.zone_polygon_subdivided SELECT release_id, zone_id, sub_idx + 1000, region_code, zone_category, geom "
            "FROM gis_core.zone_polygon_subdivided WHERE release_id = %s",
        ):
            with pytest.raises(psycopg.errors.RaiseException, match=f"FROZEN_RELEASE_FEATURES_IMMUTABLE: {release}"), conn.transaction():
                conn.execute(statement, (release,))
        for table in ("zone_polygon", "zone_polygon_subdivided"):
            with pytest.raises(psycopg.errors.RaiseException, match=f"RELEASE_FEATURE_TRUNCATE_FORBIDDEN: {table}"), conn.transaction():
                conn.execute(psycopg.sql.SQL("TRUNCATE gis_core.{}").format(psycopg.sql.Identifier(table)))


def test_catchment_features_require_matching_release_kinds(postgis_repo: PostGISRepository) -> None:
    mesh, road = (f"kind-fixture-{uuid4().hex}" for _ in range(2))
    with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn, conn.transaction(force_rollback=True):
        insert_release = """
            INSERT INTO gis_core.dataset_release
                (release_id, source_provider, dataset_kind, srid, raw_sha256, is_frozen, valid_from, published_at, license_summary)
            VALUES (%s, 'fixture', %s, 4326, 'fixture', FALSE, CURRENT_DATE, CURRENT_DATE, 'fixture')
        """
        conn.execute(insert_release, (mesh, "estat_mesh"))
        conn.execute(insert_release, (road, "road_graph"))
        for insert, correct, wrong, constraint in (
            ("""
                INSERT INTO gis_core.mesh_stat (release_id, mesh_code, region_code, grid_row, grid_col, population, geom)
                SELECT %s, mesh_code, region_code, grid_row, grid_col, population, geom
                  FROM gis_core.mesh_stat WHERE release_id = 'estat-2025-r2' AND mesh_code = 'M-1-1'
            """, mesh, road, "mesh_stat_release_kind_fkey"),
            ("""
                INSERT INTO gis_core.road_edge (release_id, edge_id, region_code, from_node, to_node, travel_minutes, geom)
                SELECT %s, edge_id, region_code, from_node, to_node, travel_minutes, geom
                  FROM gis_core.road_edge WHERE release_id = 'roads-tokyo-fixture' AND edge_id = 'M-1-1-M-1-2'
            """, road, mesh, "road_edge_release_kind_fkey"),
        ):
            assert conn.execute(insert, (correct,)).rowcount == 1
            with pytest.raises(psycopg.errors.ForeignKeyViolation) as mismatch, conn.transaction():
                conn.execute(insert, (wrong,))
            assert mismatch.value.diag.constraint_name == constraint
        with pytest.raises(psycopg.errors.ForeignKeyViolation) as relabeled, conn.transaction():
            conn.execute("UPDATE gis_core.dataset_release SET dataset_kind = 'road_graph' WHERE release_id = %s", (mesh,))
        assert relabeled.value.diag.constraint_name == "mesh_stat_release_kind_fkey"
        with pytest.raises(psycopg.errors.ForeignKeyViolation) as moved, conn.transaction():
            conn.execute("UPDATE gis_core.mesh_stat SET release_id = %s WHERE release_id = %s", (road, mesh))
        assert moved.value.diag.constraint_name == "mesh_stat_release_kind_fkey"


def test_mesh_reader_redacts_confidential_counts_without_hiding_public_zero(postgis_repo: PostGISRepository) -> None:
    tenant, release = "tenant-mitsui-stamp", f"mesh-confidential-{uuid4().hex}"
    with psycopg.connect(PLATFORM_DSN) as conn:
        conn.execute(
            """
            INSERT INTO gis_core.dataset_release
                (release_id, source_provider, dataset_kind, srid, raw_sha256, is_frozen, valid_from, published_at, license_summary)
            VALUES (%s, 'fixture', 'estat_mesh', 4326, 'fixture', FALSE, CURRENT_DATE, CURRENT_DATE, 'fixture')
            """, (release,),
        )
        conn.execute(
            """
            INSERT INTO gis_core.mesh_stat
                (release_id, mesh_code, region_code, grid_row, grid_col, population, households, is_confidential, geom)
            SELECT %s, code, region, row_number() OVER (ORDER BY code), 0, pop, homes, secret,
                   ST_MakeEnvelope(139.747, 35.678, 139.748, 35.679, 4326)
            FROM (VALUES ('hidden', '13101', 321, 123, TRUE), ('public', '13101', 25, 10, FALSE),
                         ('zero', '13101', 0, 0, FALSE), ('other-region', '13103', 33, 12, FALSE))
                 AS cells(code, region, pop, homes, secret)
            """, (release,),
        )
        conn.execute(
            "INSERT INTO gis_core.dataset_entitlement VALUES (%s, %s, ARRAY['13101'], 18, false, CURRENT_DATE + 1, 'fixture')",
            (tenant, release),
        )

    projected = "SELECT mesh_code, population, households FROM gis_core.read_entitled_mesh(%s, %s) ORDER BY mesh_code"
    with psycopg.connect(APP_DSN, autocommit=True) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, FALSE)", (tenant,))
        assert conn.execute(projected, (release, "13101")).fetchall() == []
        with psycopg.connect(PLATFORM_DSN) as loader:
            loader.execute("UPDATE gis_core.dataset_release SET is_frozen = TRUE WHERE release_id = %s", (release,))
        assert conn.execute(projected, (release, "13101")).fetchall() == [
            ("hidden", None, None), ("public", 25, 10), ("zero", 0, 0),
        ]
        assert conn.execute(projected, (release, "13103")).fetchall() == []
        conn.execute("SELECT set_config('app.current_tenant_id', 'tenant-urban-rls', FALSE)")
        assert conn.execute(projected, (release, "13101")).fetchall() == []
        conn.execute("SELECT set_config('app.current_tenant_id', %s, FALSE)", (tenant,))
        for column in ("population", "households", "suppression_symbol"):
            query = psycopg.sql.SQL("SELECT {} FROM gis_core.mesh_stat WHERE release_id = %s")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(query.format(psycopg.sql.Identifier(column)), (release,))

    result = postgis_repo.run_catchment(
        tenant, site_a_id="store-A", site_b_id="store-B", release_id=release, road_release_id=None, geometry_mode="euclidean",
    )
    assert result["pop_union"] == 25 and result["confidential_cells_reached"] == 1
    by_code = {cell["mesh_code"]: cell for cell in result["cells"]}
    assert by_code["hidden"]["population"] is None and by_code["hidden"]["added_pop"] is None
    assert by_code["zero"]["population"] == 0
    assert b"hidden" in postgis_repo.vector_tile(tenant, release, "13101", "meshes", 12, 3638, 1612)


def test_tile_uses_zoom_limit_at_render_time(postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant, release = "tenant-mitsui-stamp", "rel-2026-q4"
    source = (tenant, release)
    tile = (tenant, release, "13101", "sales")
    assert b"sales" in postgis_repo.vector_tile(*tile, 12, 3638, 1612)
    with psycopg.connect(PLATFORM_DSN) as conn:
        original = conn.execute(
            "SELECT max_zoom FROM gis_core.dataset_entitlement WHERE tenant_id = %s AND release_id = %s", source,
        ).fetchone()
        assert original is not None
    execute = psycopg.Connection.execute
    tightened = False

    def tighten_before_render(conn, query, *args, **kwargs):
        nonlocal tightened
        if isinstance(query, psycopg.sql.Composable) and "ST_AsMVT(" in query.as_string(conn):
            with psycopg.connect(PLATFORM_DSN) as manager:
                assert manager.execute(
                    "UPDATE gis_core.dataset_entitlement SET max_zoom = 11 WHERE tenant_id = %s AND release_id = %s", source,
                ).rowcount == 1
            tightened = True
        return execute(conn, query, *args, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(psycopg.Connection, "execute", tighten_before_render)
            with pytest.raises(PermissionError, match="TILE_NOT_ENTITLED"):
                postgis_repo.vector_tile(*tile, 12, 3638, 1612)
        assert tightened
        assert b"sales" in postgis_repo.vector_tile(*tile, 11, 1819, 806)
        assert postgis_repo.vector_tile(*tile, 11, 0, 0) == b""
    finally:
        with psycopg.connect(PLATFORM_DSN) as conn:
            conn.execute(
                "UPDATE gis_core.dataset_entitlement SET max_zoom = %s WHERE tenant_id = %s AND release_id = %s",
                (original[0], *source),
            )


def test_postgis_staging_publication_and_rollback(postgis_repo: PostGISRepository) -> None:
    tenant = "tenant-mitsui-stamp"
    first, second, invalid = (f"mesh-{uuid4().hex}" for _ in range(3))
    stage = PostGISDatasetStaging(PLATFORM_DSN)
    cell = {"id": "public", "region_code": "13101", "grid_row": 0, "grid_col": 0, "population": 123,
            "wkt": "POLYGON ((139.747 35.678,139.748 35.678,139.748 35.679,139.747 35.678))"}
    suppressed = {**cell, "id": "suppressed", "population": 9999, "is_confidential": True}
    meta = {"source": "fixture", "license_summary": "test", "valid_from": date(2026, 1, 1), "published_at": date(2026, 1, 1)}
    with pytest.raises(ValueError, match="DATASET_FEATURE_INVALID"):
        stage.stage(tenant, invalid, "estat_mesh", [cell, {**cell, "id": "z", "wkt": "bad"}], **meta)
    with psycopg.connect(PLATFORM_DSN) as conn:
        assert conn.execute("SELECT 1 FROM gis_core.dataset_release WHERE release_id = %s", (invalid,)).fetchone() is None
    with ThreadPoolExecutor(max_workers=2) as workers:
        written = list(workers.map(lambda _: stage.stage(tenant, first, "estat_mesh", [cell, suppressed], **meta), range(2)))
    assert written[0] == written[1]
    with pytest.raises(ValueError, match="DATASET_RELEASE_CONFLICT"):
        stage.stage(tenant, first, "estat_mesh", [cell], **meta)
    stage.stage(tenant, second, "estat_mesh", [{**cell, "population": 234}, suppressed], **meta)
    road = f"roads-{uuid4().hex}"
    stage.stage(tenant, road, "road_graph", [
        {"id": "street", "region_code": "13101", "from_node": "west", "to_node": "east",
         "travel_minutes": 5, "wkt": "LINESTRING (139.7478 35.6782,139.7522 35.6818)"},
    ], **meta)
    with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn:
        for release, query in (
            (first, "UPDATE gis_core.mesh_stat SET population = 999 WHERE release_id = %s"),
            (first, "DELETE FROM gis_core.mesh_stat WHERE release_id = %s"),
            (road, """
                INSERT INTO gis_core.road_edge (release_id, edge_id, region_code, from_node, to_node, travel_minutes, geom)
                SELECT release_id, 'late-edge', region_code, from_node, to_node, travel_minutes, geom
                  FROM gis_core.road_edge WHERE release_id = %s
            """),
        ):
            with pytest.raises(psycopg.errors.RaiseException, match=f"STAGED_RELEASE_FEATURES_IMMUTABLE: {release}"):
                conn.execute(query, (release,))
        with pytest.raises(psycopg.errors.RaiseException, match=f"STAGED_RELEASE_IMMUTABLE: {first}"):
            conn.execute("UPDATE gis_core.dataset_release SET raw_sha256 = 'changed', is_frozen = TRUE WHERE release_id = %s", (first,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE gis_core.dataset_release SET stage_status = NULL WHERE release_id = %s", (first,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE gis_core.dataset_stage SET tenant_id = 'tenant-urban-rls' WHERE release_id = %s", (first,))
    assert stage.stage(tenant, first, "estat_mesh", [cell, suppressed], **meta) == written[0]
    with pytest.raises(LookupError, match="VALIDATED_DATASET_NOT_FOUND"):
        stage.publish("tenant-urban-rls", first)
    args = {"site_a_id": "store-A", "site_b_id": "store-B", "road_release_id": None, "geometry_mode": "euclidean"}
    insert_pointer = """
        INSERT INTO gis_core.dataset_publication (tenant_id, dataset_kind, current_release) VALUES (%s, %s, %s)
    """
    try:
        with psycopg.connect(PLATFORM_DSN) as conn:
            for release in (first, second, road):
                conn.execute(
                    "INSERT INTO gis_core.dataset_entitlement VALUES (%s, %s, ARRAY['13101'], 18, false, CURRENT_DATE + 1, 'fixture')",
                    (tenant, release),
                )
        with pytest.raises(LookupError, match="STORE_SITE_NOT_FOUND"):
            postgis_repo.run_catchment(tenant, release_id=first, **args)
        with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn, pytest.raises(
            psycopg.errors.CheckViolation, match="DATASET_PUBLICATION_TARGET_INVALID",
        ):
            conn.execute(insert_pointer, (tenant, "estat_mesh", first))
        assert stage.publish(tenant, first) == first
        with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn:
            for pointer in (
                ("tenant-urban-rls", "estat_mesh", first),
                (tenant, "road_graph", first),
                (tenant, "road_graph", "roads-tokyo-fixture"),
            ):
                    with conn.transaction(force_rollback=True), pytest.raises(
                        psycopg.errors.CheckViolation, match="DATASET_PUBLICATION_TARGET_INVALID",
                    ):
                        conn.execute(insert_pointer, pointer)
        assert stage.publish(tenant, road) == road
        network = postgis_repo.run_catchment(
            tenant, release_id=None, geometry_mode="network",
            site_a_id="store-A", site_b_id="store-B", road_release_id=None,
        )
        assert network["road_release_id"] == road and network["road_access_buffer_m"] == 50
        assert stage.publish(tenant, second) == second
        assert stage.publish(tenant, second) == second
        with psycopg.connect(PLATFORM_DSN, autocommit=True) as conn:
            edit_previous = "UPDATE gis_core.dataset_publication SET previous_release = %s WHERE tenant_id = %s AND dataset_kind = 'estat_mesh'"
            with pytest.raises(psycopg.errors.CheckViolation, match="DATASET_PUBLICATION_TARGET_INVALID"):
                conn.execute(edit_previous, (road, tenant))
            with pytest.raises(psycopg.errors.CheckViolation, match="DATASET_PUBLICATION_TRANSITION_INVALID"):
                conn.execute(edit_previous, (None, tenant))
        result = postgis_repo.run_catchment(tenant, release_id=None, **args)
        assert result["release_id"] == second and result["pop_union"] == 234
        hidden = next(cell for cell in result["cells"] if cell["is_confidential"])
        assert hidden["population"] is None and hidden["added_pop"] is None
        with psycopg.connect(APP_DSN) as conn:
            conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant,))
            assert conn.execute(
                """
                SELECT mesh_code, population, added_pop FROM gis_core.mesh_contribution
                WHERE tenant_id = %s AND run_id = %s ORDER BY mesh_code
                """,
                (tenant, result["run_id"]),
            ).fetchall() == [
                (cell["mesh_code"], cell["population"], cell["added_pop"])
                for cell in sorted(result["cells"], key=lambda cell: cell["mesh_code"])
            ]
        with psycopg.connect(PLATFORM_DSN) as conn, pytest.raises(psycopg.errors.RaiseException, match="FROZEN_RELEASE_FEATURES"):
            conn.execute("UPDATE gis_core.mesh_stat SET population = 1 WHERE release_id = %s", (second,))
        with pytest.raises(LookupError, match="ROLLBACK_TARGET_NOT_FOUND"):
            stage.rollback(tenant, "estat_mesh", first)
        assert stage.rollback(tenant, "estat_mesh", second) == first
        with pytest.raises(LookupError, match="ROLLBACK_TARGET_NOT_FOUND"):
            stage.rollback(tenant, "estat_mesh", first)
        assert postgis_repo.run_catchment(tenant, release_id=None, **args)["pop_union"] == 123
    finally:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("DELETE FROM gis_core.dataset_publication WHERE tenant_id = %s AND current_release = ANY(%s)",
                         (tenant, [first, second, road]))


def test_staging_seal_serializes_with_draft_loaders(postgis_repo: PostGISRepository) -> None:
    tenant, release = "tenant-mitsui-stamp", f"mesh-lock-{uuid4().hex}"
    with psycopg.connect(PLATFORM_DSN) as loader, psycopg.connect(PLATFORM_DSN) as registrar:
        loader.execute(
            """
            INSERT INTO gis_core.dataset_release
                (release_id, source_provider, dataset_kind, srid, raw_sha256, is_frozen, valid_from, published_at, license_summary)
            VALUES (%s, 'fixture', 'estat_mesh', 4326, 'fixture', FALSE, CURRENT_DATE, CURRENT_DATE, 'fixture')
            """, (release,),
        )
        loader.execute(
            """
            INSERT INTO gis_core.mesh_stat (release_id, mesh_code, region_code, grid_row, grid_col, population, geom)
            SELECT %s, mesh_code, region_code, grid_row, grid_col, population, geom
            FROM gis_core.mesh_stat WHERE release_id = 'estat-2025-r2' AND mesh_code = 'M-1-1'
            """, (release,),
        )
        loader.commit()
        edit = "UPDATE gis_core.mesh_stat SET population = population + 1 WHERE release_id = %s"
        register = "INSERT INTO gis_core.dataset_stage (release_id, tenant_id) VALUES (%s, %s)"
        assert loader.execute(edit, (release,)).rowcount == 1
        with pytest.raises(psycopg.errors.LockNotAvailable), registrar.transaction():
            registrar.execute("SET LOCAL lock_timeout = '200ms'")
            registrar.execute(register, (release, tenant))
        loader.rollback()

        loader.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        assert loader.execute(
            "SELECT stage_status FROM gis_core.dataset_release WHERE release_id = %s", (release,),
        ).fetchone() == (None,)
        with registrar.transaction():
            registrar.execute(register, (release, tenant))
        with pytest.raises(psycopg.errors.SerializationFailure), loader.transaction():
            loader.execute(edit, (release,))
        loader.rollback()
        with pytest.raises(psycopg.errors.RaiseException, match=f"STAGED_RELEASE_FEATURES_IMMUTABLE: {release}"), loader.transaction():
            loader.execute(edit, (release,))


def test_republish_waits_for_rollback_without_deadlocking(postgis_repo: PostGISRepository) -> None:
    tenant, kind = "tenant-urban-rls", "estat_mesh"
    first, second = (f"mesh-concurrent-{uuid4().hex}" for _ in range(2))
    stage = PostGISDatasetStaging(make_conninfo(
        PLATFORM_DSN, application_name=first, options="-c statement_timeout=10000",
    ))
    cell = {"id": "public", "region_code": "13101", "grid_row": 0, "grid_col": 0, "population": 123,
            "wkt": "POLYGON ((139.747 35.678,139.748 35.678,139.748 35.679,139.747 35.678))"}
    meta = {"source": "fixture", "license_summary": "test", "valid_from": date(2026, 1, 1), "published_at": date(2026, 1, 1)}
    pointer = "SELECT current_release, previous_release FROM gis_core.dataset_publication WHERE tenant_id = %s AND dataset_kind = %s"
    try:
        for release in (first, second):
            stage.stage(tenant, release, kind, [cell], **meta)
            stage.publish(tenant, release)

        with (
            ThreadPoolExecutor(max_workers=1) as executor,
            psycopg.connect(make_conninfo(PLATFORM_DSN, options="-c statement_timeout=10000")) as rollback,
            psycopg.connect(PLATFORM_DSN, autocommit=True) as observer,
        ):
            assert rollback.execute(pointer + " FOR NO KEY UPDATE", (tenant, kind)).fetchone() == (second, first)
            publish = executor.submit(stage.publish, tenant, first)
            deadline = monotonic() + 5
            while monotonic() < deadline:
                waiting = observer.execute(
                    "SELECT 1 FROM pg_stat_activity WHERE application_name = %s AND %s = ANY(pg_blocking_pids(pid))",
                    (first, rollback.info.backend_pid),
                ).fetchone()
                if waiting:
                    break
                sleep(0.02)
            else:
                pytest.fail("Republish never waited on the rollback's pointer lock")
            assert rollback.execute(
                "UPDATE gis_core.dataset_publication SET current_release = %s, previous_release = NULL "
                "WHERE tenant_id = %s AND dataset_kind = %s", (first, tenant, kind),
            ).rowcount == 1
            rollback.commit()
            assert publish.result(timeout=5) == first
            assert observer.execute(pointer, (tenant, kind)).fetchone() == (first, None)
    finally:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("DELETE FROM gis_core.dataset_publication WHERE tenant_id = %s AND current_release = ANY(%s)",
                         (tenant, [first, second]))


def test_dataset_staging_and_in_memory_job_queue_edge_cases() -> None:
    from shapely import wkt as shapely_wkt

    # Self-intersecting bowtie polygon auto-repair via Shapely make_valid
    bowtie_wkt = "POLYGON ((0 0, 2 2, 2 0, 0 2, 0 0))"
    norm_feat, q_err = inspect_and_subdivide_feature({"id": "bowtie-1", "wkt": bowtie_wkt})
    assert q_err is None and norm_feat is not None
    assert norm_feat["st_make_valid_applied"] is True
    assert norm_feat["area_conserved"] is True

    # Subdivide dense polygon into bounded vertex chunks
    dense_coords = [(float(i), 0.0) for i in range(60)] + [(60.0, 10.0), (0.0, 10.0), (0.0, 0.0)]
    dense_wkt = "POLYGON ((" + ", ".join(f"{x} {y}" for x, y in dense_coords) + "))"
    dense_geom = shapely_wkt.loads(dense_wkt)
    parts = subdivide_geometry_preserving_area(dense_geom, max_vertices=16)
    assert len(parts) >= 2

    staging = DatasetStagingManager()
    with pytest.raises(ValueError, match="UNSUPPORTED_SRID"):
        staging.stage_and_freeze_release("rel-err", "zoning", 12345, [{"id": "p1"}])

    # WKT + repaired bowtie + quarantine handling
    manifest = staging.stage_and_freeze_release(
        "rel-geojson-2026",
        "zoning",
        4326,
        [
            {"id": "g1", "wkt": "POLYGON ((139.70 35.65, 139.76 35.65, 139.76 35.70, 139.70 35.70, 139.70 35.65))"},
            {"id": "g2", "wkt": bowtie_wkt},
            {"id": "bad-geom", "wkt": "NOT_A_VALID_WKT"},
        ],
    )
    assert manifest["feature_count"] == 2
    assert manifest["quarantined_count"] == 1
    assert manifest["subdivided_polygon_chunks"] >= 2

    # Idempotent replay vs conflict
    replay = staging.stage_and_freeze_release(
        "rel-geojson-2026",
        "zoning",
        4326,
        [
            {"id": "g1", "wkt": "POLYGON ((139.70 35.65, 139.76 35.65, 139.76 35.70, 139.70 35.70, 139.70 35.65))"},
            {"id": "g2", "wkt": bowtie_wkt},
            {"id": "bad-geom", "wkt": "NOT_A_VALID_WKT"},
        ],
    )
    assert replay["raw_sha256"] == manifest["raw_sha256"]

    with pytest.raises(RuntimeError, match="FROZEN_RELEASE_HASH_CONFLICT"):
        staging.stage_and_freeze_release(
            "rel-geojson-2026",
            "zoning",
            4326,
            [{"id": "tampered", "vertex_count": 10}],
        )

    # LeaseFencedJobQueue negative branches
    q = LeaseFencedJobQueue()
    job = q.enqueue("t1", "idem-1", "valuation", {"x": 1})
    job_dup = q.enqueue("t1", "idem-1", "valuation", {"x": 1})
    assert job_dup["job_id"] == job["job_id"]

    with pytest.raises(ValueError, match="IDEMPOTENCY_PAYLOAD_CONFLICT"):
        q.enqueue("t1", "idem-1", "valuation", {"x": 2})

    with pytest.raises(ValueError, match="IDEMPOTENCY_PAYLOAD_CONFLICT"):
        q.enqueue("t1", "idem-1", "catchment", {"x": 1})

    first_scope = q.enqueue("t1", "x:y", "valuation", {"x": 1})
    second_scope = q.enqueue("t1:x", "y", "valuation", {"x": 1})
    assert second_scope["job_id"] != first_scope["job_id"]
    assert second_scope["tenant_id"] == "t1:x"

    with pytest.raises(KeyError):
        q.claim("job-missing")

    with pytest.raises(ValueError, match="INVALID_LEASE_SECONDS"):
        q.claim(job["job_id"], lease_seconds=0)

    c1 = q.claim(job["job_id"], lease_seconds=60)
    with pytest.raises(RuntimeError, match="JOB_LEASE_ACTIVE"):
        q.claim(job["job_id"], lease_seconds=60)

    # Expired lease blocks completion
    from datetime import datetime, timedelta

    t0 = datetime(2026, 10, 1, 12, 0, 0, tzinfo=UTC)
    job_exp = q.enqueue("t1", "idem-exp", "valuation", {"x": 3})
    c_exp = q.claim(job_exp["job_id"], lease_seconds=10, now=t0)
    for now in (c_exp["lease_until"], t0 + timedelta(seconds=20)):
        with pytest.raises(PermissionError, match="LEASE_EXPIRED"):
            q.complete(job_exp["job_id"], c_exp["attempt_token"], {"ok": True}, now=now)

    # Complete active job & verify immutability & stale fencing token rejection
    with pytest.raises(PermissionError, match="FENCING_TOKEN_REJECTED"):
        q.complete(job["job_id"], "wrong-token", {"ok": True})

    done = q.complete(job["job_id"], c1["attempt_token"], {"ok": True})
    assert done["status"] == "completed"
    with pytest.raises(RuntimeError, match="JOB_ALREADY_COMPLETED"):
        q.claim(job["job_id"])
    with pytest.raises(PermissionError, match="JOB_ALREADY_COMPLETED"):
        q.complete(job["job_id"], c1["attempt_token"], {"ok": False})


def test_bff_round_trip_uses_postgis(postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant = "tenant-mitsui-stamp"
    issuer, audience = "https://issuer.example.test", "gis-fixture-api"
    key = rsa.generate_private_key(65537, 2048)
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", postgis_repo.dsn)
    monkeypatch.setenv("STORAGE_MODE", "postgis")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GIS_API_QUIET", "1")
    monkeypatch.setenv("GIS_JWT_ISSUER", issuer)
    monkeypatch.setenv("GIS_JWT_AUDIENCE", audience)
    monkeypatch.setenv("GIS_JWT_RS256_PUBLIC_KEY", public_pem.decode("ascii"))
    validate_production_auth()
    claims = {
        "iss": issuer, "aud": audience, "tid": tenant, "sub": "bff-fixture",
        "roles": ["ANALYST"], "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
    }

    with create_api_server(port=0) as api:
        worker = Thread(target=api.serve_forever)
        worker.start()
        try:
            result = subprocess.run(
                ["node", "tests/integration/run_postgis_bff_contract.mjs"],
                cwd=REPO_ROOT,
                env={
                    "PATH": os.environ.get("PATH", os.defpath),
                    "GIS_API_UPSTREAM_URL": f"http://127.0.0.1:{api.server_port}",
                    "GIS_TEST_BFF_TOKEN": sign_rs256_test_jwt(key, claims),
                    "GIS_TEST_BFF_WRONG_AUDIENCE_TOKEN": sign_rs256_test_jwt(key, {**claims, "aud": "other-api"}),
                    "GIS_TEST_BFF_HS256_TOKEN": mint_signed_jwt(tenant, "bff-fixture", "ANALYST"),
                },
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
        finally:
            api.shutdown()
            worker.join()
    assert result.returncode == 0, result.stderr
    run = json.loads(result.stdout)
    assert run["created_by"] == "bff-fixture"
    assert postgis_repo.get_analysis_run(tenant, run["run_id"]) == run


def test_postgis_backed_http_api_and_job_queue(postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import threading
    from http.server import HTTPServer
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    import api.server as api_server
    monkeypatch.setenv("DATABASE_URL", APP_DSN)
    monkeypatch.setenv("GIS_PLATFORM_DATABASE_URL", PLATFORM_DSN)
    monkeypatch.setenv("GIS_API_QUIET", "1")

    # Exercise LeaseFencedJobQueue with live PostgreSQL DSN
    db_q = LeaseFencedJobQueue(dsn=APP_DSN)
    j = db_q.enqueue("tenant-mitsui-stamp", "idem-q-pg-1", "valuation", {"k": "v1"})
    c = db_q.claim(j["job_id"], lease_seconds=60, tenant_id="tenant-mitsui-stamp")
    comp = db_q.complete(j["job_id"], c["attempt_token"], {"done": True}, tenant_id="tenant-mitsui-stamp")
    assert comp["status"] == "completed"

    # Exercise HTTP server with live PostgreSQL repository
    httpd: HTTPServer = api_server.create_api_server("127.0.0.1", 0)
    port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    def call_api(method: str, path: str, headers: dict | None = None, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = Request(f"{base_url}{path}", data=data, headers=req_headers, method=method)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    try:
        st, ready = call_api("GET", "/readyz")
        assert st == 200 and ready["backend"] == "postgis"

        assert call_api("GET", "/cp/v1/tenants")[0] == 401
        assert call_api("GET", "/v1/audit-logs")[0] == 401
        jwt_admin = mint_signed_jwt("platform", "control-admin", "PLATFORM_ADMIN")
        admin_headers = {"Authorization": f"Bearer {jwt_admin}"}
        st, created_t = call_api(
            "POST",
            "/cp/v1/tenants",
            headers=admin_headers,
            body={"tenant_id": "tenant-http-pg", "display_name": "HTTP PG Tenant", "isolation_mode": "SHARED_RLS"},
        )
        assert st == 201 and created_t["tenant_id"] == "tenant-http-pg"

        st, tenants = call_api("GET", "/cp/v1/tenants", headers=admin_headers)
        assert st == 200 and any(t["tenant_id"] == "tenant-http-pg" for t in tenants["tenants"])

        jwt_tanaka = mint_signed_jwt("tenant-mitsui-stamp", "analyst-tanaka", "ANALYST")
        st, val_res = call_api(
            "POST",
            "/v1/valuations",
            headers={"Authorization": f"Bearer {jwt_tanaka}"},
            body={"subject_site_id": "subj-101", "created_by": "not-the-authenticated-actor",
                  "as_of": "2026-10-01", "known_at": "2026-10-01", "radius_m": 600, "area_m2": 160},
        )
        assert st == 200 and val_res["status"] == "completed"
        assert val_res["created_by"] == "analyst-tanaka"
        run_id = val_res["run_id"]
        analyst_headers = {"Authorization": f"Bearer {jwt_tanaka}"}
        assert call_api("GET", "/cp/v1/tenants", headers=analyst_headers)[0] == 403
        assert call_api("POST", f"/v1/runs/{run_id}/reviews", headers=analyst_headers, body={})[0] == 403
        assert call_api("GET", f"/v1/runs/{run_id}/evidence", headers=analyst_headers)[1]["evidence"][0]["sale_id"] == "A"
        assert call_api("POST", f"/v1/runs/{run_id}/exports", headers=analyst_headers, body={})[0] == 403
        assert call_api("GET", f"/v1/runs/{run_id}", headers=analyst_headers)[1]["run_id"] == run_id
        outsider = {"Authorization": f"Bearer {mint_signed_jwt('tenant-urban-rls', 'other')}"}
        assert call_api("GET", f"/v1/runs/{run_id}", headers=outsider)[0] == 404

        # Independent fixture oracle: published A/B/C/E have the following adjusted unit prices.
        # Expected members are hand-selected from fixture coordinates, zones, and publication dates.
        unit = {"A": 18, "B": 19 * 1.05, "C": 22, "E": 19.5}
        for radius, known_at, expected in (
            (600, "2026-10-01", {"A", "B", "C"}),
            (600, "2026-10-20", {"A", "B", "C", "E"}),
            (450, "2026-10-01", {"A", "B"}),
        ):
            st, output = call_api("POST", "/v1/valuations", analyst_headers,
                                  {"subject_site_id": "subj-101", "radius_m": radius, "known_at": known_at, "area_m2": 150})
            assert st == 200 and set(output["adopted_ids"]) == expected
            if len(expected) < 3:
                assert output["status"] == "insufficient_evidence"
            else:
                assert output["total_man_yen"] == pytest.approx(150 * median(unit[sale] for sale in expected))
            if known_at == "2026-10-01":
                assert "E" not in {sale["sale_id"] for sale in output["evidence"]}
        distant_site = f"subj-{uuid4().hex}"
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute(
                """
                INSERT INTO gis_core.site_point (tenant_id, site_id, site_role, site_name, region_code, zone_category, geom)
                VALUES ('tenant-mitsui-stamp', %s, 'valuation_subject', 'Distant fixture', '13101', 'residential',
                        ST_SetSRID(ST_MakePoint(139.80, 35.68), 4326))
                """, (distant_site,),
            )
        try:
            st, shifted = call_api("POST", "/v1/valuations", analyst_headers, {"subject_site_id": distant_site})
            assert st == 200 and shifted["status"] == "insufficient_evidence" and shifted["adopted_ids"] == []
            assert shifted["subject"]["location"] == [139.80, 35.68]
        finally:
            with psycopg.connect(ADMIN_DSN) as conn:
                conn.execute("DELETE FROM gis_core.site_point WHERE tenant_id = 'tenant-mitsui-stamp' AND site_id = %s",
                             (distant_site,))
        assert call_api("POST", "/v1/valuations", outsider, {"subject_site_id": "subj-101"})[0] == 404
        assert call_api("POST", "/v1/valuations", analyst_headers, {"radius_m": "nan"})[0] == 400
        assert call_api("POST", "/v1/valuations", analyst_headers, {})[0] == 400
        key_headers = {**analyst_headers, "Idempotency-Key": "valuation-client-fixture"}
        request = {"subject_site_id": "subj-101", "area_m2": 160}
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: call_api("POST", "/v1/valuations", key_headers, request), range(2)))
        assert results[0] == results[1] and results[0][0] == 200 and results[0][1]["run_id"] != run_id
        assert call_api("POST", "/v1/valuations", key_headers, {**request, "area_m2": 170})[0] == 409

        tile_path = "/v1/tiles/sales/12/3638/1612.mvt?release_id=rel-2026-q4&region_code=13101"
        with urlopen(Request(f"{base_url}{tile_path}", headers=analyst_headers), timeout=5) as response:
            assert response.headers["Content-Type"] == "application/vnd.mapbox-vector-tile"
            assert response.headers["Cache-Control"] == "private, no-store" and b"sales" in response.read()
        assert call_api("GET", "/v1/tiles/sales/12/0/0.mvt", analyst_headers)[0] == 400
        assert call_api("GET", tile_path.replace("13101", "13103"), outsider)[0] == 403
        # An empty tile is still subject to the second tenant's zoom cap of 16.
        empty_tile = "/v1/tiles/sales/{zoom}/0/0.mvt?release_id=rel-2026-q4&region_code=13101"
        assert call_api("GET", empty_tile.format(zoom=17), outsider) == (403, {"error": "TILE_NOT_ENTITLED"})
        with urlopen(Request(base_url + empty_tile.format(zoom=16), headers=outsider), timeout=5) as response:
            assert response.status == 200 and response.read() == b""
            assert response.headers["Cache-Control"] == "private, no-store"
        with urlopen(Request(base_url + tile_path.replace("/sales/", "/zones/"), headers=outsider), timeout=5) as response:
            assert b"zone-13101-res" in response.read()

        st, cat_res = call_api(
            "POST",
            "/v1/catchments",
            headers={"Authorization": f"Bearer {jwt_tanaka}"},
            body={"cutoff_minutes": 10, "bridge_open": True, "interpolation_mode": "areal_polygon",
                  "site_a_id": "store-A", "site_b_id": "store-B",
                  "release_id": "estat-2025-r2", "road_release_id": "roads-tokyo-fixture"},
        )
        assert st == 200 and cat_res["conservation_holds"] is True
        cat_request = {"site_a_id": "store-A", "site_b_id": "store-B",
                       "release_id": "estat-2025-r2", "road_release_id": "roads-tokyo-fixture"}
        for field in ("release_id", "road_release_id"):
            assert call_api("POST", "/v1/catchments", analyst_headers, {**cat_request, field: "rel-2026-q4"}) == (
                404, {"error": "STORE_SITE_NOT_FOUND_OR_NOT_ENTITLED"},
            )

        jwt_tanaka_appraiser = mint_signed_jwt("tenant-mitsui-stamp", "analyst-tanaka", "LICENSED_APPRAISER")
        st, sod_err = call_api(
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_tanaka_appraiser}"},
            body={"decision": "approved"},
        )
        assert st == 409

        jwt_sato = mint_signed_jwt("tenant-mitsui-stamp", "appraiser-sato", "LICENSED_APPRAISER")
        st, nf_err = call_api(
            "POST",
            "/v1/runs/val-not-exist/reviews",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"decision": "approved"},
        )
        assert st == 404

        st, rev_ok = call_api(
            "POST",
            f"/v1/runs/{run_id}/reviews",
            headers={"Authorization": f"Bearer {jwt_sato}"},
            body={"decision": "approved"},
        )
        assert st == 200 and rev_ok["decision"] == "approved"
        assert call_api("POST", f"/v1/runs/{run_id}/exports", headers=analyst_headers, body={})[0] == 200

        jwt_officer = mint_signed_jwt("tenant-mitsui-stamp", "officer-suzuki", "PRIVACY_OFFICER")
        st, dec_ok = call_api(
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002", "access_reason": "不動産鑑定評価書の作成に伴う権利関係照会"},
        )
        assert st == 200 and dec_ok["parcel_pseudo_id"] == "parcel-p-002"

        directory = Path(os.environ["GIS_PII_KEY_DIRECTORY"])
        monkeypatch.setenv("GIS_PII_KEY_VOLUME_ID", _mark_key_volume(directory))
        unmounted = directory / "unmounted"
        unmounted.mkdir(mode=0o700)
        with monkeypatch.context() as patch:
            patch.setenv("GIS_PII_KEY_DIRECTORY", str(unmounted))
            st, unavailable = call_api(
                "POST",
                "/v1/pii/decrypt",
                headers={"Authorization": f"Bearer {jwt_officer}"},
                body={"parcel_pseudo_id": "parcel-p-002", "access_reason": "Verify the key volume is mounted"},
            )
            assert (st, unavailable) == (503, {"error": "PII_UNAVAILABLE"})
            st, failed = call_api(
                "POST",
                "/v1/pii/shred",
                headers={"Authorization": f"Bearer {jwt_officer}"},
                body={"parcel_pseudo_id": "parcel-p-002", "reason": "Synthetic erasure exercise"},
            )
        assert (st, failed) == (503, {"error": "PII_UNAVAILABLE"})
        st, pending = call_api(
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002", "access_reason": "Verify that pending erasure blocks access"},
        )
        assert (st, pending) == (409, {"error": "PII_ERASURE_PENDING"})

        st, shred_ok = call_api(
            "POST",
            "/v1/pii/shred",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002", "reason": "Synthetic erasure exercise"},
        )
        assert st == 200 and shred_ok["shredded"] is True
        st, erased = call_api(
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002", "access_reason": "Verify erasure was recorded"},
        )
        assert st == 410 and erased["error"] == "PII_CRYPTO_SHREDDED"

        st, logs = call_api(
            "GET",
            "/v1/audit-logs?tenant_id=tenant-mitsui-stamp",
            headers={"Authorization": f"Bearer {jwt_officer}"},
        )
        assert st == 200
        assert {row["audit_id"] for row in logs["pii_access_logs"]} == {
            dec_ok["audit_id"], shred_ok["request_audit_id"], shred_ok["audit_id"],
        }
        assert call_api("GET", "/v1/audit-logs?tenant_id=tenant-urban-rls", headers={"Authorization": f"Bearer {jwt_officer}"})[0] == 403
    finally:
        httpd.shutdown()
        httpd.server_close()
