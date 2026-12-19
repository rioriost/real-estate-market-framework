#!/usr/bin/env python3
"""Measure authenticated valuation creation or replay against a disposable PostGIS fixture."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg

from api.security.principal import demo_enabled, mint_signed_jwt
from api.server import create_api_server, get_postgis_repository
from tests.integration.compare_postgis_benchmarks import (
    CREATE_WORKLOAD,
    FIXTURE_VERIFICATION,
    QUERY_RESOURCE_SETTINGS,
    REPLAY_WORKLOAD,
    SCOPE,
    WRITE_RELATIONS,
    WRITE_SETTINGS,
    requires_review,
    validate_query_settings,
    validate_write_configuration,
    validated_p95,
)
from tests.security.postgis_preflight import verify_benchmark_fixture
from tests.source_fingerprint import source_fingerprint

ROOT = Path(__file__).resolve().parents[2]
TENANT = "tenant-mitsui-stamp"
PATH = "/v1/valuations"
PAYLOAD = {
    "subject_site_id": "subj-101", "release_id": "rel-2026-q4", "area_m2": 150, "radius_m": 600,
    "as_of": "2026-10-01", "known_at": "2026-10-01", "zone_category": "residential", "land_type": "vacant_land",
}
WARMUP = 20
REQUESTS = 200
CONCURRENCY = 8
EXPECTED_EVIDENCE = {"A": True, "B": True, "C": True, "D": False}


@dataclass(frozen=True)
class Sample:
    latency_ms: float
    run_id: str
    valuation: dict[str, object]


type Outcome = Sample | str


def _database_snapshot(dsn: str) -> tuple[str, str, str]:
    with psycopg.connect(dsn) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (TENANT,))
        row = conn.execute(
            """
            SELECT version(), PostGIS_Full_Version(),
                   encode(sha256(convert_to(jsonb_build_array(
                       (SELECT to_jsonb(p) FROM gis_core.site_point p WHERE p.tenant_id = %s AND p.site_id = %s),
                       (SELECT to_jsonb(r) - 'created_at' FROM gis_core.dataset_release r WHERE r.release_id = %s),
                       (SELECT to_jsonb(e) FROM gis_core.dataset_entitlement e WHERE e.tenant_id = %s AND e.release_id = %s),
                       (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.sale_id COLLATE "C") FROM gis_core.sale_record s
                         WHERE s.tenant_id = %s AND s.release_id = %s)
                   )::text, 'UTF8')), 'hex')
            """,
            (
                TENANT, PAYLOAD["subject_site_id"], PAYLOAD["release_id"], TENANT, PAYLOAD["release_id"],
                TENANT, PAYLOAD["release_id"],
            ),
        ).fetchone()
        if row is None:
            raise RuntimeError("Could not fingerprint the benchmark database")
        return row[0], row[1], row[2]


def _query_settings(dsn: str) -> dict[str, str]:
    with psycopg.connect(dsn) as conn:
        settings = {
            name: value
            for name, value in conn.execute(
                """
                SELECT name, pg_catalog.current_setting(name)
                  FROM pg_catalog.pg_settings
                 WHERE category LIKE %s OR name = ANY(%s)
                """,
                ("Query Tuning / %", list(QUERY_RESOURCE_SETTINGS)),
            )
        }
    validate_query_settings(settings)
    return settings


def _write_configuration(dsn: str) -> dict[str, object]:
    with psycopg.connect(dsn) as conn:
        row = conn.execute(
            """
            SELECT jsonb_build_object(
                'settings', (SELECT jsonb_object_agg(name, current_setting(name))
                               FROM unnest(%s::text[]) AS settings(name)),
                'synchronous_standbys_configured', current_setting('synchronous_standby_names') <> '',
                'relation_persistence', (SELECT jsonb_object_agg(c.relname, c.relpersistence::text)
                                           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                                          WHERE n.nspname = 'gis_core' AND c.relkind = 'r' AND c.relname = ANY(%s))
            )
            """,
            (list(WRITE_SETTINGS), list(WRITE_RELATIONS)),
        ).fetchone()
    if row is None or not isinstance(row[0], dict):
        raise RuntimeError("Could not read the PostgreSQL write configuration")
    return row[0]


def _read_baseline(path: Path, conditions: dict[str, object]) -> float:
    return validated_p95(json.loads(path.read_text(encoding="utf-8")), conditions)


def _verified_fixture_sha256(dsn: str) -> str:
    evidence = verify_benchmark_fixture(dsn)
    if evidence["status"] != "PASS":
        raise ValueError(evidence["error"])
    inputs = json.dumps(evidence["applied_inputs"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(inputs).hexdigest()


def _source_sha256() -> str:
    return source_fingerprint(
        ROOT, "api", "routing", "db/migrations", "requirements-lock.txt", "pyproject.toml",
        "db/seed/seed_synthetic_tokyo.sql", "infra/fabric/onelake-mirroring-rls.sql",
        "tests/integration/benchmark_postgis_http.py", "tests/integration/compare_postgis_benchmarks.py",
        "tests/security/postgis_fixture.py", "tests/security/postgis_preflight.py",
        "tests/source_fingerprint.py",
    )


def _expected_valuation(result: dict[str, object], key_hash: str) -> bool:
    expected = {
        "tenant_id": TENANT, "release_id": PAYLOAD["release_id"], "subject_site_id": PAYLOAD["subject_site_id"],
        "as_of": PAYLOAD["as_of"], "known_at": PAYLOAD["known_at"], "idempotency_key": f"client-{key_hash}",
        "status": "completed", "adopted_ids": ["A", "B", "C"], "total_man_yen": 2992.5,
    }
    if any(result.get(key) != value for key, value in expected.items()):
        return False
    evidence = result.get("evidence")
    return isinstance(evidence, list) and len(evidence) == len(EXPECTED_EVIDENCE) and all(
        isinstance(row, dict) and row.get("sale_id") == sale_id and row.get("adopted") is adopted
        for row, (sale_id, adopted) in zip(evidence, EXPECTED_EVIDENCE.items(), strict=True)
    )


def _verify_creations(dsn: str, outcomes: list[Outcome], prior_run_ids: set[str]) -> list[Outcome]:
    ids = Counter(outcome.run_id for outcome in outcomes if isinstance(outcome, Sample))
    if not ids:
        return outcomes
    with psycopg.connect(dsn) as conn:
        conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (TENANT,))
        rows = conn.execute(
            """
            SELECT r.run_id,
                   r.result_json || jsonb_build_object('status', r.status, 'created_by', r.created_by),
                   (SELECT jsonb_agg(to_jsonb(e) - 'tenant_id' - 'run_id' ORDER BY e.sale_id)
                      FROM gis_core.comparable_evidence e
                     WHERE e.tenant_id = r.tenant_id AND e.run_id = r.run_id)
                   =
                   (SELECT jsonb_agg(jsonb_build_object(
                       'sale_id', e.sale_id, 'adopted', e.adopted, 'reason_code', e.reason_code, 'reason', e.reason,
                       'distance_m', e.distance_m::numeric(10, 2),
                       'adjusted_unit_man', e.adjusted_unit_man_yen::numeric(12, 4)
                    ) ORDER BY e.sale_id)
                      FROM jsonb_to_recordset(r.result_json -> 'evidence') e(
                          sale_id text, adopted boolean, reason_code text, reason text,
                          distance_m double precision, adjusted_unit_man_yen double precision
                      ))
              FROM gis_core.analysis_run r
             WHERE r.tenant_id = %s AND r.run_kind = 'valuation' AND r.run_id = ANY(%s)
                   AND r.idempotency_key = r.result_json ->> 'idempotency_key'
            """,
            (TENANT, list(ids)),
        ).fetchall()
    persisted = {run_id: (valuation, evidence_matches) for run_id, valuation, evidence_matches in rows}

    def verify(outcome: Outcome) -> Outcome:
        if isinstance(outcome, str):
            return outcome
        if outcome.run_id in prior_run_ids or ids[outcome.run_id] != 1:
            return "Valuation creation reused a run ID"
        if persisted.get(outcome.run_id) != (outcome.valuation, True):
            return "Created valuation or its evidence did not match the persisted records"
        return outcome

    return [verify(outcome) for outcome in outcomes]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, help="Stable label for host, DB image and resource limits")
    parser.add_argument("--workload", choices=("replay", "create"), default="replay", help="Replay one run or commit a new run for each request")
    parser.add_argument("--baseline", type=Path, help="Previous JSON captured in the same environment")
    args = parser.parse_args()
    repo = get_postgis_repository()
    if os.environ.get("GIS_TEST_ISOLATED") != "1" or demo_enabled() or repo is None:
        parser.error("Use a seeded disposable PostGIS database with GIS_TEST_ISOLATED=1 and DATABASE_URL")
    measurement_id = uuid4().hex
    source_sha256 = _source_sha256()
    try:
        fixture_sha256 = _verified_fixture_sha256(repo.dsn)
    except ValueError as exc:
        parser.error(f"Cannot verify benchmark fixture: {exc}")
    repo.check_readiness()
    database = _database_snapshot(repo.dsn)
    try:
        query_settings = _query_settings(repo.dsn)
    except ValueError as exc:
        parser.error(str(exc))
    creating = args.workload == "create"
    write_configuration = None
    if creating:
        write_configuration = _write_configuration(repo.dsn)
        try:
            validate_write_configuration(write_configuration)
        except ValueError as exc:
            parser.error(str(exc))
        with psycopg.connect(repo.dsn) as conn:
            conn.execute("SELECT set_config('app.current_tenant_id', %s, TRUE)", (TENANT,))
            empty = conn.execute("SELECT NOT EXISTS (SELECT FROM gis_core.analysis_run WHERE tenant_id = %s)", (TENANT,)).fetchone()
        if empty != (True,):
            parser.error("The create workload requires a freshly seeded disposable database with no visible runs for the benchmark tenant")
    conditions: dict[str, object] = {
        "environment": args.environment, "host": platform.platform(), "python": platform.python_version(),
        "database": list(database[:2]), "valuation_fixture_sha256": database[2],
        "fixture_verification": FIXTURE_VERIFICATION, "query_settings": query_settings,
        "seed_file_sha256": sha256((ROOT / "db/seed/seed_synthetic_tokyo.sql").read_bytes()).hexdigest(),
        "workload": CREATE_WORKLOAD if creating else REPLAY_WORKLOAD,
        "request": {"method": "POST", "path": PATH, "json": PAYLOAD},
        "warmup": WARMUP, "requests": REQUESTS, "concurrency": CONCURRENCY,
    }
    if creating:
        conditions["starting_visible_runs"] = 0
        conditions["write_configuration"] = write_configuration
    try:
        baseline_p95 = _read_baseline(args.baseline, conditions) if args.baseline else None
    except (OSError, ValueError) as exc:
        parser.error(f"Cannot use baseline: {exc}")
    token = mint_signed_jwt(TENANT, "benchmark-fixture", "ANALYST")
    body = json.dumps(PAYLOAD, separators=(",", ":")).encode("utf-8")
    os.environ["GIS_API_QUIET"] = "1"
    with create_api_server(port=0) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()

        def request(key: str) -> Outcome:
            req = Request(
                f"http://127.0.0.1:{server.server_port}{PATH}", data=body,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Idempotency-Key": key},
            )
            start = time.perf_counter()
            try:
                with urlopen(req, timeout=10) as response:
                    if response.status != 200:
                        return f"Unexpected valuation HTTP status: {response.status}"
                    response_body = response.read()
                    latency_ms = (time.perf_counter() - start) * 1000
                valuation = json.loads(response_body)
            except (HTTPException, OSError, ValueError) as exc:
                return str(exc) or type(exc).__name__
            run_id = valuation.get("run_id") if isinstance(valuation, dict) else None
            if not isinstance(valuation, dict) or not isinstance(run_id, str) or not run_id:
                return "Unexpected valuation response"
            return Sample(latency_ms, run_id, valuation)

        def create(_: int) -> Outcome:
            key = uuid4().hex
            sample = request(key)
            if isinstance(sample, Sample) and not _expected_valuation(sample.valuation, sha256(key.encode("ascii")).hexdigest()):
                return "Unexpected valuation response"
            return sample

        warmed: Sample | None = None
        run = create
        try:
            if not creating:
                # Warm one run per invocation, not a result persisted by an earlier benchmark.
                replay_key = uuid4().hex
                initial = request(replay_key)
                if isinstance(initial, str):
                    raise RuntimeError(f"Benchmark warmup failed: {initial}")
                if not _expected_valuation(initial.valuation, sha256(replay_key.encode("ascii")).hexdigest()):
                    raise RuntimeError("Benchmark warmup failed: Unexpected valuation response")
                if repo.get_analysis_run(TENANT, initial.run_id) != initial.valuation:
                    raise RuntimeError("Benchmark warmup failed: Valuation response did not match the persisted run")

                def replay(_: int) -> Outcome:
                    sample = request(replay_key)
                    if isinstance(sample, Sample) and sample.valuation != initial.valuation:
                        return "Valuation response did not match the warmed run"
                    return sample

                warmed = initial
                run = replay

            warmups: list[Outcome] = []
            for i in range(WARMUP if creating else WARMUP - 1):
                sample = run(i)
                if isinstance(sample, str):
                    raise RuntimeError(f"Benchmark warmup failed: {sample}")
                warmups.append(sample)
            if creating:
                warmups = _verify_creations(repo.dsn, warmups, set())
                error = next((sample for sample in warmups if isinstance(sample, str)), None)
                if error is not None:
                    raise RuntimeError(f"Benchmark warmup failed: {error}")
            with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
                start = time.perf_counter()
                results = list(pool.map(run, range(REQUESTS)))
                elapsed = time.perf_counter() - start
        finally:
            server.shutdown()
            worker.join()
    try:
        rechecked_fixture_sha256 = _verified_fixture_sha256(repo.dsn)
    except ValueError as exc:
        raise RuntimeError(f"Cannot reverify benchmark fixture: {exc}") from exc
    if rechecked_fixture_sha256 != fixture_sha256:
        raise RuntimeError("Applied fixture input receipt changed during the benchmark")
    if _database_snapshot(repo.dsn) != database:
        raise RuntimeError("Benchmark database or valuation fixture changed during the run")
    if _query_settings(repo.dsn) != query_settings:
        raise RuntimeError("PostgreSQL query settings changed during the benchmark")
    if write_configuration is not None and _write_configuration(repo.dsn) != write_configuration:
        raise RuntimeError("PostgreSQL write configuration changed during the benchmark")
    if creating:
        results = _verify_creations(repo.dsn, results, {sample.run_id for sample in warmups if isinstance(sample, Sample)})
    elif warmed is not None and repo.get_analysis_run(TENANT, warmed.run_id) != warmed.valuation:
        raise RuntimeError("Warmed valuation record changed during the benchmark")
    latencies = sorted(sample.latency_ms for sample in results if isinstance(sample, Sample))
    errors = [sample for sample in results if isinstance(sample, str)]
    p95 = round(latencies[math.ceil(0.95 * len(latencies)) - 1], 3) if latencies else None
    regression = not errors and baseline_p95 is not None and p95 is not None and requires_review(p95, baseline_p95)
    if _source_sha256() != source_sha256:
        raise RuntimeError("Benchmark source fingerprint changed during the run")
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
    print(json.dumps({
        "scope": SCOPE, "commit_sha": sha, "worktree_dirty": dirty,
        "measurement_id": measurement_id, "source_sha256": source_sha256,
        "applied_fixture_inputs_sha256": fixture_sha256,
        "conditions": conditions,
        **({"warmed_run_id": warmed.run_id} if warmed else {"verified_new_runs": len(latencies)}),
        "p95_ms": p95, "throughput_success_per_sec": round(len(latencies) / elapsed, 3),
        "successful_requests": len(latencies), "errors": len(errors),
        "error_rate": len(errors) / len(results), "first_error": errors[0] if errors else None,
        "baseline_p95_ms": baseline_p95,
        "p95_regression_review_required": regression,
    }, ensure_ascii=False, allow_nan=False))
    return 1 if errors else (2 if regression else 0)


if __name__ == "__main__":
    raise SystemExit(main())
