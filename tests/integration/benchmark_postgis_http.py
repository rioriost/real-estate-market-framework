#!/usr/bin/env python3
"""Measure warmed authenticated valuation replays against a disposable PostGIS fixture."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import psycopg

from api.security.principal import demo_enabled, mint_signed_jwt
from api.server import create_api_server, get_postgis_repository

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True, help="Stable label for host, DB image and resource limits")
    parser.add_argument("--baseline", type=Path, help="Previous JSON captured in the same environment")
    args = parser.parse_args()
    repo = get_postgis_repository()
    if os.environ.get("GIS_TEST_ISOLATED") != "1" or demo_enabled() or repo is None:
        parser.error("Use a seeded disposable PostGIS database with GIS_TEST_ISOLATED=1 and DATABASE_URL")
    repo.check_readiness()
    with psycopg.connect(repo.dsn) as conn:
        versions = conn.execute("SELECT version(), PostGIS_Full_Version()").fetchone()
    conditions = {
        "environment": args.environment, "host": platform.platform(), "python": platform.python_version(),
        "database": list(versions or ()), "seed_file_sha256": sha256((ROOT / "db/seed/seed_synthetic_tokyo.sql").read_bytes()).hexdigest(),
        "workload": "valuation_http_authenticated_replay_v1", "warmup": 20, "requests": 200, "concurrency": 8,
    }
    baseline = json.loads(args.baseline.read_text()) if args.baseline else None
    if baseline is not None and (baseline["conditions"] != conditions or baseline["errors"]):
        parser.error("Baseline must have identical conditions and zero errors")
    token = mint_signed_jwt("tenant-mitsui-stamp", "benchmark-fixture", "ANALYST")
    body = b'{"subject_site_id":"subj-101","release_id":"rel-2026-q4","area_m2":150,"radius_m":600}'
    os.environ["GIS_API_QUIET"] = "1"
    with create_api_server(port=0) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()

        def request(_: int) -> tuple[float, str | None]:
            req = Request(
                f"http://127.0.0.1:{server.server_port}/v1/valuations", data=body,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            start = time.perf_counter()
            error = None
            try:
                with urlopen(req, timeout=10) as response:
                    result = json.load(response)
                if result.get("total_man_yen") != 2992.5 or result.get("status") != "completed":
                    error = "Unexpected valuation response"
            except (OSError, URLError, ValueError) as exc:
                error = str(exc)
            return (time.perf_counter() - start) * 1000, error

        try:
            for i in range(20):
                _, error = request(i)
                if error is not None:
                    raise RuntimeError(f"Benchmark warmup failed: {error}")
            with ThreadPoolExecutor(max_workers=8) as pool:
                start = time.perf_counter()
                results = list(pool.map(request, range(200)))
                elapsed = time.perf_counter() - start
        finally:
            server.shutdown()
            worker.join()
    latencies = sorted(latency for latency, error in results if error is None)
    errors = [error for _, error in results if error is not None]
    p95 = round(latencies[math.ceil(0.95 * len(latencies)) - 1], 3) if latencies else None
    regression = baseline is not None and p95 is not None and p95 > 1.10 * baseline["p95_ms"]
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
    print(json.dumps({
        "scope": "synthetic_local_postgis", "commit_sha": sha, "worktree_dirty": dirty,
        "conditions": conditions, "p95_ms": p95, "throughput_success_per_sec": round(len(latencies) / elapsed, 3),
        "errors": len(errors), "error_rate": len(errors) / len(results), "first_error": errors[0] if errors else None,
        "baseline_p95_ms": baseline["p95_ms"] if baseline else None,
        "p95_regression_review_required": regression,
    }, ensure_ascii=False))
    return 1 if errors else (2 if regression else 0)


if __name__ == "__main__":
    raise SystemExit(main())
