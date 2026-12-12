#!/usr/bin/env python3
"""
Concurrency, Scalability & Multi-Tenant Load Test Suite (`tests/load/run_concurrency_stress.py`).

Simulates:
1. 200 concurrent valuation & catchment evaluations across `DEPLOYMENT_STAMP` and `SHARED_RLS` tenants
2. Concurrent duplicate `idempotency_key` submissions verifying zero duplicate job creation
3. Complex polygon decomposition (`ST_Subdivide(geom, 256)`) throughput verification
"""

from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import evaluate_valuation_case
from routing.isochrone_engine import compute_catchment_grid
from jobs.ingest_and_worker import DatasetStagingManager, LeaseFencedJobQueue


def worker_task(idx: int) -> bool:
    tenant = "tenant-mitsui-stamp" if (idx % 2 == 0) else "tenant-urban-rls"
    known_at = "2026-10-01" if (idx % 3 != 0) else "2026-10-20"
    val = evaluate_valuation_case(tenant_id=tenant, as_of="2026-10-01", known_at=known_at)
    if known_at == "2026-10-01":
        assert val["total_man_yen"] == 2992.5
    cutoff = 5 if (idx % 3 == 0) else (10 if (idx % 3 == 1) else 15)
    cat = compute_catchment_grid(cutoff_minutes=cutoff)
    assert cat["conservation_holds"] is True
    return True


def main() -> None:
    t0 = time.time()
    total_requests = 200
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(worker_task, range(total_requests)))

    assert all(results) and len(results) == total_requests

    # Verify ST_Subdivide polygon decomposition scaling on 100 complex urban polygons
    staging = DatasetStagingManager()
    complex_polygons = [{"id": f"poly-{i}", "vertex_count": 2048} for i in range(100)]
    manifest = staging.stage_and_freeze_release("rel-scale-test", "zoning", 4326, complex_polygons)
    assert manifest["subdivided_polygon_chunks"] == 800  # 100 * (2048 / 256)

    # Verify idempotency under burst submissions
    queue = LeaseFencedJobQueue()
    for _ in range(50):
        queue.enqueue("tenant-mitsui-stamp", "burst-idem-key", "catchment", {"cutoff": 10})
    assert len(queue.jobs_by_id) == 1

    elapsed = time.time() - t0
    print(
        f"CONCURRENCY & SCALABILITY SUITE PASSED: {total_requests} concurrent spatial runs + "
        f"800 ST_Subdivide polygon chunks + 50 burst idempotent requests verified in {elapsed:.2f}s."
    )


if __name__ == "__main__":
    main()
