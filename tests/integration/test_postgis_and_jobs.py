"""
Live PostGIS 17 Repository, Dataset Staging, and Lease-Fenced Worker Queue Integration Tests
(`tests/integration/test_postgis_and_jobs.py`, GIS-05, GIS-06, GIS-07, GIS-10, GIS-12, GIS-13, GIS-16).
"""

from __future__ import annotations

import os
from collections.abc import Generator
from datetime import UTC
from pathlib import Path

import psycopg
import pytest

from api.demo.fixtures_repo import PiiShreddedError
from api.repositories.postgis_repo import PostGISRepository
from jobs.ingest_and_worker import (
    DatasetStagingManager,
    LeaseFencedJobQueue,
    inspect_and_subdivide_feature,
    subdivide_geometry_preserving_area,
)

ADMIN_DSN = os.environ.get(
    "GIS_ADMIN_DATABASE_URL",
    "postgresql://gis_admin:gis_dev_password@127.0.0.1:15432/real_estate_gis",
)
APP_DSN = os.environ.get(
    "GIS_TEST_DATABASE_URL",
    "postgresql://gis_app_user:gis_app_password@127.0.0.1:15432/real_estate_gis",
)
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture()
def postgis_repo() -> Generator[PostGISRepository, None, None]:
    seed_sql = (REPO_ROOT / "db" / "seed" / "seed_synthetic_tokyo.sql").read_text(encoding="utf-8")
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(
            "TRUNCATE gis_core.run_review, gis_core.comparable_evidence, "
            "gis_core.mesh_contribution, gis_core.analysis_run, gis_core.async_job CASCADE;"
        )
        conn.execute(seed_sql)
    repo = PostGISRepository(dsn=APP_DSN, admin_dsn=ADMIN_DSN)
    yield repo
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(
            "TRUNCATE gis_core.run_review, gis_core.comparable_evidence, "
            "gis_core.mesh_contribution, gis_core.analysis_run, gis_core.async_job CASCADE;"
        )
        conn.execute(seed_sql)


def test_postgis_repository_lifecycle_rls_sod_pii_and_jobs(postgis_repo: PostGISRepository) -> None:
    readiness = postgis_repo.check_readiness()
    assert readiness["ready"] is True
    assert "3." in readiness["postgis_version"]

    # Provision tenant & list tenants
    created = postgis_repo.provision_tenant(
        tenant_id="tenant-pg-int",
        display_name="PostGIS Integration Tenant",
        isolation_mode="DEPLOYMENT_STAMP",
    )
    assert created["tenant_id"] == "tenant-pg-int"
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
        store_a=(3, 3),
        store_b=(1, 5),
        created_by="analyst-tanaka",
    )
    assert cat["conservation_holds"] is True
    assert cat["pop_union"] == 2534

    # Review: SoD self-approval rejected, valid approval succeeds, duplicate review rejected
    with pytest.raises(LookupError):
        postgis_repo.submit_review("tenant-mitsui-stamp", "val-missing", "appraiser-sato")

    with pytest.raises(PermissionError, match="SOD_SELF_APPROVAL_FORBIDDEN"):
        postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "analyst-tanaka")

    rev = postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "appraiser-sato")
    assert rev["decision"] == "approved"

    with pytest.raises(PermissionError, match="RUN_ALREADY_REVIEWED"):
        postgis_repo.submit_review("tenant-mitsui-stamp", val["run_id"], "appraiser-sato-2")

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
    assert dec["owner_name_cleartext"] != ""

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

    with pytest.raises(PiiShreddedError):
        postgis_repo.decrypt_pii(
            tenant_id="tenant-mitsui-stamp",
            parcel_pseudo_id=target_parcel,
            actor_id="officer-suzuki",
            actor_role="PRIVACY_OFFICER",
            access_reason="削除後の再復号試行テスト",
        )

    # Spatial k-Anonymity aggregation
    k_stats = postgis_repo.query_k_anonymous_sales_stats(
        tenant_id="tenant-mitsui-stamp",
        release_id="rel-2026-q4",
        region_code="13101",
        grid_deg=0.05,
        min_k=3,
    )
    assert len(k_stats) >= 1
    assert any(row["is_suppressed"] is False and row["avg_unit_man_yen"] is not None for row in k_stats)

    # Audit logs
    logs = postgis_repo.get_audit_logs("tenant-mitsui-stamp")
    assert len(logs["pii_access_logs"]) >= 1
    assert len(logs["review_logs"]) >= 1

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

    with pytest.raises(psycopg.Error, match="IDEMPOTENCY_PAYLOAD_MISMATCH"):
        db_queue.enqueue(
            tenant_id="tenant-mitsui-stamp",
            idempotency_key="idem-db-1",
            job_kind="valuation",
            payload={"site_id": "DIFFERENT_PAYLOAD"},
        )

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
    with pytest.raises(PermissionError, match="LEASE_EXPIRED"):
        q.complete(job_exp["job_id"], c_exp["attempt_token"], {"ok": True}, now=t0 + timedelta(seconds=20))

    # Complete active job & verify immutability & stale fencing token rejection
    with pytest.raises(PermissionError, match="FENCING_TOKEN_REJECTED"):
        q.complete(job["job_id"], "wrong-token", {"ok": True})

    done = q.complete(job["job_id"], c1["attempt_token"], {"ok": True})
    assert done["status"] == "completed"
    with pytest.raises(RuntimeError, match="JOB_ALREADY_COMPLETED"):
        q.claim(job["job_id"])
    with pytest.raises(PermissionError, match="JOB_ALREADY_COMPLETED"):
        q.complete(job["job_id"], c1["attempt_token"], {"ok": False})


def test_postgis_backed_http_api_and_job_queue(postgis_repo: PostGISRepository, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import threading
    from http.server import HTTPServer
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    import api.server as api_server
    from api.security.principal import mint_signed_jwt

    monkeypatch.setenv("DATABASE_URL", APP_DSN)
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

        st, created_t = call_api(
            "POST",
            "/cp/v1/tenants",
            body={"tenant_id": "tenant-http-pg", "display_name": "HTTP PG Tenant", "isolation_mode": "SHARED_RLS"},
        )
        assert st == 201 and created_t["tenant_id"] == "tenant-http-pg"

        st, tenants = call_api("GET", "/cp/v1/tenants")
        assert st == 200 and any(t["tenant_id"] == "tenant-http-pg" for t in tenants["tenants"])

        jwt_tanaka = mint_signed_jwt("tenant-mitsui-stamp", "analyst-tanaka", "ANALYST")
        st, val_res = call_api(
            "POST",
            "/v1/valuations/runs",
            headers={"Authorization": f"Bearer {jwt_tanaka}"},
            body={"as_of": "2026-10-01", "known_at": "2026-10-01", "radius_m": 600, "area_m2": 160},
        )
        assert st == 200 and val_res["status"] == "completed"
        run_id = val_res["run_id"]

        st, cat_res = call_api(
            "POST",
            "/v1/catchments/runs",
            headers={"Authorization": f"Bearer {jwt_tanaka}"},
            body={"cutoff_minutes": 10, "bridge_open": True},
        )
        assert st == 200 and cat_res["conservation_holds"] is True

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

        jwt_officer = mint_signed_jwt("tenant-mitsui-stamp", "officer-suzuki", "PRIVACY_OFFICER")
        st, dec_ok = call_api(
            "POST",
            "/v1/pii/decrypt",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002", "access_reason": "不動産鑑定評価書の作成に伴う権利関係照会"},
        )
        assert st == 200 and dec_ok["parcel_pseudo_id"] == "parcel-p-002"

        st, shred_ok = call_api(
            "POST",
            "/v1/pii/shred",
            headers={"Authorization": f"Bearer {jwt_officer}"},
            body={"parcel_pseudo_id": "parcel-p-002"},
        )
        assert st == 200 and shred_ok["shredded"] is True

        st, logs = call_api(
            "GET",
            "/v1/audit-logs?tenant_id=tenant-mitsui-stamp",
            headers={"Authorization": f"Bearer {jwt_officer}"},
        )
        assert st == 200 and len(logs["pii_access_logs"]) >= 1
    finally:
        httpd.shutdown()
        httpd.server_close()
