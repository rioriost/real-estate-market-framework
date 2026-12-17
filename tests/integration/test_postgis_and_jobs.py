"""
Live PostGIS 17 Repository, Dataset Staging, and Lease-Fenced Worker Queue Integration Tests
(`tests/integration/test_postgis_and_jobs.py`, GIS-05, GIS-06, GIS-07, GIS-10, GIS-12, GIS-13, GIS-16).
"""

from __future__ import annotations

import os
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date
from pathlib import Path
from statistics import median
from uuid import uuid4

import psycopg
import pytest

from api.demo.fixtures_repo import PiiShreddedError
from api.repositories.postgis_repo import PostGISRepository
from jobs.ingest_and_worker import (
    DatasetStagingManager,
    LeaseFencedJobQueue,
    PostGISDatasetStaging,
    inspect_and_subdivide_feature,
    subdivide_geometry_preserving_area,
)

ADMIN_DSN = os.environ.get("GIS_ADMIN_DATABASE_URL", "")
APP_DSN = os.environ.get("GIS_TEST_DATABASE_URL", "")
PLATFORM_DSN = os.environ.get("GIS_TEST_PLATFORM_DATABASE_URL", "")
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture()
def postgis_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[PostGISRepository, None, None]:
    if not all((ADMIN_DSN, APP_DSN, PLATFORM_DSN)):
        pytest.fail("Explicit disposable migration, platform, and application DSNs are required")
    if os.environ.get("GIS_TEST_ISOLATED") != "1":
        pytest.fail("Set GIS_TEST_ISOLATED=1 only for a disposable database")
    monkeypatch.setenv("GIS_PII_KEY_DIRECTORY", str(tmp_path))
    monkeypatch.setenv("GIS_JWT_HS256_SECRET", "synthetic-tests-only-hmac-key-material")
    with psycopg.connect(APP_DSN) as conn:
        role = conn.execute(
            "SELECT rolsuper, rolbypassrls, pg_has_role(current_user, 'gis_app_role', 'member') FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        assert role == (False, False, True)
    seed_sql = (REPO_ROOT / "db" / "seed" / "seed_synthetic_tokyo.sql").read_text(encoding="utf-8")
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        conn.execute(
            "TRUNCATE gis_core.run_review, gis_core.comparable_evidence, "
            "gis_core.mesh_contribution, gis_core.analysis_run, gis_core.async_job, "
            "owner_pii.parcel_owner_vault, owner_pii.pii_decryption_audit CASCADE;"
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
            "owner_pii.parcel_owner_vault, owner_pii.pii_decryption_audit CASCADE;"
        )
        conn.execute(seed_sql)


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
    # Restore a pre-erasure database row without restoring the separate key volume.
    with psycopg.connect(ADMIN_DSN) as conn:
        conn.execute(
            "UPDATE owner_pii.parcel_owner_vault SET aead_ciphertext_b64 = %s, key_vault_kid = %s, shredded_at = NULL "
            "WHERE tenant_id = 'tenant-mitsui-stamp' AND parcel_pseudo_id = %s",
            (*snapshot, target_parcel),
        )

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
    )
    assert len(k_stats) >= 1
    assert all(row["is_suppressed"] and row["avg_unit_man_yen"] is None and row["sale_count"] is None for row in k_stats)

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
    with pytest.raises(LookupError, match="VALIDATED_DATASET_NOT_FOUND"):
        stage.publish("tenant-urban-rls", first)
    args = {"site_a_id": "store-A", "site_b_id": "store-B", "road_release_id": None, "geometry_mode": "euclidean"}
    try:
        with psycopg.connect(PLATFORM_DSN) as conn:
            for release in (first, second, road):
                conn.execute(
                    "INSERT INTO gis_core.dataset_entitlement VALUES (%s, %s, ARRAY['13101'], 18, false, CURRENT_DATE + 1, 'fixture')",
                    (tenant, release),
                )
        with pytest.raises(LookupError, match="STORE_SITE_NOT_FOUND"):
            postgis_repo.run_catchment(tenant, release_id=first, **args)
        assert stage.publish(tenant, first) == first
        assert stage.publish(tenant, road) == road
        network = postgis_repo.run_catchment(
            tenant, release_id=None, geometry_mode="network",
            site_a_id="store-A", site_b_id="store-B", road_release_id=None,
        )
        assert network["road_release_id"] == road and network["road_access_buffer_m"] == 50
        assert stage.publish(tenant, second) == second
        assert stage.publish(tenant, second) == second
        result = postgis_repo.run_catchment(tenant, release_id=None, **args)
        assert result["release_id"] == second and result["pop_union"] == 234
        hidden = next(cell for cell in result["cells"] if cell["is_confidential"])
        assert hidden["population"] is None and hidden["added_pop"] is None
        with psycopg.connect(PLATFORM_DSN) as conn, pytest.raises(psycopg.errors.RaiseException, match="FROZEN_RELEASE_FEATURES"):
            conn.execute("UPDATE gis_core.mesh_stat SET population = 1 WHERE release_id = %s", (second,))
        with pytest.raises(LookupError, match="ROLLBACK_TARGET_NOT_FOUND"):
            stage.rollback(tenant, "estat_mesh", first)
        assert stage.rollback(tenant, "estat_mesh", second) == first
        assert postgis_repo.run_catchment(tenant, release_id=None, **args)["pop_union"] == 123
    finally:
        with psycopg.connect(ADMIN_DSN) as conn:
            conn.execute("DELETE FROM gis_core.dataset_publication WHERE tenant_id = %s AND current_release = ANY(%s)",
                         (tenant, [first, second, road]))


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

        st, cat_res = call_api(
            "POST",
            "/v1/catchments",
            headers={"Authorization": f"Bearer {jwt_tanaka}"},
            body={"cutoff_minutes": 10, "bridge_open": True, "interpolation_mode": "areal_polygon",
                  "site_a_id": "store-A", "site_b_id": "store-B",
                  "release_id": "estat-2025-r2", "road_release_id": "roads-tokyo-fixture"},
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
        assert call_api("POST", f"/v1/runs/{run_id}/exports", headers=analyst_headers, body={})[0] == 200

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
            body={"parcel_pseudo_id": "parcel-p-002", "reason": "Synthetic erasure exercise"},
        )
        assert st == 200 and shred_ok["shredded"] is True

        st, logs = call_api(
            "GET",
            "/v1/audit-logs?tenant_id=tenant-mitsui-stamp",
            headers={"Authorization": f"Bearer {jwt_officer}"},
        )
        assert st == 200 and len(logs["pii_access_logs"]) >= 1
        assert call_api("GET", "/v1/audit-logs?tenant_id=tenant-urban-rls", headers={"Authorization": f"Bearer {jwt_officer}"})[0] == 403
    finally:
        httpd.shutdown()
        httpd.server_close()
