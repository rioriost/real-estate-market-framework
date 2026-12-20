#!/usr/bin/env python3
"""
Production & Demo HTTP API Server for the Real Estate Valuation & Catchment GIS Framework.
Implements OpenAPI contracts (`openapi-cp-v1.yaml` and `openapi-gis-v1.yaml`).

Key security & architectural guarantees:
- Zero-Trust JWT & principal binding via `api.security.principal` (`GIS-01`).
- Server-side `run.created_by` lookup & immutability enforcement for SoD (`GIS-02`).
- Real AES-256-GCM / `pgcrypto` PII encryption and key-destruction Crypto-Shredding (`GIS-03`).
- Live PostgreSQL 17 + PostGIS 3.7 repository when `DATABASE_URL` is configured,
  with isolated demo fixture fallback (`api.demo.fixtures_repo`).
- Configurable `PORT` environment variable and `/readyz` readiness probe (`GIS-16`).
"""

from __future__ import annotations

import json
import math
import os
import sys
from datetime import UTC, date, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import psycopg
from cryptography.exceptions import InvalidTag

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.demo.fixtures_repo import DEMO_FIXTURES_REPO, PiiShreddedError
from api.engine import evaluate_valuation_case, translate_nl_to_dsl
from api.repositories.postgis_repo import PiiErasurePendingError, PostgisRepository
from api.response_contract import response_validators
from api.security.pii_keys import KeyStoreUnavailable
from api.security.principal import (
    Principal,
    PrincipalAuthError,
    authenticate_principal,
    demo_enabled,
    validate_production_auth,
)
from routing.isochrone_engine import DEFAULT_POPULATIONS, compute_catchment_grid

_SCHEMA_WHITESPACE = frozenset((
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B),
    0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF,
))


def _schema_nonblank(value: str) -> bool:
    """Keep Python's trim check and also enforce the OpenAPI ECMAScript nonspace test."""
    return bool(value.strip()) and any(ord(character) not in _SCHEMA_WHITESPACE for character in value)


def get_postgis_repository() -> PostgisRepository | None:
    if demo_enabled():
        return None
    dsn = (os.environ.get("DATABASE_URL") or os.environ.get("GIS_DATABASE_URL") or "").strip()
    client_id = os.environ.get("GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID")
    admin_client_id = os.environ.get("GIS_PLATFORM_POSTGRES_MANAGED_IDENTITY_CLIENT_ID")
    if not dsn:
        if client_id is not None or admin_client_id is not None:
            raise ValueError("DATABASE_URL or GIS_DATABASE_URL is required with PostgreSQL managed identity")
        return None
    return PostgisRepository(
        dsn=dsn, admin_dsn=os.environ.get("GIS_PLATFORM_DATABASE_URL"),
        managed_identity_client_id=client_id, admin_managed_identity_client_id=admin_client_id,
    )


class GisApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("GIS_API_QUIET", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_json_bytes(status_code, body)

    def _send_checked_json(self, operation: str, status_code: int, payload: dict[str, Any]) -> None:
        validator = response_validators().get((operation, status_code))
        try:
            body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError):
            body = None
        if validator is None or body is None or not validator.is_valid(json.loads(body)):
            self.log_error("JSON response violates the contract: %s", operation)
            self._send_json(500, {"error": "RESPONSE_CONTRACT_VIOLATION"})
            return
        self._send_json_bytes(status_code, body)

    def _send_json_bytes(self, status_code: int, body: bytes) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Tenant-Id, Idempotency-Key, X-Actor-Role, X-Actor-Id",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"ok": True})

    def _principal(
        self,
        *,
        body: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        roles: set[str] | None = None,
        platform: bool = False,
    ) -> Principal | None:
        try:
            principal = authenticate_principal(
                headers=dict(self.headers.items()), body=body, query=query, require_tenant=not platform
            )
        except PrincipalAuthError as exc:
            self._send_json(exc.status_code, {"error": exc.error_code, "message": exc.message})
            return None
        if roles and principal.auth_mode != "local_demo" and principal.roles.isdisjoint(roles):
            self._send_json(403, {"error": "ROLE_FORBIDDEN"})
            return None
        return principal

    def _backend_available(self, repo: PostgisRepository | None) -> bool:
        if repo is not None or demo_enabled():
            return True
        self._send_json(503, {"error": "DATABASE_NOT_CONFIGURED", "ready": False})
        return False

    def do_GET(self) -> None:
        try:
            self._get()
        except (psycopg.Error, RuntimeError) as exc:
            self.log_error("PostGIS read failed: %s", type(exc).__name__)
            self._send_json(503, {"error": "DATABASE_UNAVAILABLE"})

    def _get(self) -> None:
        parsed = urlparse(self.path)
        pg_repo = get_postgis_repository()
        backend_name = "postgis" if pg_repo is not None else ("demo_fixtures" if demo_enabled() else "unconfigured")

        if parsed.path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "healthy",
                    "service": "real-estate-gis-api",
                    "storage_backend": backend_name,
                    "default_isolation_mode": "DEPLOYMENT_STAMP",
                    "selectable_isolation_modes": ["DEPLOYMENT_STAMP", "SHARED_RLS"],
                },
            )
            return

        if not self._backend_available(pg_repo):
            return

        if parsed.path == "/readyz":
            if pg_repo is not None:
                try:
                    readiness = pg_repo.check_readiness()
                except (psycopg.Error, RuntimeError) as exc:
                    self.log_error("PostGIS readiness check failed: %s", type(exc).__name__)
                    self._send_json(503, {"ready": False, "backend": "postgis", "error": "DATABASE_NOT_READY"})
                    return
                status_code = 200 if readiness.get("ready") else 503
                self._send_json(status_code, readiness)
            else:
                self._send_json(
                    200,
                    {
                        "ready": True,
                        "backend": "demo_fixtures",
                        "default_isolation_mode": "DEPLOYMENT_STAMP",
                    },
                )
            return

        if parsed.path in ("/cp/v1/tenants", "/control-plane/v1/tenants"):
            if self._principal(roles={"PLATFORM_ADMIN"}, platform=True) is None:
                return
            tenants = (
                pg_repo.list_tenants()
                if pg_repo is not None
                else DEMO_FIXTURES_REPO.list_tenants()
            )
            self._send_checked_json(
                "listTenants",
                200,
                {
                    "default_isolation_mode": "DEPLOYMENT_STAMP",
                    "selectable_isolation_modes": ["DEPLOYMENT_STAMP", "SHARED_RLS"],
                    "tenants": tenants,
                },
            )
            return

        if parsed.path == "/v1/audit-logs":
            qs = parse_qs(parsed.query)
            principal = self._principal(
                query={key: values[0] for key, values in qs.items()},
                roles={"COMPLIANCE_AUDITOR", "PRIVACY_OFFICER"},
                platform=demo_enabled(),
            )
            if principal is None:
                return
            if pg_repo is not None:
                logs = pg_repo.get_audit_logs(principal.tenant_id)
                self._send_checked_json("listTenantAudit", 200, logs)
            else:
                self._send_checked_json(
                    "listTenantAudit",
                    200,
                    {
                        "reviews": [r for r in DEMO_FIXTURES_REPO.reviews if not principal.tenant_id or r["tenant_id"] == principal.tenant_id],
                        "pii_audit_logs": [r for r in DEMO_FIXTURES_REPO.pii_audit_logs if not principal.tenant_id or r["tenant_id"] == principal.tenant_id],
                    },
                )
            return

        parts = parsed.path.strip("/").split("/")
        if parts[:2] == ["v1", "runs"] and (len(parts) == 3 or (len(parts) == 4 and parts[3] == "evidence")):
            principal = self._principal()
            if principal is None:
                return
            run = pg_repo.get_analysis_run(principal.tenant_id, parts[2]) if pg_repo else DEMO_FIXTURES_REPO.get_run(parts[2])
            if not run or run["tenant_id"] != principal.tenant_id or (
                pg_repo and not pg_repo.run_is_entitled(principal.tenant_id, run, "query")
            ):
                self._send_json(404, {"error": "RUN_NOT_FOUND"})
                return
            if len(parts) == 3:
                self._send_checked_json("getRun", 200, run)
            else:
                self._send_checked_json("getRunEvidence", 200, {
                    "run_id": parts[2], "release_id": run.get("release_id"),
                    "evidence": run.get("evidence", run.get("cells", [])),
                })
            return

        if parts[:2] == ["v1", "tiles"] and len(parts) == 6 and parts[5].endswith(".mvt"):
            principal = self._principal()
            if principal is None:
                return
            if pg_repo is None:
                self._send_json(501, {"error": "TILES_REQUIRE_POSTGIS"})
                return
            query = parse_qs(parsed.query)
            try:
                release, region = query["release_id"][0], query["region_code"][0]
                tile = pg_repo.vector_tile(
                    principal.tenant_id, release, region, parts[2], int(parts[3]), int(parts[4]), int(parts[5][:-4]),
                )
            except (KeyError, ValueError):
                self._send_json(400, {"error": "INVALID_TILE_PARAMETERS"})
                return
            except PermissionError:
                self._send_json(403, {"error": "TILE_NOT_ENTITLED"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.mapbox-vector-tile")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", str(len(tile)))
            self.end_headers()
            self.wfile.write(tile)
            return

        self._send_json(404, {"error": "NOT_FOUND", "path": parsed.path})

    def do_POST(self) -> None:
        try:
            self._post()
        except (psycopg.Error, RuntimeError) as exc:
            self.log_error("PostGIS write failed: %s", type(exc).__name__)
            self._send_json(503, {"error": "DATABASE_UNAVAILABLE"})

    def _post(self) -> None:
        parsed = urlparse(self.path)
        pg_repo = get_postgis_repository()
        if not self._backend_available(pg_repo):
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                raise ValueError("Negative body length")
            if length > 1024 * 1024:
                self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                return
            body = json.loads(self.rfile.read(length) if length else b"{}")
            if not isinstance(body, dict):
                raise ValueError("Expected a JSON object")
        except (ValueError, UnicodeError):
            self._send_json(400, {"error": "INVALID_JSON_PAYLOAD"})
            return

        if parsed.path in ("/cp/v1/tenants", "/control-plane/v1/tenants"):
            if self._principal(roles={"PLATFORM_ADMIN"}, platform=True) is None:
                return
            mode = body.get("isolation_mode", "DEPLOYMENT_STAMP")
            if mode not in ("DEPLOYMENT_STAMP", "SHARED_RLS"):
                self._send_json(400, {"error": "INVALID_ISOLATION_MODE"})
                return
            new_id, display_name = body.get("tenant_id"), body.get("display_name")
            if not isinstance(new_id, str) or not _schema_nonblank(new_id) or not isinstance(display_name, str) or not _schema_nonblank(display_name):
                self._send_json(400, {"error": "TENANT_ID_AND_DISPLAY_NAME_REQUIRED"})
                return
            new_id = new_id.strip()
            fabric_mirror_enabled = body.get("fabric_mirror_enabled", pg_repo is None)
            if type(fabric_mirror_enabled) is not bool:
                self._send_json(400, {"error": "INVALID_FABRIC_PREFERENCE"})
                return

            if pg_repo is not None:
                try:
                    record = pg_repo.provision_tenant(
                        tenant_id=new_id, display_name=display_name, isolation_mode=mode,
                        fabric_mirror_enabled=fabric_mirror_enabled,
                    )
                except (RuntimeError, psycopg.Error) as exc:
                    self.log_error("Tenant registration failed: %s", type(exc).__name__)
                    self._send_json(503, {"error": "TENANT_REGISTRATION_UNAVAILABLE"})
                    return
            else:
                try:
                    allowed_regions = list(body.get("allowed_regions") or ["13101", "13102"])
                except TypeError:
                    self._send_json(400, {"error": "INVALID_DEMO_ALLOWED_REGIONS"})
                    return
                record = DEMO_FIXTURES_REPO.provision_tenant(
                    tenant_id=new_id,
                    display_name=display_name,
                    isolation_mode=mode,
                    region=str(body.get("region") or "japaneast"),
                    allowed_regions=allowed_regions,
                    fabric_mirror_enabled=fabric_mirror_enabled,
                )
            self._send_checked_json("registerTenant", 201, record)
            return

        # Authenticate principal and enforce fail-closed tenant binding on /v1/* endpoints
        if parsed.path.startswith("/v1/"):
            principal = self._principal(body=body)
            if principal is None:
                return

            tenant_id = principal.tenant_id

            if parsed.path in ("/v1/valuations", "/v1/valuations/runs"):
                created_by = principal.actor_id
                as_of = body.get("as_of", "2026-10-01")
                known_at = body.get("known_at", "2026-10-01")
                zone_category = body.get("zone_category", "residential")
                land_type = body.get("land_type", "vacant_land")
                release_id = body.get("release_id", "rel-2026-q4")
                try:
                    if any(not isinstance(day, str) or date.fromisoformat(day).isoformat() != day for day in (as_of, known_at)):
                        raise ValueError("Invalid date")
                    radius, area = body.get("radius_m", 600), body.get("area_m2", 150)
                    if not all(type(value) in (int, float) and math.isfinite(value) and value > 0 for value in (radius, area)):
                        raise ValueError("Invalid area or radius")
                    radius_m, area_m2 = float(radius), float(area)
                    if (
                        zone_category not in ("residential", "commercial", "industrial")
                        or land_type not in ("vacant_land", "land_with_building")
                        or not isinstance(release_id, str) or not _schema_nonblank(release_id)
                    ):
                        raise ValueError("Invalid category or release")
                except (ValueError, OverflowError):
                    self._send_json(400, {"error": "INVALID_VALUATION_PARAMETERS"})
                    return

                try:
                    if pg_repo is not None:
                        subject = body.get("subject_site_id")
                        if not isinstance(subject, str) or not _schema_nonblank(subject):
                            self._send_json(400, {"error": "SUBJECT_SITE_REQUIRED"})
                            return
                        res = pg_repo.run_valuation(
                            tenant_id=tenant_id, as_of=as_of, known_at=known_at, radius_m=radius_m,
                            area_m2=area_m2, zone_category=zone_category, land_type=land_type, release_id=release_id,
                            created_by=created_by, actor_role=principal.role, subject_site_id=subject,
                            idempotency_key=self.headers.get("Idempotency-Key"),
                        )
                    else:
                        res = evaluate_valuation_case(
                            tenant_id=tenant_id, as_of=as_of, known_at=known_at, radius_m=radius_m,
                            area_m2=area_m2, zone_category=zone_category, land_type=land_type, release_id=release_id,
                            created_by=created_by,
                        )
                except OverflowError:
                    self._send_json(400, {"error": "INVALID_VALUATION_PARAMETERS"})
                    return
                except LookupError:
                    self._send_json(404, {"error": "SUBJECT_SITE_NOT_FOUND_OR_NOT_ENTITLED"})
                    return
                except ValueError as exc:
                    if str(exc) == "IDEMPOTENCY_PAYLOAD_MISMATCH":
                        self._send_json(409, {"error": "IDEMPOTENCY_PAYLOAD_MISMATCH"})
                    else:
                        self.log_error("Valuation failed: %s", type(exc).__name__)
                        self._send_json(503, {"error": "DATABASE_UNAVAILABLE"})
                    return
                if pg_repo is None:
                    DEMO_FIXTURES_REPO.save_run(res)
                self._send_checked_json("createValuationRun", 200, res)
                return

            if parsed.path in ("/v1/catchments", "/v1/catchments/runs"):
                cutoff = body.get("cutoff_minutes", 10)
                bridge_open = body.get("bridge_open", True)
                geometry_mode = str(body.get("geometry_mode", "network"))
                interpolation_mode = str(body.get("interpolation_mode", "centroid"))
                if interpolation_mode == "areal":
                    interpolation_mode = "areal_polygon"
                if type(cutoff) is not int or not 1 <= cutoff <= 120:
                    self._send_json(400, {"error": "INVALID_CATCHMENT_CUTOFF"})
                    return
                modes = {"network", "euclidean"} if pg_repo is not None else {"network", "euclidean", "geodesic"}
                if (type(bridge_open) is not bool or geometry_mode not in modes
                        or interpolation_mode not in {"centroid", "areal_polygon"}):
                    self._send_json(400, {"error": "INVALID_CATCHMENT_PARAMETERS"})
                    return
                created_by = principal.actor_id

                if pg_repo is not None:
                    site_a, site_b, release = (body.get(key) for key in ("site_a_id", "site_b_id", "release_id"))
                    road_release = body.get("road_release_id")
                    if not (isinstance(site_a, str) and site_a and isinstance(site_b, str) and site_b):
                        self._send_json(400, {"error": "CATCHMENT_SITES_REQUIRED"})
                        return
                    if any(value is not None and (not isinstance(value, str) or not value) for value in (release, road_release)):
                        self._send_json(400, {"error": "INVALID_CATCHMENT_RELEASE_ID"})
                        return
                    try:
                        res = pg_repo.run_catchment(
                            tenant_id=tenant_id, cutoff_minutes=cutoff, bridge_open=bridge_open,
                            geometry_mode=geometry_mode, created_by=created_by, actor_role=principal.role,
                            site_a_id=site_a, site_b_id=site_b, release_id=release,
                            road_release_id=road_release,
                            interpolation_mode=interpolation_mode, idempotency_key=self.headers.get("Idempotency-Key"),
                        )
                    except LookupError as exc:
                        code = str(exc)
                        if code not in {
                            "CATCHMENT_RELEASE_NOT_SPECIFIED_OR_PUBLISHED", "STORE_SITE_NOT_FOUND_OR_NOT_ENTITLED",
                            "MESH_RELEASE_HAS_NO_ENTITLED_CELLS", "ROAD_RELEASE_HAS_NO_ENTITLED_EDGES",
                            "ANALYSIS_RUN_NOT_ENTITLED",
                        }:
                            code = "STORE_SITE_NOT_FOUND_OR_NOT_ENTITLED"
                        self._send_json(404, {"error": code})
                        return
                    except ValueError as exc:
                        code = str(exc)
                        if code == "IDEMPOTENCY_PAYLOAD_MISMATCH":
                            self._send_json(409, {"error": code})
                        else:
                            if code not in {
                                "INVALID_CATCHMENT_PARAMETERS", "CATCHMENT_SITES_MUST_SHARE_REGION",
                                "INVALID_STORE_GEOMETRY", "INVALID_ROAD_GEOMETRY", "INCONSISTENT_ROAD_TOPOLOGY",
                                "STORE_NOT_REACHABLE_FROM_ROAD_NETWORK", "UNSUPPORTED_GEOMETRY_MODE",
                                "INVALID_CATCHMENT_POPULATION",
                            }:
                                code = "INVALID_CATCHMENT_PARAMETERS"
                            self._send_json(400, {"error": code})
                        return
                else:
                    try:
                        store_a = tuple(body.get("store_a", [3, 3]))
                        store_b = tuple(body.get("store_b", [1, 5]))
                        coordinates = [(int(store[0]), int(store[1])) for store in (store_a, store_b)]
                        if any(
                            not (0 <= row < len(DEFAULT_POPULATIONS) and 0 <= col < len(DEFAULT_POPULATIONS[0]))
                            for row, col in coordinates
                        ):
                            raise ValueError("INVALID_CATCHMENT_PARAMETERS")
                        res = compute_catchment_grid(
                            cutoff_minutes=cutoff,
                            store_a=coordinates[0],
                            store_b=coordinates[1],
                            bridge_open=bridge_open,
                            geometry_mode=geometry_mode,
                            interpolation_mode=interpolation_mode,
                        )
                    except (ValueError, TypeError, IndexError, OverflowError):
                        self._send_json(400, {"error": "INVALID_CATCHMENT_PARAMETERS"})
                        return
                    res["tenant_id"] = tenant_id
                    res["created_by"] = created_by
                    res["status"] = "completed"
                    res["run_id"] = (
                        f"cat-{cutoff}m-{'bridge' if bridge_open else 'nobridge'}-{geometry_mode}"
                    )
                    DEMO_FIXTURES_REPO.save_run(res)
                self._send_checked_json("createCatchmentRun", 200, res)
                return

            parts = parsed.path.strip("/").split("/")
            run_action = parts[3] if len(parts) == 4 and parts[:2] == ["v1", "runs"] else None
            if run_action == "exports":
                if pg_repo is None:
                    self._send_json(501, {"error": "EXPORT_REQUIRES_POSTGIS"})
                    return
                if body.get("format", "report") != "report":
                    self._send_json(400, {"error": "UNSUPPORTED_EXPORT_FORMAT"})
                    return
                run = pg_repo.get_analysis_run(tenant_id, parts[2])
                if run is None:
                    self._send_json(404, {"error": "RUN_NOT_FOUND"})
                    return
                if run["status"] != "approved" or not pg_repo.run_is_entitled(tenant_id, run, "export"):
                    self._send_json(403, {"error": "EXPORT_NOT_ENTITLED_OR_UNAPPROVED"})
                    return
                self._send_checked_json("exportRun", 200, {"format": "report", "run": run})
                return

            if run_action == "reviews":
                if principal.auth_mode != "local_demo" and "LICENSED_APPRAISER" not in principal.roles:
                    self._send_json(403, {"error": "REVIEW_ROLE_FORBIDDEN"})
                    return
                run_id = parts[2]
                decision = body.get("decision", "approved")
                if decision not in ("approved", "rejected"):
                    self._send_json(400, {"error": "INVALID_REVIEW_DECISION"})
                    return
                comment = body.get("comment", "空間証跡および除外理由の妥当性を確認し承認")
                if not isinstance(comment, str):
                    self._send_json(400, {"error": "INVALID_REVIEW_COMMENT"})
                    return
                reviewer_id = (
                    principal.actor_id
                    if principal.auth_mode in ("verified_jwt", "jwt")
                    else str(body.get("reviewer_id") or principal.actor_id or "appraiser-sato")
                )

                if pg_repo is not None:
                    try:
                        review_entry = pg_repo.submit_review(
                            tenant_id=tenant_id,
                            run_id=run_id,
                            reviewer_id=reviewer_id,
                            decision=decision,
                            comment=comment,
                            actor_role="LICENSED_APPRAISER",
                        )
                    except LookupError:
                        self._send_json(
                            404,
                            {"error": "RUN_NOT_FOUND", "message": f"Run {run_id} was not found."},
                        )
                        return
                    except PermissionError as exc:
                        err_code = str(exc)
                        if err_code == "REVIEW_ROLE_FORBIDDEN":
                            self._send_json(403, {"error": err_code})
                            return
                        if err_code not in {
                            "SOD_SELF_APPROVAL_FORBIDDEN", "RUN_ALREADY_REVIEWED", "UNFROZEN_RELEASE_REVIEW_FORBIDDEN",
                        }:
                            self.log_error("Review failed: %s", type(exc).__name__)
                            self._send_json(503, {"error": "DATABASE_UNAVAILABLE"})
                            return
                        self._send_json(
                            409,
                            {
                                "error": err_code,
                                "message": "職務分掌（SoD）違反または二重承認禁止により拒否されました。",
                            },
                        )
                        return
                    self._send_checked_json("reviewRun", 200, review_entry)
                    return

                # Server-side lookup of persisted run in DemoFixturesRepository (GIS-02)
                run_obj = DEMO_FIXTURES_REPO.get_run(run_id)
                if run_obj is None:
                    self._send_json(
                        404,
                        {
                            "error": "RUN_NOT_FOUND",
                            "message": f"Run '{run_id}' does not exist on the server.",
                        },
                    )
                    return

                if run_obj.get("tenant_id") and run_obj["tenant_id"] != tenant_id:
                    self._send_json(
                        403,
                        {
                            "error": "CROSS_TENANT_RUN_FORBIDDEN",
                            "message": "Cannot review a run belonging to another tenant.",
                        },
                    )
                    return

                # Server-persisted created_by is authoritative (client body cannot spoof it)
                server_created_by = str(run_obj.get("created_by") or "analyst-tanaka")
                if server_created_by == reviewer_id:
                    self._send_json(
                        409,
                        {
                            "error": "SOD_SELF_APPROVAL_FORBIDDEN",
                            "message": "職務分掌（SoD）違反: 起案者と同一の鑑定士は承認できません（Theorem 4）。",
                        },
                    )
                    return

                if run_obj.get("status") in ("approved", "rejected"):
                    self._send_json(
                        409,
                        {
                            "error": "RUN_ALREADY_REVIEWED",
                            "message": "承認・却下済みの実行レコードは変更できません（Immutability Theorem 4）。",
                        },
                    )
                    return

                review_entry = {
                    "review_id": f"rev-{len(DEMO_FIXTURES_REPO.reviews) + 1:03d}",
                    "tenant_id": tenant_id,
                    "run_id": run_id,
                    "created_by": server_created_by,
                    "reviewer_id": reviewer_id,
                    "decision": decision,
                    "comment": comment,
                    "audit_backend": "demo_memory",
                    "ledger_receipt_id": None,
                    "reviewed_at": datetime.now(UTC).isoformat(),
                }
                DEMO_FIXTURES_REPO.reviews.append(review_entry)
                run_obj["status"] = decision
                self._send_checked_json("reviewRun", 200, review_entry)
                return

            if parsed.path == "/v1/pii/decrypt":
                access_reason = body.get("access_reason")
                reason = access_reason.strip() if isinstance(access_reason, str) else ""
                pii_role = next((role for role in ("PRIVACY_OFFICER", "LICENSED_APPRAISER") if role in principal.roles), None)
                if pii_role is None or len(reason) < 5:
                    self._send_json(
                        403,
                        {
                            "error": "PII_DECRYPT_FORBIDDEN",
                            "message": "PII復号には LICENSED_APPRAISER または PRIVACY_OFFICER ロールと5文字以上の監査理由が必要です。",
                        },
                    )
                    return

                parcel_id = body.get("parcel_pseudo_id", "parcel-p-001" if pg_repo is None else None)
                if not isinstance(parcel_id, str) or not _schema_nonblank(parcel_id):
                    self._send_json(400, {"error": "PARCEL_ID_REQUIRED"})
                    return
                try:
                    if pg_repo is not None:
                        decrypted = pg_repo.decrypt_pii(
                            tenant_id=tenant_id,
                            parcel_pseudo_id=parcel_id,
                            actor_id=principal.actor_id,
                            actor_role=pii_role,
                            access_reason=reason,
                        )
                    else:
                        decrypted = DEMO_FIXTURES_REPO.decrypt_parcel_pii(
                            tenant_id=tenant_id,
                            parcel_pseudo_id=parcel_id,
                            actor_id=principal.actor_id,
                            actor_role=pii_role,
                            access_reason=reason,
                        )
                except PiiErasurePendingError:
                    self._send_json(409, {"error": "PII_ERASURE_PENDING"})
                    return
                except PiiShreddedError as exc:
                    self._send_json(
                        410,
                        {
                            "error": "PII_CRYPTO_SHREDDED",
                            "message": str(exc),
                        },
                    )
                    return
                except KeyError:
                    self._send_json(404, {"error": "PARCEL_NOT_FOUND"})
                    return
                except PermissionError:
                    self._send_json(403, {"error": "PII_DECRYPT_FORBIDDEN"})
                    return
                except (KeyStoreUnavailable, OSError, InvalidTag, ValueError, psycopg.Error) as exc:
                    detail = str(exc) if isinstance(exc, KeyStoreUnavailable) else type(exc).__name__
                    self.log_error("PII decryption unavailable: %s", detail)
                    self._send_json(503, {"error": "PII_UNAVAILABLE"})
                    return

                self._send_checked_json("decryptPii", 200, decrypted)
                return

            if parsed.path == "/v1/pii/shred":
                has_explicit_role = ("actor_role" in body) or any(
                    k.lower() == "x-actor-role" for k in self.headers.keys()
                )
                effective_role = (
                    ("PRIVACY_OFFICER" if "PRIVACY_OFFICER" in principal.roles else principal.role)
                    if (principal.auth_mode in ("verified_jwt", "jwt") or has_explicit_role)
                    else "PRIVACY_OFFICER"
                )
                if effective_role != "PRIVACY_OFFICER":
                    self._send_json(
                        403,
                        {
                            "error": "PII_SHRED_FORBIDDEN",
                            "message": "Crypto-shredding には PRIVACY_OFFICER ロールが必要です。",
                        },
                    )
                    return

                parcel_id = body.get("parcel_pseudo_id", "parcel-p-001" if pg_repo is None else None)
                shred_reason = body.get("reason", "GDPR/APPI 削除請求に基づく暗号学的消去" if pg_repo is None else None)
                if not isinstance(parcel_id, str) or not _schema_nonblank(parcel_id) or not isinstance(shred_reason, str) or len(shred_reason.strip()) < 5:
                    self._send_json(400, {"error": "PARCEL_ID_AND_ERASURE_REASON_REQUIRED"})
                    return
                try:
                    if pg_repo is not None:
                        shred_res = pg_repo.shred_pii(
                            tenant_id=tenant_id,
                            parcel_pseudo_id=parcel_id,
                            actor_id=principal.actor_id,
                            actor_role=effective_role,
                            reason=shred_reason,
                        )
                    else:
                        shred_res = DEMO_FIXTURES_REPO.shred_parcel_pii(
                            tenant_id=tenant_id,
                            parcel_pseudo_id=parcel_id,
                            actor_id=principal.actor_id,
                            actor_role=effective_role,
                            reason=shred_reason,
                        )
                except KeyError:
                    self._send_json(404, {"error": "PARCEL_NOT_FOUND"})
                    return
                except PiiShreddedError:
                    self._send_json(410, {"error": "PII_CRYPTO_SHREDDED"})
                    return
                except PermissionError:
                    self._send_json(403, {"error": "PII_SHRED_FORBIDDEN"})
                    return
                except (KeyStoreUnavailable, OSError, ValueError, psycopg.Error) as exc:
                    detail = str(exc) if isinstance(exc, KeyStoreUnavailable) else type(exc).__name__
                    self.log_error("PII erasure unavailable: %s", detail)
                    self._send_json(503, {"error": "PII_UNAVAILABLE"})
                    return

                self._send_checked_json("shredPii", 200, shred_res)
                return

            if parsed.path == "/v1/ai/nl-filter":
                query_text = body.get("query_text", "")
                if not isinstance(query_text, str):
                    self._send_json(400, {"error": "INVALID_NL_QUERY_TEXT"})
                    return
                self._send_checked_json("parseNaturalLanguageFilter", 200, translate_nl_to_dsl(query_text))
                return

        self._send_json(404, {"error": "NOT_FOUND", "path": parsed.path})


def create_api_server(host: str = "127.0.0.1", port: int = 8080) -> HTTPServer:
    get_postgis_repository()
    response_validators()
    return ThreadingHTTPServer((host, port), GisApiHandler)


def run_server(port: int | None = None) -> None:
    try:
        repository = get_postgis_repository()
    except ValueError as exc:
        raise SystemExit(f"Invalid PostGIS configuration: {exc}") from None
    if not demo_enabled() and repository is None:
        raise SystemExit("Set DATABASE_URL for PostGIS or explicitly enable demo mode")
    try:
        validate_production_auth()
    except ValueError as exc:
        raise SystemExit(f"Production authentication is not configured: {exc}") from exc
    if repository is not None:
        try:
            repository.check_readiness()
        except (psycopg.Error, RuntimeError) as exc:
            raise SystemExit(f"PostGIS startup check failed: {type(exc).__name__}") from exc
    resolved_port = (
        port
        if port is not None
        else int(os.environ.get("PORT", sys.argv[1] if len(sys.argv) > 1 else 8080))
    )
    bind_host = os.environ.get("GIS_BIND_HOST", "127.0.0.1")
    if not 0 <= resolved_port <= 65535 or (resolved_port == 0 and not demo_enabled()):
        raise SystemExit("PORT must be between 1 and 65535 (port 0 is allowed only in demo mode)")
    server = create_api_server(bind_host, resolved_port)
    print(f"GIS API Server listening on http://{bind_host}:{resolved_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    run_server()

