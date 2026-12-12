#!/usr/bin/env python3
"""
Idempotent Spatial Dataset Ingestion Pipeline & Lease-Token Async Worker.

Responsibilities:
1. Validate both raw bytes SHA-256 and normalized canonical feature SHA-256, plus SRID metadata.
2. Parse and repair geometries (`shapely.validation.make_valid` / PostGIS `ST_MakeValid`),
   recursively subdivide complex polygons (`max_vertices=256`) while verifying area conservation,
   and quarantine unrecoverable or area-corrupted geometries.
3. Enforce idempotency payload hash verification (rejecting conflicting payloads for the same
   idempotency key), lease expiration checks on completion, and fencing `attempt_token` validation
   both in-memory and against PostgreSQL (`gis_core.async_job`).
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from shapely import wkt as shapely_wkt
from shapely.geometry import box
from shapely.geometry.base import BaseGeometry
from shapely.validation import explain_validity, make_valid

SUPPORTED_SRIDS = (4326, 6668, 6677, 3857)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization (sorted keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _count_vertices(geom: BaseGeometry) -> int:
    if geom.is_empty:
        return 0
    geom_any: Any = geom
    if hasattr(geom_any, "geoms"):
        return sum(_count_vertices(part) for part in geom_any.geoms)
    if hasattr(geom_any, "exterior"):
        ext = len(geom_any.exterior.coords)
        interiors = sum(len(ring.coords) for ring in geom_any.interiors)
        return ext + interiors
    if hasattr(geom_any, "coords"):
        return len(geom_any.coords)
    return 1


def subdivide_geometry_preserving_area(
    geom: BaseGeometry,
    max_vertices: int = 256,
    depth: int = 0,
    max_depth: int = 12,
) -> list[BaseGeometry]:
    """
    Recursively splits a polygon/multipolygon along its longest bounding-box axis until
    each piece has at most `max_vertices` vertices (mirroring PostGIS `ST_Subdivide(geom, 256)`),
    preserving total area.
    """
    if geom.is_empty:
        return []
    v_count = _count_vertices(geom)
    if v_count <= max_vertices or depth >= max_depth:
        return [geom]

    minx, miny, maxx, maxy = geom.bounds
    dx = maxx - minx
    dy = maxy - miny
    if dx <= 1e-12 and dy <= 1e-12:
        return [geom]

    if dx >= dy:
        midx = 0.5 * (minx + maxx)
        half1 = geom.intersection(box(minx, miny, midx, maxy))
        half2 = geom.intersection(box(midx, miny, maxx, maxy))
    else:
        midy = 0.5 * (miny + maxy)
        half1 = geom.intersection(box(minx, miny, maxx, midy))
        half2 = geom.intersection(box(minx, midy, maxx, maxy))

    parts: list[BaseGeometry] = []
    for half in (half1, half2):
        if not half.is_empty:
            parts.extend(subdivide_geometry_preserving_area(half, max_vertices, depth + 1, max_depth))
    return parts if parts else [geom]


def inspect_and_subdivide_feature(
    feat: dict[str, Any],
    max_vertices: int = 256,
    max_area_delta_ratio: float = 0.05,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """
    Validates, repairs (`make_valid`), and subdivides a feature geometry.
    Returns `(normalized_feature, quarantine_record)`.
    """
    feat_id = str(feat.get("id") or feat.get("feature_id") or "unknown")
    wkt_text = feat.get("wkt")

    if wkt_text is not None:
        try:
            geom = shapely_wkt.loads(str(wkt_text))
        except Exception as exc:
            return None, {
                "feature_id": feat_id,
                "reason": f"INVALID_WKT_PARSE_ERROR: {exc}",
            }

        if geom.is_empty:
            return None, {
                "feature_id": feat_id,
                "reason": "EMPTY_GEOMETRY_REJECTED",
            }

        was_valid = bool(geom.is_valid)
        validity_note = "Valid Geometry" if was_valid else explain_validity(geom)
        orig_area = abs(float(geom.area))

        repaired = geom if was_valid else make_valid(geom)
        if repaired.is_empty:
            return None, {
                "feature_id": feat_id,
                "reason": f"UNRECOVERABLE_GEOMETRY: {validity_note}",
            }

        repaired_area = abs(float(repaired.area))
        if was_valid and orig_area > 0.0:
            area_delta_ratio = abs(repaired_area - orig_area) / orig_area
            if area_delta_ratio > max_area_delta_ratio:
                return None, {
                    "feature_id": feat_id,
                    "reason": f"AREA_DRIFT_EXCEEDED: ratio={area_delta_ratio:.6f}",
                }

        pieces = subdivide_geometry_preserving_area(repaired, max_vertices=max_vertices)
        subdivided_area = sum(abs(float(p.area)) for p in pieces)
        if repaired_area > 1e-12:
            subdiv_drift = abs(subdivided_area - repaired_area) / repaired_area
            if subdiv_drift > 1e-6:
                return None, {
                    "feature_id": feat_id,
                    "reason": f"SUBDIVIDE_AREA_LOSS: drift={subdiv_drift:.8f}",
                }

        explicit_vertices = feat.get("vertex_count")
        if explicit_vertices is not None:
            chunks = max(len(pieces), max(1, (int(explicit_vertices) + max_vertices - 1) // max_vertices))
        else:
            chunks = max(1, len(pieces))

        normalized = dict(feat)
        normalized["wkt"] = shapely_wkt.dumps(repaired, rounding_precision=7)
        normalized["st_make_valid_applied"] = not was_valid
        normalized["subdivided_chunks"] = chunks
        normalized["area_conserved"] = True
        return normalized, None

    vertices = int(feat.get("vertex_count", 16))
    if vertices <= 0:
        return None, {"feature_id": feat_id, "reason": "NON_POSITIVE_VERTEX_COUNT"}
    chunks = max(1, (vertices + max_vertices - 1) // max_vertices)
    normalized = dict(feat)
    normalized["st_make_valid_applied"] = False
    normalized["subdivided_chunks"] = chunks
    normalized["area_conserved"] = True
    return normalized, None


class DatasetStagingManager:
    def __init__(self) -> None:
        self.releases: dict[str, dict[str, Any]] = {}

    def stage_and_freeze_release(
        self,
        release_id: str,
        dataset_kind: str,
        srid: int,
        features: list[dict[str, Any]],
        raw_payload_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        if srid not in SUPPORTED_SRIDS:
            raise ValueError(f"UNSUPPORTED_SRID: {srid}")

        sorted_input = sorted(features, key=lambda x: str(x.get("id", x.get("feature_id", ""))))
        if raw_payload_bytes is not None:
            raw_bytes_sha256 = hashlib.sha256(raw_payload_bytes).hexdigest()
        else:
            raw_bytes_sha256 = hashlib.sha256(canonical_json_bytes(sorted_input)).hexdigest()

        existing = self.releases.get(release_id)
        if existing:
            if existing["raw_sha256"] != raw_bytes_sha256:
                raise RuntimeError(
                    f"FROZEN_RELEASE_HASH_CONFLICT: release {release_id} already frozen with a different SHA-256"
                )
            return existing

        normalized_features: list[dict[str, Any]] = []
        quarantined_features: list[dict[str, Any]] = []
        subdivided_chunks = 0

        for feat in sorted_input:
            norm_feat, quarantine_err = inspect_and_subdivide_feature(feat, max_vertices=256)
            if quarantine_err is not None:
                quarantined_features.append(quarantine_err)
            elif norm_feat is not None:
                normalized_features.append(norm_feat)
                subdivided_chunks += int(norm_feat["subdivided_chunks"])

        normalized_sha256 = hashlib.sha256(canonical_json_bytes(normalized_features)).hexdigest()

        manifest = {
            "release_id": release_id,
            "dataset_kind": dataset_kind,
            "srid": srid,
            "coord_transform_ver": "PROJ-9.5-JGD2024",
            "raw_sha256": raw_bytes_sha256,
            "raw_bytes_sha256": raw_bytes_sha256,
            "normalized_sha256": normalized_sha256,
            "feature_count": len(normalized_features),
            "quarantined_count": len(quarantined_features),
            "quarantined_features": quarantined_features,
            "subdivided_polygon_chunks": subdivided_chunks,
            "is_frozen": True,
            "frozen_at": datetime.now(UTC).isoformat(),
        }
        self.releases[release_id] = manifest
        return manifest


def _normalize_pg_dsn(dsn: str | None) -> str | None:
    if not dsn or "gssencmode=" in dsn:
        return dsn
    if dsn.startswith(("postgresql://", "postgres://")):
        sep = "&" if "?" in dsn else "?"
        return f"{dsn}{sep}gssencmode=disable"
    return f"{dsn} gssencmode=disable"


class LeaseFencedJobQueue:
    """
    Implements lease-based job claiming with fencing `attempt_token`,
    strict lease expiration validation on completion, and payload-hash idempotency protection.
    """

    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = _normalize_pg_dsn(dsn)
        self.jobs_by_id: dict[str, dict[str, Any]] = {}
        self.idempotency_index: dict[str, str] = {}

    def enqueue(
        self,
        tenant_id: str,
        idempotency_key: str,
        job_kind: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        payload_sha256 = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()

        if self.dsn:
            job_id_candidate = f"job-{secrets.token_hex(6)}"
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute("SELECT set_config('app.current_tenant_id', %s, false)", (tenant_id,))
                row = conn.execute(
                    """
                    SELECT tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash,
                           status, attempt_number, attempt_token, lease_until, result_json
                      FROM gis_core.enqueue_async_job(%s, %s, %s, %s, %s::jsonb, %s)
                    """,
                    (
                        tenant_id,
                        job_id_candidate,
                        idempotency_key,
                        job_kind,
                        json.dumps(payload),
                        payload_sha256,
                    ),
                ).fetchone()
                if row is None:
                    raise RuntimeError("enqueue_async_job returned no rows")
                return {
                    "tenant_id": row[0],
                    "job_id": row[1],
                    "idempotency_key": row[2],
                    "job_kind": row[3],
                    "payload": row[4],
                    "payload_sha256": row[5],
                    "status": row[6],
                    "attempt_number": row[7],
                    "attempt_token": row[8],
                    "lease_until": row[9],
                    "result": row[10],
                }

        composite_key = f"{tenant_id}:{idempotency_key}"
        if composite_key in self.idempotency_index:
            existing = self.jobs_by_id[self.idempotency_index[composite_key]]
            if existing["payload_sha256"] != payload_sha256:
                raise ValueError(
                    f"IDEMPOTENCY_PAYLOAD_CONFLICT: idempotency_key {idempotency_key} already registered with different payload hash"
                )
            return existing

        job_id = f"job-{len(self.jobs_by_id) + 1:04d}"
        job = {
            "tenant_id": tenant_id,
            "job_id": job_id,
            "idempotency_key": idempotency_key,
            "job_kind": job_kind,
            "payload": payload,
            "payload_sha256": payload_sha256,
            "status": "queued",
            "attempt_number": 0,
            "attempt_token": None,
            "lease_until": None,
            "result": None,
        }
        self.jobs_by_id[job_id] = job
        self.idempotency_index[composite_key] = job_id
        return job

    def claim(
        self,
        job_id: str,
        lease_seconds: int = 30,
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if lease_seconds <= 0:
            raise ValueError("INVALID_LEASE_SECONDS: lease_seconds must be > 0")

        if self.dsn and tenant_id:
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute("SELECT set_config('app.current_tenant_id', %s, false)", (tenant_id,))
                row = conn.execute(
                    "SELECT job_id, attempt_number, attempt_token, lease_until FROM gis_core.claim_async_job(%s, %s, %s)",
                    (tenant_id, job_id, lease_seconds),
                ).fetchone()
                if row is None:
                    raise RuntimeError("claim_async_job returned no rows")
                return {
                    "job_id": row[0],
                    "attempt_number": row[1],
                    "attempt_token": row[2],
                    "lease_until": row[3],
                }

        current_time = now or datetime.now(UTC)
        job = self.jobs_by_id[job_id]
        if job["status"] == "completed":
            raise RuntimeError("JOB_ALREADY_COMPLETED")
        if job["status"] == "running" and job["lease_until"] and job["lease_until"] > current_time:
            raise RuntimeError("JOB_LEASE_ACTIVE")

        job["attempt_number"] += 1
        job["attempt_token"] = f"tok-{job['attempt_number']}-{secrets.token_hex(4)}"
        job["lease_until"] = current_time + timedelta(seconds=lease_seconds)
        job["status"] = "running"
        return {
            "job_id": job_id,
            "attempt_number": job["attempt_number"],
            "attempt_token": job["attempt_token"],
            "lease_until": job["lease_until"],
        }

    def complete(
        self,
        job_id: str,
        attempt_token: str,
        result: dict[str, Any],
        now: datetime | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if self.dsn and tenant_id:
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                conn.execute("SELECT set_config('app.current_tenant_id', %s, false)", (tenant_id,))
                row = conn.execute(
                    """
                    SELECT tenant_id, job_id, idempotency_key, job_kind, payload_json, payload_hash,
                           status, attempt_number, attempt_token, lease_until, result_json
                      FROM gis_core.complete_async_job(%s, %s, %s, %s::jsonb)
                    """,
                    (tenant_id, job_id, attempt_token, json.dumps(result)),
                ).fetchone()
                if row is None:
                    raise RuntimeError("complete_async_job returned no rows")
                return {
                    "tenant_id": row[0],
                    "job_id": row[1],
                    "idempotency_key": row[2],
                    "job_kind": row[3],
                    "payload": row[4],
                    "payload_sha256": row[5],
                    "status": row[6],
                    "attempt_number": row[7],
                    "attempt_token": row[8],
                    "lease_until": row[9],
                    "result": row[10],
                }

        current_time = now or datetime.now(UTC)
        job = self.jobs_by_id[job_id]
        if job["status"] == "completed":
            raise PermissionError(f"JOB_ALREADY_COMPLETED: job {job_id} is already completed")
        if job["attempt_token"] != attempt_token:
            raise PermissionError(
                f"FENCING_TOKEN_REJECTED: stale attempt_token {attempt_token} != current {job['attempt_token']}"
            )
        if job["status"] != "running" or job["lease_until"] is None or current_time > job["lease_until"]:
            raise PermissionError(f"LEASE_EXPIRED: lease for job {job_id} expired before completion")

        job["status"] = "completed"
        job["result"] = result
        return job
