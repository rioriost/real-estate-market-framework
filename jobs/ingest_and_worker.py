#!/usr/bin/env python3
"""
Idempotent Spatial Dataset Ingestion Pipeline & Lease-Token Async Worker.

Responsibilities:
1. Validate raw dataset SHA-256 hash and SRID transformation metadata.
2. Normalize geometries (`ST_MakeValid`) and pre-decompose large complex polygons (`ST_Subdivide(geom, 256)`).
3. Claim async valuation/catchment jobs with lease timeout and fencing `attempt_token`
   so stale workers can never overwrite newer results.
"""

from __future__ import annotations
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List


class DatasetStagingManager:
    def __init__(self) -> None:
        self.releases: Dict[str, Dict[str, Any]] = {}

    def stage_and_freeze_release(
        self,
        release_id: str,
        dataset_kind: str,
        srid: int,
        features: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if srid not in (4326, 6668, 6677, 3857):
            raise ValueError(f"UNSUPPORTED_SRID: {srid}")

        raw_bytes = repr(sorted(features, key=lambda x: str(x.get("id", "")))).encode("utf-8")
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

        existing = self.releases.get(release_id)
        if existing:
            if existing["raw_sha256"] != sha256_hex:
                raise RuntimeError(
                    f"FROZEN_RELEASE_HASH_CONFLICT: release {release_id} already frozen with a different SHA-256"
                )
            return existing

        subdivided_chunks = 0
        for feat in features:
            vertices = int(feat.get("vertex_count", 16))
            # Mirrors PostGIS ST_Subdivide(geom, 256)
            subdivided_chunks += max(1, (vertices + 255) // 256)

        manifest = {
            "release_id": release_id,
            "dataset_kind": dataset_kind,
            "srid": srid,
            "coord_transform_ver": "PROJ-9.5-JGD2024",
            "raw_sha256": sha256_hex,
            "feature_count": len(features),
            "subdivided_polygon_chunks": subdivided_chunks,
            "is_frozen": True,
            "frozen_at": datetime.now(timezone.utc).isoformat(),
        }
        self.releases[release_id] = manifest
        return manifest


class LeaseFencedJobQueue:
    """
    Implements lease-based job claiming with fencing `attempt_token`
    and idempotency key deduplication.
    """

    def __init__(self) -> None:
        self.jobs_by_id: Dict[str, Dict[str, Any]] = {}
        self.idempotency_index: Dict[str, str] = {}

    def enqueue(self, tenant_id: str, idempotency_key: str, job_kind: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        composite_key = f"{tenant_id}:{idempotency_key}"
        if composite_key in self.idempotency_index:
            return self.jobs_by_id[self.idempotency_index[composite_key]]

        job_id = f"job-{len(self.jobs_by_id) + 1:04d}"
        job = {
            "tenant_id": tenant_id,
            "job_id": job_id,
            "idempotency_key": idempotency_key,
            "job_kind": job_kind,
            "payload": payload,
            "status": "queued",
            "attempt_number": 0,
            "attempt_token": None,
            "lease_until": None,
            "result": None,
        }
        self.jobs_by_id[job_id] = job
        self.idempotency_index[composite_key] = job_id
        return job

    def claim(self, job_id: str, lease_seconds: int = 30, now: datetime | None = None) -> Dict[str, Any]:
        current_time = now or datetime.now(timezone.utc)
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
        }

    def complete(self, job_id: str, attempt_token: str, result: Dict[str, Any]) -> Dict[str, Any]:
        job = self.jobs_by_id[job_id]
        if job["attempt_token"] != attempt_token:
            raise PermissionError(
                f"FENCING_TOKEN_REJECTED: stale attempt_token {attempt_token} != current {job['attempt_token']}"
            )
        job["status"] = "completed"
        job["result"] = result
        return job
