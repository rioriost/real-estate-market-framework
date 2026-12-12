#!/usr/bin/env python3
"""
Pure Domain Catchment Logic (GIS-04, GIS-12).

Wraps `routing.isochrone_engine.compute_catchment_grid` with tenant provenance,
release metadata, and confidential cell propagation.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from routing.isochrone_engine import compute_catchment_grid


def compute_catchment_result(
    tenant_id: str,
    isolation_mode: str,
    cutoff_minutes: int = 10,
    store_a: tuple[int, int] = (3, 3),
    store_b: tuple[int, int] = (1, 5),
    bridge_open: bool = True,
    geometry_mode: str = "network",
    release_id: str = "estat-2025-r2",
    created_by: str = "analyst-tanaka",
    populations: list[list[int]] | None = None,
    confidential_cells: Iterable[tuple[int, int] | str] | None = None,
    interpolation_mode: str = "centroid",
) -> dict[str, Any]:
    grid_res = compute_catchment_grid(
        cutoff_minutes=cutoff_minutes,
        store_a=store_a,
        store_b=store_b,
        bridge_open=bridge_open,
        geometry_mode=geometry_mode,
        populations=populations,
        confidential_cells=confidential_cells,
        interpolation_mode=interpolation_mode,
    )
    input_hash = hashlib.sha256(
        json.dumps(
            {
                "tenant_id": tenant_id,
                "cutoff_minutes": cutoff_minutes,
                "store_a": list(store_a),
                "store_b": list(store_b),
                "bridge_open": bridge_open,
                "geometry_mode": geometry_mode,
                "interpolation_mode": interpolation_mode,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]
    run_id = f"run-cat-{input_hash[:10]}"

    return {
        "run_id": run_id,
        "run_kind": "catchment",
        "tenant_id": tenant_id,
        "isolation_mode": isolation_mode,
        "status": "completed",
        "release_id": release_id,
        "rule_version": "catchment-valhalla-2026.1",
        "input_hash": input_hash,
        "created_by": created_by,
        **grid_res,
    }
