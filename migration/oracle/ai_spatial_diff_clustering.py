#!/usr/bin/env python3
"""
AI-Assisted Oracle Spatial vs PostGIS Discrepancy Root-Cause Clustering.

When migrating from Oracle Spatial (`SDO_GEOMETRY`) to PostGIS (`geography` / `geometry`),
minor numerical discrepancies can occur due to:
1. `SRID_DATUM_SHIFT`: Legacy JGD2000 (SRID 4612) vs JGD2011 / WGS84 (SRID 6668 / 4326)
2. `RING_SELF_INTERSECTION`: Unclosed or figure-8 polygon rings repaired by `ST_MakeValid`
3. `GEODETIC_TOLERANCE`: Oracle `SDO_TOLERANCE=0.05` vs PostGIS spheroid calculation

This module clusters discrepancies into deterministic root-cause categories while keeping
pass/fail acceptance gates strictly mathematical.
"""

from __future__ import annotations

import json
from typing import Any


def classify_spatial_discrepancies(diffs: list[dict[str, Any]]) -> dict[str, Any]:
    clusters: dict[str, list[str]] = {
        "WITHIN_TOLERANCE_PASS": [],
        "SRID_DATUM_SHIFT_JGD2000": [],
        "RING_SELF_INTERSECTION_MAKEVALID": [],
        "GEODETIC_ELLIPSOID_TOLERANCE": [],
    }

    for item in diffs:
        cid = item["case_id"]
        dist_diff = abs(float(item.get("distance_diff_m", 0.0)))
        area_diff = abs(float(item.get("area_ratio_diff", 0.0)))
        price_diff = abs(int(item.get("price_diff_yen", 0)))

        if dist_diff <= 0.01 and area_diff <= 1e-6 and price_diff == 0:
            clusters["WITHIN_TOLERANCE_PASS"].append(cid)
        elif item.get("legacy_srid") == 4612:
            clusters["SRID_DATUM_SHIFT_JGD2000"].append(cid)
        elif item.get("had_invalid_ring", False):
            clusters["RING_SELF_INTERSECTION_MAKEVALID"].append(cid)
        else:
            clusters["GEODETIC_ELLIPSOID_TOLERANCE"].append(cid)

    return {
        "total_cases": len(diffs),
        "passed_count": len(clusters["WITHIN_TOLERANCE_PASS"]),
        "clusters": clusters,
    }


if __name__ == "__main__":
    sample_diffs = [
        {"case_id": "CASE-001", "distance_diff_m": 0.002, "area_ratio_diff": 1e-7, "price_diff_yen": 0, "legacy_srid": 6668},
        {"case_id": "CASE-002", "distance_diff_m": 0.004, "area_ratio_diff": 2e-7, "price_diff_yen": 0, "legacy_srid": 6668},
        {"case_id": "CASE-003", "distance_diff_m": 1.420, "area_ratio_diff": 0.002, "price_diff_yen": 0, "legacy_srid": 4612},
        {"case_id": "CASE-004", "distance_diff_m": 0.001, "area_ratio_diff": 0.015, "price_diff_yen": 0, "legacy_srid": 6668, "had_invalid_ring": True},
    ]
    res = classify_spatial_discrepancies(sample_diffs)
    if res["total_cases"] != 4 or res["passed_count"] != 2:
        raise RuntimeError(f"Self-test failed: {res}")
    print(json.dumps(res, indent=2, ensure_ascii=False))
