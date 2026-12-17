#!/usr/bin/env python3
"""
Oracle Spatial (`MDSYS.SDO_GEOMETRY`) -> Azure HorizonDB (`PostGIS`) Migration Extractor.

Performs real spatial transformation and geometry validation:
1. Real CRS transformation using `pyproj.Transformer` (e.g., Oracle SRID 6668 / JGD2011 or
   EPSG:6677 Japan Plane Rectangular CS IX -> PostGIS EPSG:4326, plus metric area evaluation in EPSG:6677).
2. True topology inspection (`geom.is_valid`, `explain_validity`) and repair (`shapely.validation.make_valid`).
3. Area-delta validation (`max_area_delta_ratio`) and quarantine routing for corrupted or empty geometries.
4. Deterministic SHA-256 dataset release manifest generation.
"""

from __future__ import annotations

import hashlib
import json
import math
from functools import partial
from typing import Any

import pyproj
from pyproj.exceptions import ProjError
from shapely import get_coordinates
from shapely import wkt as shapely_wkt
from shapely.errors import GEOSException
from shapely.ops import transform as shapely_transform
from shapely.validation import explain_validity, make_valid

ALLOWED_SOURCE_SRIDS = (6668, 6677, 4326, 4612, 3857)
METRIC_SRID_TOKYO = 6677  # JGD2011 / Japan Plane Rectangular CS IX


def _get_transformer(source_srid: int, target_srid: int) -> pyproj.Transformer:
    return pyproj.Transformer.from_crs(
        f"EPSG:{source_srid}",
        f"EPSG:{target_srid}",
        always_xy=True,
    )


def transform_and_validate_sdo_row(
    row: dict[str, Any],
    target_srid: int = 4326,
    max_area_delta_ratio: float = 0.05,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """
    Transforms a single Oracle SDO record to `target_srid` and repairs invalid topology.
    Returns `(converted_feature, quarantine_record)`.
    """
    feature_id = str(row.get("feature_id", "UNKNOWN"))
    try:
        source_srid = int(row["sdo_srid"])
    except (KeyError, ValueError, TypeError):
        return None, {"feature_id": feature_id, "quarantine_reason": "MISSING_OR_INVALID_SOURCE_SRID"}
    if source_srid not in ALLOWED_SOURCE_SRIDS:
        return None, {
            "feature_id": feature_id,
            "source_srid": source_srid,
            "quarantine_reason": f"UNSUPPORTED_SOURCE_SRID: {source_srid}",
        }

    raw_wkt = row.get("wkt")
    if not isinstance(raw_wkt, str) or not raw_wkt.strip():
        return None, {"feature_id": feature_id, "source_srid": source_srid, "quarantine_reason": "MISSING_GEOMETRY"}
    try:
        geom = shapely_wkt.loads(raw_wkt)
    except (GEOSException, ValueError) as exc:
        return None, {
            "feature_id": feature_id,
            "source_srid": source_srid,
            "quarantine_reason": f"WKT_PARSE_ERROR: {exc}",
        }

    if geom.is_empty:
        return None, {
            "feature_id": feature_id,
            "source_srid": source_srid,
            "quarantine_reason": "EMPTY_GEOMETRY",
        }
    bounds = geom.bounds
    geographic = pyproj.CRS.from_epsg(source_srid).is_geographic
    if not all(math.isfinite(coord) for xy in get_coordinates(geom, include_z=geom.has_z) for coord in xy) or (
        geographic and not (-180 <= bounds[0] <= bounds[2] <= 180 and -90 <= bounds[1] <= bounds[3] <= 90)
    ):
        return None, {"feature_id": feature_id, "source_srid": source_srid, "quarantine_reason": "COORDINATE_OUT_OF_RANGE"}

    flagged_self_intersection = bool(row.get("sdo_self_intersection", False))
    geom_is_valid = bool(geom.is_valid)
    needs_repair = flagged_self_intersection or (not geom_is_valid)
    validity_detail = "Valid Geometry" if geom_is_valid else explain_validity(geom)

    repaired_geom = make_valid(geom) if not geom_is_valid else geom
    if repaired_geom.is_empty:
        return None, {
            "feature_id": feature_id,
            "source_srid": source_srid,
            "quarantine_reason": f"MAKE_VALID_PRODUCED_EMPTY_GEOMETRY: {validity_detail}",
        }

    try:
        to_metric = _get_transformer(source_srid, METRIC_SRID_TOKYO)
        metric_before = shapely_transform(partial(to_metric.transform, errcheck=True), geom)
        area_before_m2 = abs(float(metric_before.area))
        to_target = _get_transformer(source_srid, target_srid)
        target_geom = shapely_transform(partial(to_target.transform, errcheck=True), repaired_geom)
        target_to_metric = _get_transformer(target_srid, METRIC_SRID_TOKYO)
        metric_after = shapely_transform(partial(target_to_metric.transform, errcheck=True), target_geom)
    except (ProjError, ValueError) as exc:
        return None, {"feature_id": feature_id, "source_srid": source_srid, "quarantine_reason": f"CRS_TRANSFORM_FAILED: {exc}"}
    area_after_m2 = abs(float(metric_after.area))
    if not math.isfinite(area_before_m2) or not math.isfinite(area_after_m2) or not target_geom.is_valid:
        return None, {"feature_id": feature_id, "source_srid": source_srid, "quarantine_reason": "INVALID_TRANSFORMED_GEOMETRY"}

    area_delta_ratio = 0.0
    if area_before_m2 > 1e-6:
        area_delta_ratio = abs(area_after_m2 - area_before_m2) / area_before_m2
        if geom_is_valid and area_delta_ratio > max_area_delta_ratio:
            return None, {
                "feature_id": feature_id,
                "source_srid": source_srid,
                "quarantine_reason": f"AREA_DELTA_EXCEEDED: ratio={area_delta_ratio:.6f} > {max_area_delta_ratio}",
            }

    expected_area_m2 = row.get("expected_area_m2")
    if expected_area_m2 is not None and float(expected_area_m2) > 0:
        exp_val = float(expected_area_m2)
        exp_delta = abs(area_after_m2 - exp_val) / exp_val
        if exp_delta > max_area_delta_ratio:
            return None, {
                "feature_id": feature_id,
                "source_srid": source_srid,
                "quarantine_reason": f"EXPECTED_AREA_MISMATCH: actual={area_after_m2:.2f}m2 vs expected={exp_val:.2f}m2",
            }

    return {
        "feature_id": feature_id,
        "source_srid": source_srid,
        "target_srid": target_srid,
        "st_make_valid_applied": needs_repair,
        "validity_diagnostics": validity_detail,
        "area_m2_epsg6677": round(area_after_m2, 3),
        "area_delta_ratio": round(area_delta_ratio, 8),
        ("wkt_4326" if target_srid == 4326 else "wkt"): shapely_wkt.dumps(target_geom, rounding_precision=7),
    }, None


def convert_sdo_records_to_postgis(
    sdo_rows: list[dict[str, Any]],
    target_srid: int = 4326,
    max_area_delta_ratio: float = 0.05,
) -> dict[str, Any]:
    converted: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    repaired_count = 0

    for row in sdo_rows:
        feat, q_err = transform_and_validate_sdo_row(
            row,
            target_srid=target_srid,
            max_area_delta_ratio=max_area_delta_ratio,
        )
        if q_err is not None:
            quarantined.append(q_err)
            continue
        if feat is None:
            continue
        if feat["st_make_valid_applied"]:
            repaired_count += 1
        converted.append(feat)

    digest = hashlib.sha256(
        json.dumps(converted, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "migrated_count": len(converted),
        "repaired_geometries": repaired_count,
        "quarantined_count": len(quarantined),
        "quarantined": quarantined,
        "transform_engine": f"PROJ-{pyproj.__proj_version__}",
        "manifest_sha256": digest,
        "features": converted,
    }


if __name__ == "__main__":
    sample = [
        {
            "feature_id": "ORA-SALE-A",
            "sdo_srid": 6668,
            "sdo_self_intersection": False,
            "wkt": "POINT(139.7466861 35.6800000)",
        },
        {
            "feature_id": "ORA-ZONE-1",
            "sdo_srid": 6668,
            "sdo_self_intersection": True,
            "wkt": "POLYGON((139.74 35.67, 139.76 35.69, 139.76 35.67, 139.74 35.69, 139.74 35.67))",
        },
    ]
    out = convert_sdo_records_to_postgis(sample)
    if out["migrated_count"] != 2 or out["repaired_geometries"] != 1:
        raise RuntimeError(f"Self-test failed: {out}")
    print(json.dumps(out, indent=2))
