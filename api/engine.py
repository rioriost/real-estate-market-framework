#!/usr/bin/env python3
"""
Deterministic GIS Valuation, Catchment, Tenant Isolation, PII Vault, and AI Guardrail Engine.

Also implements the exact 3-way differential testing seed trace (`run_seed_trace`)
matching `formal/GisSpec/OracleMain.lean`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.demo.fixtures_repo import DEMO_FIXTURES_REPO
from api.domain.valuation import (
    evaluate_valuation_records,
    translate_nl_to_dsl,
)
from routing.isochrone_engine import compute_catchment_grid

__all__ = [
    "DEMO_FIXTURES_REPO",
    "compute_catchment_grid",
    "evaluate_valuation_case",
    "evaluate_valuation_records",
    "lean_compatible_median",
    "next_rand",
    "run_seed_trace",
    "translate_nl_to_dsl",
]

# =============================================================================
# 1. Exact Lean 4 Differential Oracle Implementation (`run_seed_trace`)
# =============================================================================

def next_rand(state: int) -> int:
    return (state * 1103515245 + 12345) % 2147483648


def lean_compatible_median(xs: list[int]) -> int:
    if not xs:
        return 0
    if len(xs) % 2 == 1:
        return xs[len(xs) // 2]
    a = xs[len(xs) // 2 - 1]
    b = xs[len(xs) // 2]
    return (a + b) // 2


def run_seed_trace(seed: int) -> dict[str, Any]:
    """
    Reproduces the exact state & theorem verification trace of `formal/GisSpec/OracleMain.lean`
    for 3-way differential testing (Lean 4 vs Python Engine vs SQL Model).
    """
    as_of_days = 274
    known_at_days = 274
    subject_area_m2 = 150
    subject_zone = 1
    radius_m = 600
    min_comps = 3
    req_tenant = 1

    s1 = next_rand(seed)
    s2 = next_rand(s1)
    s3 = next_rand(s2)
    s4 = next_rand(s3)
    s5 = next_rand(s4)
    s6 = next_rand(s5)

    sales = [
        {
            "sale_id": "A",
            "tenant_id": 1,
            "zone": 1,
            "distance_m": 150 + (s1 % 400),
            "tx_start_days": 200,
            "tx_end_days": 240,
            "published_days": 250,
            "adjusted_unit_price": 180000 + (s1 % 30000),
            "verified_and_entitled": True,
        },
        {
            "sale_id": "B",
            "tenant_id": 1,
            "zone": 1,
            "distance_m": 200 + (s2 % 380),
            "tx_start_days": 210,
            "tx_end_days": 260,
            "published_days": 265,
            "adjusted_unit_price": 195000 + (s2 % 30000),
            "verified_and_entitled": True,
        },
        {
            "sale_id": "C",
            "tenant_id": 1,
            "zone": 1,
            "distance_m": 250 + (s3 % 450),
            "tx_start_days": 220,
            "tx_end_days": 270,
            "published_days": 272,
            "adjusted_unit_price": 210000 + (s3 % 35000),
            "verified_and_entitled": True,
        },
        {
            "sale_id": "D",
            "tenant_id": 1,
            "zone": 1 if (s4 % 3 == 0) else 2,
            "distance_m": 300 + (s4 % 350),
            "tx_start_days": 215,
            "tx_end_days": 265,
            "published_days": 270,
            "adjusted_unit_price": 240000 + (s4 % 25000),
            "verified_and_entitled": True,
        },
        {
            "sale_id": "E",
            "tenant_id": 1,
            "zone": 1,
            "distance_m": 320 + (s5 % 250),
            "tx_start_days": 230,
            "tx_end_days": 270,
            "published_days": 270 + (s5 % 20),
            "adjusted_unit_price": 205000 + (s5 % 20000),
            "verified_and_entitled": True,
        },
        {
            "sale_id": "F",
            "tenant_id": 2 if (s6 % 4 == 0) else 1,
            "zone": 1,
            "distance_m": 180 + (s6 % 500),
            "tx_start_days": 260,
            "tx_end_days": 260 + (s6 % 30),
            "published_days": 273,
            "adjusted_unit_price": 199500,
            "verified_and_entitled": (s6 % 5 != 0),
        },
    ]

    eligible = [
        s
        for s in sales
        if s["tenant_id"] == req_tenant
        and s["zone"] == subject_zone
        and s["distance_m"] <= radius_m
        and s["tx_end_days"] <= as_of_days
        and s["published_days"] <= known_at_days
        and not (s["tx_start_days"] <= as_of_days < s["tx_end_days"])
        and s["verified_and_entitled"]
        and s["adjusted_unit_price"] > 0
    ]

    if len(eligible) < min_comps:
        val_status = "insufficient_evidence"
        ref_price_yen = 0
    else:
        val_status = "completed"
        prices = sorted(s["adjusted_unit_price"] for s in eligible)
        med = lean_compatible_median(prices)
        ref_price_yen = med * subject_area_m2

    m1 = next_rand(seed + 97)
    m2 = next_rand(m1)
    m3 = next_rand(m2)
    m4 = next_rand(m3)
    m5 = next_rand(m4)
    m6 = next_rand(m5)

    meshes = [
        {"mesh_id": "M1", "pop": 50 + (m1 % 120), "reach_a": (m1 % 2 == 0), "reach_b": (m1 % 3 != 0), "confidential": False},
        {"mesh_id": "M2", "pop": 60 + (m2 % 140), "reach_a": (m2 % 3 == 0), "reach_b": True, "confidential": False},
        {"mesh_id": "M3", "pop": 70 + (m3 % 110), "reach_a": True, "reach_b": (m3 % 2 == 0), "confidential": False},
        {"mesh_id": "M4", "pop": 80 + (m4 % 90), "reach_a": False, "reach_b": (m4 % 2 == 1), "confidential": False},
        {"mesh_id": "M5", "pop": 40 + (m5 % 100), "reach_a": (m5 % 2 == 1), "reach_b": (m5 % 2 == 1), "confidential": False},
        {"mesh_id": "M6", "pop": 15 + (m6 % 30), "reach_a": True, "reach_b": True, "confidential": (m6 % 4 == 0)},
    ]

    pop_a = sum(0 if m["confidential"] else (m["pop"] if m["reach_a"] else 0) for m in meshes)
    pop_b = sum(0 if m["confidential"] else (m["pop"] if m["reach_b"] else 0) for m in meshes)
    pop_ov = sum(0 if m["confidential"] else (m["pop"] if (m["reach_a"] and m["reach_b"]) else 0) for m in meshes)
    pop_un = sum(0 if m["confidential"] else (m["pop"] if (m["reach_a"] or m["reach_b"]) else 0) for m in meshes)
    pop_add_b = sum(0 if m["confidential"] else (m["pop"] if ((not m["reach_a"]) and m["reach_b"]) else 0) for m in meshes)

    release_frozen = (seed % 7) != 0
    creator_id = 101
    reviewer_id = 101 if (seed % 5) == 0 else 202
    review_allowed = release_frozen and (creator_id != reviewer_id)

    entitled_max_zoom = 18
    requested_zoom = 14 + (seed % 7)
    tile_allowed = (req_tenant == 1) and (requested_zoom <= entitled_max_zoom)

    invariants_all_hold = (
        (pop_un + pop_ov == pop_a + pop_b)
        and (pop_a + pop_add_b == pop_un)
        and (pop_add_b <= pop_b)
    )

    return {
        "seed": seed,
        "adopted_sale_ids": [s["sale_id"] for s in eligible],
        "valuation_status": val_status,
        "reference_price_yen": ref_price_yen,
        "pop_a": pop_a,
        "pop_b": pop_b,
        "pop_overlap": pop_ov,
        "pop_union": pop_un,
        "pop_added_b": pop_add_b,
        "review_allowed": review_allowed,
        "tile_allowed": tile_allowed,
        "invariants_all_hold": invariants_all_hold,
    }


# =============================================================================
# 2. Domain Valuation Engine (Bitemporal + Evidence Decomposition)
# =============================================================================

def evaluate_valuation_case(
    tenant_id: str = "tenant-mitsui-stamp",
    as_of: str = "2026-10-01",
    known_at: str = "2026-10-01",
    radius_m: float = 600.0,
    area_m2: float = 150.0,
    zone_category: str = "residential",
    land_type: str = "vacant_land",
    release_id: str = "rel-2026-q4",
    created_by: str = "analyst-tanaka",
    sales_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Evaluates the real estate valuation case with strict bi-temporal filtering
    (`tx_end_date <= as_of` and `published_at <= known_at`) and full inclusion/exclusion
    reason codes. Delegates pure domain evaluation to `api.domain.valuation`.
    """
    records = (
        sales_records
        if sales_records is not None
        else DEMO_FIXTURES_REPO.get_comparable_sales_for_tenant(tenant_id)
    )
    return evaluate_valuation_records(
        sales_records=records,
        tenant_id=tenant_id,
        as_of=as_of,
        known_at=known_at,
        radius_m=radius_m,
        area_m2=area_m2,
        zone_category=zone_category,
        land_type=land_type,
        release_id=release_id,
        created_by=created_by,
    )



def main() -> None:
    parser = argparse.ArgumentParser(description="Deterministic GIS Engine & Differential Oracle")
    parser.add_argument("--seed", type=int, help="Run single seed trace matching Lean 4 oracle")
    parser.add_argument("--batch", nargs=2, type=int, metavar=("START_SEED", "COUNT"), help="Run batch seed traces")
    args = parser.parse_args()

    if args.seed is not None:
        print(json.dumps(run_seed_trace(args.seed)))
    elif args.batch is not None:
        start_seed, count = args.batch
        results = [run_seed_trace(start_seed + i) for i in range(count)]
        print(json.dumps(results))
    else:
        val = evaluate_valuation_case()
        cat = compute_catchment_grid(cutoff_minutes=10)
        print(json.dumps({"valuation": val, "catchment_10m": cat}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
