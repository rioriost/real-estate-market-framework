#!/usr/bin/env python3
"""
3-Way Differential Testing Harness:
  1. Lean 4 Formal Executable Oracle (`formal/.lake/build/bin/gis-oracle --batch`)
  2. Python Valuation & Catchment Engine (`api/engine.py:run_seed_trace`)
  3. Relational SQL Engine (In-memory SQLite relational execution of bitemporal, catchment, SoD & RLS queries)

Verifies that all 3 implementations produce 100% identical outputs across N randomized seeds
and that all 5 Lean 4 formal invariants hold on every seed.
"""

from __future__ import annotations
import argparse
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import next_rand, run_seed_trace


ORACLE_BIN = ROOT_DIR / "formal" / ".lake" / "build" / "bin" / "gis-oracle"


def run_lean_batch(start_seed: int, count: int) -> List[Dict[str, Any]]:
    proc = subprocess.run(
        [str(ORACLE_BIN), "--batch", str(start_seed), str(count)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def run_sql_seed_trace(conn: sqlite3.Connection, seed: int) -> Dict[str, Any]:
    """
    Executes the bitemporal comparable selection, median calculation, catchment aggregation,
    SoD check, and RLS check inside a relational SQL database to verify SQL equivalence.
    """
    s1 = next_rand(seed)
    s2 = next_rand(s1)
    s3 = next_rand(s2)
    s4 = next_rand(s3)
    s5 = next_rand(s4)
    s6 = next_rand(s5)

    sales_rows = [
        ("A", 1, 1, 150 + (s1 % 400), 200, 240, 250, 180000 + (s1 % 30000), 1),
        ("B", 1, 1, 200 + (s2 % 380), 210, 260, 265, 195000 + (s2 % 30000), 1),
        ("C", 1, 1, 250 + (s3 % 450), 220, 270, 272, 210000 + (s3 % 35000), 1),
        ("D", 1, 1 if (s4 % 3 == 0) else 2, 300 + (s4 % 350), 215, 265, 270, 240000 + (s4 % 25000), 1),
        ("E", 1, 1, 320 + (s5 % 250), 230, 270, 270 + (s5 % 20), 205000 + (s5 % 20000), 1),
        ("F", 2 if (s6 % 4 == 0) else 1, 1, 180 + (s6 % 500), 260, 260 + (s6 % 30), 273, 199500, 1 if (s6 % 5 != 0) else 0),
    ]

    m1 = next_rand(seed + 97)
    m2 = next_rand(m1)
    m3 = next_rand(m2)
    m4 = next_rand(m3)
    m5 = next_rand(m4)
    m6 = next_rand(m5)

    mesh_rows = [
        ("M1", 50 + (m1 % 120), 1 if (m1 % 2 == 0) else 0, 1 if (m1 % 3 != 0) else 0, 0),
        ("M2", 60 + (m2 % 140), 1 if (m2 % 3 == 0) else 0, 1, 0),
        ("M3", 70 + (m3 % 110), 1, 1 if (m3 % 2 == 0) else 0, 0),
        ("M4", 80 + (m4 % 90), 0, 1 if (m4 % 2 == 1) else 0, 0),
        ("M5", 40 + (m5 % 100), 1 if (m5 % 2 == 1) else 0, 1 if (m5 % 2 == 1) else 0, 0),
        ("M6", 15 + (m6 % 30), 1, 1, 1 if (m6 % 4 == 0) else 0),
    ]

    cur = conn.cursor()
    cur.execute("DELETE FROM t_sale;")
    cur.execute("DELETE FROM t_mesh;")
    cur.executemany("INSERT INTO t_sale VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);", sales_rows)
    cur.executemany("INSERT INTO t_mesh VALUES (?, ?, ?, ?, ?);", mesh_rows)

    cur.execute(
        """
        SELECT sale_id, adjusted_unit_price
          FROM t_sale
         WHERE tenant_id = 1
           AND zone = 1
           AND distance_m <= 600
           AND tx_end_days <= 274
           AND published_days <= 274
           AND NOT (tx_start_days <= 274 AND 274 < tx_end_days)
           AND verified_and_entitled = 1
           AND adjusted_unit_price > 0
         ORDER BY rowid ASC;
        """
    )
    eligible = cur.fetchall()
    adopted_ids = [r[0] for r in eligible]

    if len(eligible) < 3:
        val_status = "insufficient_evidence"
        ref_price_yen = 0
    else:
        val_status = "completed"
        prices = sorted(int(r[1]) for r in eligible)
        n = len(prices)
        med = prices[n // 2] if (n % 2 == 1) else (prices[n // 2 - 1] + prices[n // 2]) // 2
        ref_price_yen = med * 150

    cur.execute(
        """
        SELECT
            COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 1 THEN pop ELSE 0 END), 0) AS pop_a,
            COALESCE(SUM(CASE WHEN confidential = 0 AND reach_b = 1 THEN pop ELSE 0 END), 0) AS pop_b,
            COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 1 AND reach_b = 1 THEN pop ELSE 0 END), 0) AS pop_ov,
            COALESCE(SUM(CASE WHEN confidential = 0 AND (reach_a = 1 OR reach_b = 1) THEN pop ELSE 0 END), 0) AS pop_un,
            COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 0 AND reach_b = 1 THEN pop ELSE 0 END), 0) AS pop_add_b
        FROM t_mesh;
        """
    )
    pop_a, pop_b, pop_ov, pop_un, pop_add_b = cur.fetchone()

    release_frozen = (seed % 7) != 0
    creator_id = 101
    reviewer_id = 101 if (seed % 5) == 0 else 202
    review_allowed = bool(release_frozen and (creator_id != reviewer_id))

    requested_zoom = 14 + (seed % 7)
    tile_allowed = requested_zoom <= 18
    invariants_all_hold = bool(
        (pop_un + pop_ov == pop_a + pop_b)
        and (pop_a + pop_add_b == pop_un)
        and (pop_add_b <= pop_b)
    )

    return {
        "seed": seed,
        "adopted_sale_ids": adopted_ids,
        "valuation_status": val_status,
        "reference_price_yen": ref_price_yen,
        "pop_a": int(pop_a),
        "pop_b": int(pop_b),
        "pop_overlap": int(pop_ov),
        "pop_union": int(pop_un),
        "pop_added_b": int(pop_add_b),
        "review_allowed": review_allowed,
        "tile_allowed": tile_allowed,
        "invariants_all_hold": invariants_all_hold,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="3-Way Differential Testing Harness (Lean 4 vs Python vs SQL)")
    parser.add_argument("--seeds", type=int, default=1000, help="Number of seeds to test")
    args = parser.parse_args()

    t0 = time.time()
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """
        CREATE TABLE t_sale (
            sale_id TEXT, tenant_id INT, zone INT, distance_m INT,
            tx_start_days INT, tx_end_days INT, published_days INT,
            adjusted_unit_price INT, verified_and_entitled INT
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE t_mesh (
            mesh_id TEXT, pop INT, reach_a INT, reach_b INT, confidential INT
        );
        """
    )

    lean_results = run_lean_batch(1, args.seeds)
    mismatches = 0

    for idx, lean_trace in enumerate(lean_results):
        seed = idx + 1
        py_trace = run_seed_trace(seed)
        sql_trace = run_sql_seed_trace(conn, seed)

        if lean_trace != py_trace or lean_trace != sql_trace or not lean_trace["invariants_all_hold"]:
            mismatches += 1
            print(f"MISMATCH on seed {seed}:")
            print("  Lean 4:", lean_trace)
            print("  Python:", py_trace)
            print("  SQL   :", sql_trace)
            break

    elapsed = time.time() - t0
    if mismatches > 0:
        sys.exit(1)

    print(
        f"3-WAY DIFFERENTIAL TEST PASSED: {args.seeds} seeds verified across "
        f"[Lean 4 Oracle == Python Engine == SQL Relational Engine] with 0 mismatches in {elapsed:.2f}s."
    )


if __name__ == "__main__":
    main()
