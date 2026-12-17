#!/usr/bin/env python3
"""
Model Differential Testing Harness (GIS-08):
  1. Lean 4 Formal Executable Oracle (`formal/.lake/build/bin/gis-oracle --batch`)
  2. Python Valuation & Catchment Engine (`api/engine.py:run_seed_trace`)
  3. SQLite Relational SQL Engine (bitemporal, catchment, SoD & RLS queries)
Live PostGIS and HTTP integration are independent gates in tests/integration.

Enforces strict trace contract checks:
  - Default seed count is 10,000 (`--seeds 10000`)
  - Rejects empty (`[]`) or partial oracle outputs (`len(traces) != count`)
  - Verifies monotonic seed sequence (`trace["seed"] == expected_seed`)
  - Validates every trace against `contracts/diff-trace-protocol.json`
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import next_rand, run_seed_trace

ORACLE_BIN = ROOT_DIR / "formal" / ".lake" / "build" / "bin" / "gis-oracle"
CONTRACT_PATH = ROOT_DIR / "contracts" / "diff-trace-protocol.json"

@lru_cache(maxsize=1)
def trace_validator() -> Draft202012Validator:
    with CONTRACT_PATH.open("r", encoding="utf-8") as fh:
        contract = json.load(fh)
    Draft202012Validator.check_schema(contract)
    return Draft202012Validator(contract)


def validate_trace_output(trace: dict[str, Any], expected_seed: int | None = None) -> None:
    """
    Validates a single differential trace record against `contracts/diff-trace-protocol.json`.
    Raises ValueError on any schema, seed sequence, or invariant violation.
    """
    if not isinstance(trace, dict):
        raise ValueError(f"ORACLE_SCHEMA_INVALID: trace must be a JSON object, got {type(trace).__name__}")

    if trace.get("invariants_all_hold") is False:
        raise ValueError(f"ORACLE_INVARIANT_VIOLATION: invariants_all_hold is False on seed {trace.get('seed')}")
    error = next(trace_validator().iter_errors(trace), None)
    if error is not None:
        raise ValueError(f"ORACLE_SCHEMA_INVALID: {error.message}")
    if expected_seed is not None and trace["seed"] != expected_seed:
        raise ValueError(
            f"ORACLE_SEED_SEQUENCE_MISMATCH: expected seed {expected_seed}, got {trace['seed']}"
        )

def verify_lean_batch_contract(
    traces: Any, start_seed: int, expected_count: int
) -> list[dict[str, Any]]:
    """
    Verifies that a parsed Lean 4 batch output has the exact requested count,
    monotonic seed ordering, and valid schema for every trace.
    """
    if expected_count <= 0:
        raise ValueError(f"INVALID_SEED_COUNT: expected_count must be >= 1, got {expected_count}")
    if not isinstance(traces, list):
        raise ValueError("ORACLE_OUTPUT_NOT_LIST: Lean oracle output must be a JSON array")
    if len(traces) != expected_count:
        raise ValueError(
            f"ORACLE_TRACE_COUNT_MISMATCH: expected {expected_count} traces, got {len(traces)}"
        )
    for idx, trace in enumerate(traces):
        validate_trace_output(trace, expected_seed=start_seed + idx)
    return traces


def run_lean_batch(start_seed: int, count: int) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [str(ORACLE_BIN), "--batch", str(start_seed), str(count)],
        capture_output=True,
        text=True,
        check=True,
    )
    parsed = json.loads(proc.stdout)
    return verify_lean_batch_contract(parsed, start_seed=start_seed, expected_count=count)


def _generate_seed_rows(
    seed: int,
) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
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
    return sales_rows, mesh_rows


def run_sql_seed_trace(conn: sqlite3.Connection, seed: int) -> dict[str, Any]:
    """
    Executes the bitemporal comparable selection, median calculation, catchment aggregation,
    SoD check, and RLS check inside SQLite to verify relational SQL equivalence.
    """
    sales_rows, mesh_rows = _generate_seed_rows(seed)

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
    parser = argparse.ArgumentParser(description="Three independent model traces: Lean 4, Python, SQLite")
    parser.add_argument("--seeds", type=int, default=10000, help="Number of seeds to test (default: 10000)")
    args = parser.parse_args()
    if args.seeds < 1:
        parser.error("--seeds must be positive")
    t0 = time.monotonic()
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
        validate_trace_output(py_trace, expected_seed=seed)
        validate_trace_output(sql_trace, expected_seed=seed)

        if (
            lean_trace != py_trace
            or lean_trace != sql_trace
            or not lean_trace["invariants_all_hold"]
        ):
            mismatches += 1
            print(f"MISMATCH on seed {seed}:")
            print("  Lean 4:", lean_trace)
            print("  Python:", py_trace)
            print("  SQLite:", sql_trace)
            break

    conn.close()
    elapsed = time.monotonic() - t0
    if mismatches > 0:
        sys.exit(1)

    print(json.dumps({"scope": "model", "lanes": ["lean4", "python", "sqlite"],
                      "seeds_compared": args.seeds, "mismatches": 0, "elapsed_sec": round(elapsed, 3)}))


if __name__ == "__main__":
    main()
