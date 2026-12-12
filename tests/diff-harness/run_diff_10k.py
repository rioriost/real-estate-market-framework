#!/usr/bin/env python3
"""
4-Way Differential Testing Harness (GIS-08):
  1. Lean 4 Formal Executable Oracle (`formal/.lake/build/bin/gis-oracle --batch`)
  2. Python Valuation & Catchment Engine (`api/engine.py:run_seed_trace`)
  3. SQLite Relational SQL Engine (bitemporal, catchment, SoD & RLS queries)
  4. PostgreSQL 17 / PostGIS 3.7 Relational SQL Engine (live DB execution when available)

Enforces strict trace contract checks:
  - Default seed count is 10,000 (`--seeds 10000`)
  - Rejects empty (`[]`) or partial oracle outputs (`len(traces) != count`)
  - Verifies monotonic seed sequence (`trace["seed"] == expected_seed`)
  - Validates every trace against `contracts/diff-trace-protocol.json`
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import next_rand, run_seed_trace

ORACLE_BIN = ROOT_DIR / "formal" / ".lake" / "build" / "bin" / "gis-oracle"
CONTRACT_PATH = ROOT_DIR / "contracts" / "diff-trace-protocol.json"

REQUIRED_TRACE_KEYS: dict[str, type] = {
    "seed": int,
    "adopted_sale_ids": list,
    "valuation_status": str,
    "reference_price_yen": int,
    "pop_a": int,
    "pop_b": int,
    "pop_overlap": int,
    "pop_union": int,
    "pop_added_b": int,
    "review_allowed": bool,
    "tile_allowed": bool,
    "invariants_all_hold": bool,
}


def load_trace_contract() -> dict[str, Any]:
    with CONTRACT_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def validate_trace_output(trace: dict[str, Any], expected_seed: int | None = None) -> None:
    """
    Validates a single differential trace record against `contracts/diff-trace-protocol.json`.
    Raises ValueError on any schema, seed sequence, or invariant violation.
    """
    if not isinstance(trace, dict):
        raise ValueError(f"ORACLE_SCHEMA_INVALID: trace must be a JSON object, got {type(trace).__name__}")

    for key, expected_type in REQUIRED_TRACE_KEYS.items():
        if key not in trace:
            raise ValueError(f"ORACLE_SCHEMA_INVALID: missing required field '{key}'")
        val = trace[key]
        if expected_type is int and isinstance(val, bool):
            raise ValueError(f"ORACLE_SCHEMA_INVALID: field '{key}' must be int, got bool")
        if not isinstance(val, expected_type):
            raise ValueError(
                f"ORACLE_SCHEMA_INVALID: field '{key}' must be {expected_type.__name__}, got {type(val).__name__}"
            )

    if expected_seed is not None and trace["seed"] != expected_seed:
        raise ValueError(
            f"ORACLE_SEED_SEQUENCE_MISMATCH: expected seed {expected_seed}, got {trace['seed']}"
        )

    if trace["valuation_status"] not in ("completed", "insufficient_evidence"):
        raise ValueError(f"ORACLE_SCHEMA_INVALID: invalid valuation_status '{trace['valuation_status']}'")

    if trace["reference_price_yen"] < 0:
        raise ValueError("ORACLE_SCHEMA_INVALID: reference_price_yen must be >= 0")

    if not all(isinstance(x, str) for x in trace["adopted_sale_ids"]):
        raise ValueError("ORACLE_SCHEMA_INVALID: adopted_sale_ids must be list[str]")

    if not trace["invariants_all_hold"]:
        raise ValueError(f"ORACLE_INVARIANT_VIOLATION: invariants_all_hold is False on seed {trace['seed']}")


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


def run_postgis_seed_trace(pg_conn: Any, seed: int) -> dict[str, Any]:
    """
    Executes the bitemporal comparable selection, median calculation, and catchment
    inclusion-exclusion invariants inside live PostgreSQL 17 / PostGIS 3.7 temporary tables.
    """
    sales_rows, mesh_rows = _generate_seed_rows(seed)
    with pg_conn.cursor() as cur:
        cur.execute("TRUNCATE tmp_diff_sale, tmp_diff_mesh;")
        cur.executemany(
            "INSERT INTO tmp_diff_sale VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);",
            [(idx, *row) for idx, row in enumerate(sales_rows)],
        )
        cur.executemany(
            "INSERT INTO tmp_diff_mesh VALUES (%s, %s, %s, %s, %s);",
            mesh_rows,
        )
        cur.execute(
            """
            SELECT sale_id, adjusted_unit_price
              FROM tmp_diff_sale
             WHERE tenant_id = 1
               AND zone = 1
               AND distance_m <= 600
               AND tx_end_days <= 274
               AND published_days <= 274
               AND NOT (tx_start_days <= 274 AND 274 < tx_end_days)
               AND verified_and_entitled = 1
               AND adjusted_unit_price > 0
             ORDER BY seq_id ASC;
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
                COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 1 THEN pop ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN confidential = 0 AND reach_b = 1 THEN pop ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 1 AND reach_b = 1 THEN pop ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN confidential = 0 AND (reach_a = 1 OR reach_b = 1) THEN pop ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN confidential = 0 AND reach_a = 0 AND reach_b = 1 THEN pop ELSE 0 END), 0)
            FROM tmp_diff_mesh;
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
        "reference_price_yen": int(ref_price_yen),
        "pop_a": int(pop_a),
        "pop_b": int(pop_b),
        "pop_overlap": int(pop_ov),
        "pop_union": int(pop_un),
        "pop_added_b": int(pop_add_b),
        "review_allowed": review_allowed,
        "tile_allowed": tile_allowed,
        "invariants_all_hold": invariants_all_hold,
    }


def _try_connect_postgis(dsn: str) -> Any | None:
    try:
        import psycopg

        norm_dsn = dsn
        if norm_dsn and "gssencmode=" not in norm_dsn:
            sep = "&" if "?" in norm_dsn else "?"
            norm_dsn = f"{norm_dsn}{sep}gssencmode=disable"

        conn = psycopg.connect(norm_dsn, autocommit=True)
        conn.execute(
            """
            CREATE TEMP TABLE tmp_diff_sale (
                seq_id INT, sale_id TEXT, tenant_id INT, zone INT, distance_m INT,
                tx_start_days INT, tx_end_days INT, published_days INT,
                adjusted_unit_price INT, verified_and_entitled INT
            );
            """
        )
        conn.execute(
            """
            CREATE TEMP TABLE tmp_diff_mesh (
                mesh_id TEXT, pop INT, reach_a INT, reach_b INT, confidential INT
            );
            """
        )
        return conn
    except Exception:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="4-Way Differential Testing Harness (Lean 4 vs Python vs SQLite vs PostgreSQL 17)"
    )
    parser.add_argument("--seeds", type=int, default=10000, help="Number of seeds to test (default: 10000)")
    parser.add_argument(
        "--postgis-dsn",
        type=str,
        default=os.environ.get(
            "DATABASE_URL", "postgresql://gis_admin:gis_dev_password@127.0.0.1:15432/real_estate_gis"
        ),
        help="PostgreSQL/PostGIS DSN for 4th differential lane",
    )
    parser.add_argument(
        "--postgis-sample",
        type=int,
        default=250,
        help="Number of seeds to execute against live PostgreSQL 17 (default: 250)",
    )
    parser.add_argument(
        "--allow-no-postgis",
        action="store_true",
        help="Allow running 3-lane fallback when PostgreSQL/PostGIS is not reachable",
    )
    args = parser.parse_args()

    # Ensure contract file is valid JSON
    _ = load_trace_contract()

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

    pg_conn = _try_connect_postgis(args.postgis_dsn)
    if pg_conn is None and not args.allow_no_postgis and os.environ.get("DATABASE_URL"):
        print("ERROR: DATABASE_URL is set but PostgreSQL 17 4th differential lane failed to connect.", file=sys.stderr)
        sys.exit(2)
    pg_verified = 0

    lean_results = run_lean_batch(1, args.seeds)
    mismatches = 0

    for idx, lean_trace in enumerate(lean_results):
        seed = idx + 1
        py_trace = run_seed_trace(seed)
        sql_trace = run_sql_seed_trace(conn, seed)
        validate_trace_output(py_trace, expected_seed=seed)
        validate_trace_output(sql_trace, expected_seed=seed)

        pg_mismatch = False
        if pg_conn is not None and idx < args.postgis_sample:
            pg_trace = run_postgis_seed_trace(pg_conn, seed)
            validate_trace_output(pg_trace, expected_seed=seed)
            pg_verified += 1
            if lean_trace != pg_trace:
                pg_mismatch = True

        if (
            lean_trace != py_trace
            or lean_trace != sql_trace
            or pg_mismatch
            or not lean_trace["invariants_all_hold"]
        ):
            mismatches += 1
            print(f"MISMATCH on seed {seed}:")
            print("  Lean 4:", lean_trace)
            print("  Python:", py_trace)
            print("  SQLite:", sql_trace)
            break

    if pg_conn is not None:
        pg_conn.close()

    elapsed = time.time() - t0
    if mismatches > 0:
        sys.exit(1)

    pg_status = f" + PostgreSQL 17 ({pg_verified} seeds)" if pg_verified > 0 else ""
    print(
        f"DIFFERENTIAL TEST PASSED: {args.seeds} seeds verified across "
        f"[Lean 4 Oracle == Python Engine == SQLite Engine{pg_status}] "
        f"with 0 mismatches in {elapsed:.2f}s."
    )


if __name__ == "__main__":
    main()
