"""Prepare and record an empty, disposable PostGIS evidence fixture."""

from __future__ import annotations

import os
import sys
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from psycopg import Connection

ROOT = Path(__file__).resolve().parents[2]
ADMIN_ENV = "GIS_ADMIN_DATABASE_URL"
FIXTURE_TABLE = "gis_test_fixture.applied_inputs"
type Script = tuple[str, bytes]
type Receipt = tuple[int, str, str]

EMPTY_DATABASE = """
    WITH user_namespaces AS (
        SELECT oid, nspname FROM pg_namespace
         WHERE nspname <> 'information_schema' AND left(nspname, 3) <> 'pg_'
    ), user_objects(catalog, oid) AS (
        SELECT 'pg_namespace'::regclass, oid FROM user_namespaces
         WHERE nspname <> 'public'
           AND NOT (nspname IN ('tiger', 'tiger_data') AND EXISTS (
               SELECT FROM pg_extension WHERE extname = 'postgis_tiger_geocoder'
           ))
           AND NOT (nspname = 'topology' AND EXISTS (
               SELECT FROM pg_extension WHERE extname = 'postgis_topology'
           ))
        UNION ALL
        SELECT 'pg_class'::regclass, c.oid FROM pg_class c JOIN user_namespaces n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
        UNION ALL
        SELECT 'pg_proc'::regclass, p.oid FROM pg_proc p JOIN user_namespaces n ON n.oid = p.pronamespace
    )
    SELECT NOT EXISTS (
        SELECT FROM user_objects o
         WHERE NOT EXISTS (
            SELECT FROM pg_depend d WHERE d.classid = o.catalog AND d.objid = o.oid
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
         )
    )
"""


def fixture_scripts() -> list[Script]:
    migrations = sorted((ROOT / "db/migrations").glob("*.sql"))
    if not migrations:
        raise ValueError("No PostGIS migrations found")
    paths = [*migrations, ROOT / "db/seed/seed_synthetic_tokyo.sql", ROOT / "infra/fabric/onelake-mirroring-rls.sql"]
    return [(path.relative_to(ROOT).as_posix(), path.read_bytes()) for path in paths]


def fixture_receipt(scripts: list[Script]) -> list[Receipt]:
    return [(ordinal, name, sha256(body).hexdigest()) for ordinal, (name, body) in enumerate(scripts, start=1)]


def read_fixture_receipt(conn: Connection[tuple[Any, ...]]) -> list[Receipt] | None:
    if conn.execute("SELECT to_regclass(%s)", (FIXTURE_TABLE,)).fetchone() == (None,):
        return None
    return [
        (ordinal, path, digest)
        for ordinal, path, digest in conn.execute(
            "SELECT ordinal, path, sha256 FROM gis_test_fixture.applied_inputs ORDER BY ordinal",
        )
    ]


def _apply_fixture(conn: Connection[tuple[Any, ...]], scripts: list[Script]) -> list[Receipt]:
    import psycopg

    conn.execute("SET LOCAL search_path = public, pg_temp; SET LOCAL client_encoding = 'UTF8'; SET LOCAL lock_timeout = '5s'")
    if conn.execute(
        "SELECT current_setting('server_version_num')::integer / 10000, current_user = session_user",
    ).fetchone() != (17, True):
        raise ValueError("Fixture setup requires a direct migration login on PostgreSQL 17")
    if conn.execute("SELECT pg_try_advisory_xact_lock(hashtextextended('gis_test_fixture.setup', 0))").fetchone() != (True,):
        raise ValueError("Another test fixture setup is in progress")
    if conn.execute(EMPTY_DATABASE).fetchone() != (True,):
        raise ValueError("Fixture setup refuses an existing schema or database objects; use a fresh disposable database")

    xact = conn.execute("SELECT pg_current_xact_id()").fetchone()
    for path, body in scripts:
        try:
            conn.execute(body)
        except psycopg.Error as exc:
            raise ValueError(f"{path}: fixture SQL failed ({exc.sqlstate or type(exc).__name__})") from exc
        if conn.execute("SELECT pg_current_xact_id()").fetchone() != xact:
            raise ValueError(f"{path}: fixture SQL changed the setup transaction; discard the database")

    conn.execute(
        """
        CREATE SCHEMA gis_test_fixture;
        REVOKE ALL ON SCHEMA gis_test_fixture FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_ledger_worker_role;
        CREATE TABLE gis_test_fixture.applied_inputs (
            ordinal integer PRIMARY KEY,
            path text UNIQUE NOT NULL,
            sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$')
        );
        REVOKE ALL ON gis_test_fixture.applied_inputs FROM PUBLIC, gis_app_role, gis_platform_admin_role, gis_ledger_worker_role;
        """,
    )
    receipt = fixture_receipt(scripts)
    with conn.cursor() as cursor:
        cursor.executemany("INSERT INTO gis_test_fixture.applied_inputs VALUES (%s, %s, %s)", receipt)
    return receipt


def main() -> int:
    if os.environ.get("GIS_TEST_ISOLATED") != "1" or not (dsn := os.environ.get(ADMIN_ENV)):
        print(f"Fixture setup requires an empty disposable database, {ADMIN_ENV} and GIS_TEST_ISOLATED=1", file=sys.stderr)
        return 1
    try:
        import psycopg
    except ImportError:
        print("Fixture setup requires psycopg", file=sys.stderr)
        return 1
    try:
        scripts = fixture_scripts()
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            receipt = _apply_fixture(conn, scripts)
    except (OSError, ValueError) as exc:
        print(f"Fixture setup failed: {exc}", file=sys.stderr)
        return 1
    except psycopg.Error as exc:
        print(f"Fixture setup could not complete the database transaction ({exc.sqlstate or type(exc).__name__})", file=sys.stderr)
        return 1
    print(f"Applied and recorded {len(receipt)} fixture SQL inputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
