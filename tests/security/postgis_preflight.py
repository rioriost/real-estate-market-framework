"""Verify the database and logins used by local PostGIS tests and benchmarks."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from secrets import randbits
from typing import Any

from tests.security.postgis_fixture import ADMIN_ENV, fixture_receipt, fixture_scripts, read_fixture_receipt

APPLICATION_ROLE = "gis_app_role"
ROLE_CONNECTIONS = (
    ("application", "GIS_TEST_DATABASE_URL", APPLICATION_ROLE),
    ("platform", "GIS_TEST_PLATFORM_DATABASE_URL", "gis_platform_admin_role"),
    ("ledger", "GIS_TEST_LEDGER_DATABASE_URL", "gis_ledger_worker_role"),
)
REQUIRED_DB_ENV = (ADMIN_ENV, *(env for _, env, _ in ROLE_CONNECTIONS))

ROLE_PROBE = """
    SELECT EXISTS (
               SELECT FROM pg_locks
                WHERE locktype = 'advisory' AND granted AND pid = %s AND database = d.oid
                  AND classid = %s::oid AND objid = %s::oid AND objsubid = 2
           ),
           r.oid, current_user = session_user,
           r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolreplication
           OR pg_has_role(r.oid, d.datdba, 'MEMBER')
           OR EXISTS (
               SELECT FROM pg_namespace n
               LEFT JOIN pg_class c ON c.relnamespace = n.oid
                WHERE n.nspname IN ('gis_core', 'owner_pii', 'gis_audit', 'gis_test_fixture')
                  AND (pg_has_role(r.oid, n.nspowner, 'MEMBER') OR pg_has_role(r.oid, c.relowner, 'MEMBER'))
           ),
           ARRAY(SELECT target.rolname::text FROM pg_roles target
                  WHERE target.rolname = ANY(%s) AND pg_has_role(r.oid, target.oid, 'MEMBER'))
      FROM pg_database d CROSS JOIN pg_roles r
     WHERE d.datname = current_database() AND r.rolname = current_user
"""


def verify_postgis_environment() -> dict[str, Any]:
    if os.environ.get("GIS_TEST_ISOLATED") != "1" or not all(os.environ.get(name) for name in REQUIRED_DB_ENV):
        return {"status": "BLOCKED", "error": f"Disposable DSNs and GIS_TEST_ISOLATED=1 required: {', '.join(REQUIRED_DB_ENV)}"}
    return _verify_postgis(
        os.environ[ADMIN_ENV], [(label, os.environ[env], role) for label, env, role in ROLE_CONNECTIONS],
    )


def verify_benchmark_fixture(application_dsn: str) -> dict[str, Any]:
    admin_dsn = os.environ.get(ADMIN_ENV)
    if os.environ.get("GIS_TEST_ISOLATED") != "1" or not admin_dsn:
        return {"status": "BLOCKED", "error": f"A disposable database requires GIS_TEST_ISOLATED=1 and {ADMIN_ENV}"}
    return _verify_postgis(admin_dsn, [("application", application_dsn, APPLICATION_ROLE)])


def _verify_postgis(admin_dsn: str, role_connections: list[tuple[str, str, str]]) -> dict[str, Any]:
    try:
        import psycopg
    except ImportError:
        return {"status": "BLOCKED", "error": "psycopg is required for the PostGIS preflight"}

    evidence: dict[str, Any] = {"same_database_verified": False, "fixture_inputs_verified": False}
    label = "admin"

    @contextmanager
    def connect(dsn: str) -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.read_only = True
            conn.execute("SET LOCAL statement_timeout = '5s'; SET LOCAL search_path = pg_catalog, pg_temp")
            yield conn

    try:
        with connect(admin_dsn) as admin:
            row = admin.execute(
                """
                SELECT current_setting('server_version_num')::integer,
                       (SELECT extversion FROM pg_extension WHERE extname = 'postgis'),
                       pg_backend_pid(), oid, current_user = session_user
                  FROM pg_roles WHERE rolname = current_user
                """,
            ).fetchone()
            if row is None:
                return {"status": "FAIL", **evidence, "error": "Could not identify the admin login"}
            server_version, postgis_version, pid, admin_oid, direct_login = row
            evidence.update(postgresql_version_num=server_version, postgis_extension_version=postgis_version)
            if server_version // 10000 != 17 or not postgis_version:
                return {"status": "FAIL", **evidence, "error": "Expected PostgreSQL 17 with PostGIS installed"}
            if not direct_login:
                return {"status": "FAIL", **evidence, "error": "Admin DSN must authenticate directly as the migration login"}

            # Advisory locks are visible to other connections but are scoped to this database.
            keys = (randbits(31), randbits(31))
            if admin.execute("SELECT pg_try_advisory_xact_lock(%s, %s)", keys).fetchone() != (True,):
                return {"status": "BLOCKED", **evidence, "error": "Could not acquire the database identity probe lock"}
            role_names = [role for _, _, role in ROLE_CONNECTIONS]
            verified = ["admin"]
            for label, dsn, expected_role in role_connections:
                with connect(dsn) as conn:
                    probe = conn.execute(ROLE_PROBE, (pid, *keys, role_names)).fetchone()
                if probe is None or not probe[0]:
                    return {"status": "FAIL", **evidence, "error": f"The {label} DSN did not resolve to the admin database"}
                _, login_oid, direct, elevated, memberships = probe
                if not direct or elevated or login_oid == admin_oid or memberships != [expected_role]:
                    return {"status": "FAIL", **evidence, "error": f"The {label} DSN must use a separate non-owner {expected_role} login"}
                verified.append(label)
            evidence.update(same_database_verified=True, roles_verified=verified)

            label = "admin"
            applied = read_fixture_receipt(admin)
            if applied is None:
                return {"status": "BLOCKED", **evidence, "error": "No applied fixture receipt; prepare a fresh database with tests.security.postgis_fixture"}
            try:
                expected = fixture_receipt(fixture_scripts())
            except (OSError, ValueError) as exc:
                return {"status": "BLOCKED", **evidence, "error": f"Could not read the expected fixture inputs: {exc}"}
            if applied != expected:
                return {"status": "FAIL", **evidence, "error": "Applied fixture inputs do not match this checkout; prepare a fresh database"}
    except psycopg.OperationalError:
        return {"status": "BLOCKED", **evidence, "error": f"Could not connect to or probe the {label} database login"}
    except psycopg.Error as exc:
        return {"status": "FAIL", **evidence, "error": f"The {label} database probe failed ({exc.sqlstate or type(exc).__name__})"}

    return {
        **evidence, "status": "PASS", "fixture_inputs_verified": True,
        "applied_inputs": [{"path": path, "sha256": digest} for _, path, digest in applied],
    }
