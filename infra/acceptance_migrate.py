"""Bootstrap the private Azure acceptance database from the SQL in the API image.

Run as literal ``python3 -c`` in that image. The selected managed identity must
already be an Entra administrator and postgis/pgcrypto must be allowlisted.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from api.security.postgres_auth import connect_postgres

DATABASE = "real_estate_gis"
API_LOGIN = "gis-api-login"
APP_ROLE = "gis_app_role"
MIGRATION_ROLES = (APP_ROLE, "gis_platform_admin_role", "gis_ledger_worker_role", "gis_fabric_publisher_role")
LOCK_KEY = 0x4749535243504731
HOST_PATTERN = re.compile(r"gisrc-[0-9a-f]{7}-pg17\.postgres\.database\.azure\.com")
PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
EXTENSIONS = ("postgis", "pgcrypto")
SEED = "db/seed/seed_synthetic_tokyo.sql"
SEED_SHA256 = "5603c5b67eebdd694cb77fc326c76ad8c57cc5a13ebe243e40ea075adf5e9871"
SEED_RELATIONS = (
    "dataset_entitlement",
    "mesh_stat",
    "road_edge",
    "sale_record",
    "site_point",
    "zone_polygon",
    "zone_polygon_subdivided",
)


class AcceptanceError(Exception):
    """An error whose message is safe for job logs."""


@dataclass(frozen=True)
class Target:
    host: str
    subnet: IPv4Network
    migration_user: str
    client_id: str
    api_principal_id: str

    @classmethod
    def from_env(cls) -> Target:
        host = env("GIS_ACCEPTANCE_POSTGRES_HOST")
        require(HOST_PATTERN.fullmatch(host), "Expected the gisrc-<7 hex>-pg17 Azure PostgreSQL FQDN")
        subnet = env("GIS_ACCEPTANCE_DB_SUBNET")
        try:
            network = IPv4Network(subnet)
        except ValueError:
            raise AcceptanceError("GIS_ACCEPTANCE_DB_SUBNET must be a canonical IPv4 CIDR") from None
        require(str(network) == subnet, "GIS_ACCEPTANCE_DB_SUBNET must be a canonical IPv4 CIDR")
        require(any(network.subnet_of(private) for private in PRIVATE_NETWORKS), "The subnet must be RFC1918")
        user = env("GIS_ACCEPTANCE_MIGRATION_USER")
        require(
            len(user.encode()) <= 63 and user == user.strip() and user.isprintable()
            and not user.lower().startswith(("pg_", "azure_"))
            and user.lower() not in ("postgres", "azuresu", API_LOGIN),
            "Expected a dedicated PostgreSQL migration login",
        )
        return cls(
            host, network, user,
            env_uuid("GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID"),
            env_uuid("GIS_ACCEPTANCE_API_PRINCIPAL_ID"),
        )

    def addresses(self) -> set[IPv4Address]:
        try:
            records = socket.getaddrinfo(self.host, 5432, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
            addresses = {ip_address(record[4][0]) for record in records}
        except (OSError, ValueError):
            raise AcceptanceError("Could not resolve the acceptance PostgreSQL FQDN") from None
        require(
            addresses and all(isinstance(address, IPv4Address) and address in self.subnet for address in addresses),
            "All PostgreSQL DNS answers must be inside the configured private subnet",
        )
        return {address for address in addresses if isinstance(address, IPv4Address)}

    def connect(self, database: str) -> Connection:
        addresses = self.addresses()
        dsn = make_conninfo(
            host=self.host, port=5432, dbname=database, user=self.migration_user,
            sslmode="verify-full", sslrootcert="/etc/ssl/certs/ca-certificates.crt", target_session_attrs="read-write",
            client_encoding="UTF8", options="-c search_path=pg_catalog,pg_temp -c lock_timeout=5s -c statement_timeout=300s",
        )
        conn = connect_postgres(dsn, managed_identity_client_id=self.client_id, connect_timeout=10, autocommit=True)
        verified = False
        try:
            require(
                conn.pgconn.ssl_in_use and conn.info.hostaddr in {str(address) for address in addresses},
                "PostgreSQL TLS or connected peer did not match the validated target",
            )
            identity = conn.execute("""
                SELECT current_user::text, session_user::text, current_database(),
                       current_setting('server_version_num')::integer / 10000,
                       rolcanlogin AND rolcreatedb AND rolcreaterole AND NOT (rolsuper OR rolbypassrls)
                         AND pg_has_role(oid, 'azure_pg_admin', 'MEMBER')
                  FROM pg_roles WHERE rolname = current_user
            """).fetchone()
            require(
                identity == (self.migration_user, self.migration_user, database, 17, True),
                "Expected a direct PostgreSQL 17 Entra administrator session without SUPERUSER or BYPASSRLS",
            )
            verified = True
        finally:
            if not verified:
                conn.close()
        return conn


Connection = psycopg.Connection[tuple[Any, ...]]
SqlInput = tuple[str, bytes]
Receipt = tuple[int, str, str]


def require(condition: object, message: str) -> None:
    if not condition:
        raise AcceptanceError(message)


def env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise AcceptanceError(f"Missing {name}")
    return value


def env_uuid(name: str) -> str:
    try:
        value = UUID(env(name))
    except ValueError:
        raise AcceptanceError(f"Expected a UUID in {name}") from None
    require(value.int, f"Expected a nonzero UUID in {name}")
    return str(value)


def load_inputs(root: Path) -> list[SqlInput]:
    directory = root / "db/migrations"
    paths = sorted(directory.glob("*.sql"))
    require(
        len(paths) == 22 and all(
            re.fullmatch(rf"{ordinal:03d}_[a-z0-9_]+\.sql", path.name)
            for ordinal, path in enumerate(paths, 1)
        ),
        "Expected exactly migrations 001–022 in the API image",
    )
    inputs = [(path.relative_to(root).as_posix(), path.read_bytes()) for path in [*paths, root / SEED]]
    require(sha256(inputs[-1][1]).hexdigest() == SEED_SHA256, "The packaged seed differs from the rehearsed seed")
    return inputs


def report(event: str, **fields: object) -> None:
    print(json.dumps({"event": event, **fields}), flush=True)


def postgres_error(exc: psycopg.Error) -> str:
    return f"SQLSTATE {exc.sqlstate}" if exc.sqlstate else type(exc).__name__


def entra_tenant(control: Connection, target: Target) -> str:
    rows = control.execute("""
        SELECT role_name::text, principal_type, lower(object_id), lower(tenant_id), is_mfa, is_admin
          FROM pg_catalog.pgaadauth_list_principals(false)
               AS a(role_name, principal_type, object_id, tenant_id, is_mfa, is_admin)
         WHERE role_name::text = ANY(%s) OR lower(object_id) = %s
    """, ([target.migration_user, API_LOGIN], target.api_principal_id)).fetchall()
    admins = [row for row in rows if row[0] == target.migration_user]
    require(
        len(admins) == 1 and admins[0][1] == "service" and admins[0][4:] == (0, 1),
        "The migration login is not mapped to a single Entra administrator service principal",
    )
    _, _, job_object_id, tenant_id, _, _ = admins[0]
    try:
        require(UUID(job_object_id).int and UUID(tenant_id).int, "Invalid Entra administrator mapping")
    except (TypeError, ValueError, AttributeError):
        raise AcceptanceError("Invalid Entra administrator mapping") from None
    api = [row for row in rows if row[0] != target.migration_user or row[2] == target.api_principal_id]
    expected = (API_LOGIN, "service", target.api_principal_id, tenant_id, 0, 0)
    require(not api or api == [expected], "The existing Entra API principal mapping is not the expected mapping")
    login_exists = control.execute("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)", (API_LOGIN,)).fetchone()
    require(login_exists == (bool(api),), "The API PostgreSQL role and Entra mapping do not agree")
    return tenant_id


def api_granted(control: Connection) -> bool:
    attributes = control.execute("""
        SELECT rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication),
               NOT EXISTS (SELECT FROM pg_shdepend s WHERE s.refclassid = 'pg_authid'::regclass
                             AND s.refobjid = r.oid AND s.deptype IN ('o', 'a', 'r'))
          FROM pg_roles r WHERE r.rolname = %s
    """, (API_LOGIN,)).fetchone()
    if attributes is None:
        return False
    require(attributes == (True, True), "The API login has elevated attributes, ownership, or direct privileges")
    memberships = control.execute("""
        SELECT g.rolname::text, m.inherit_option, m.set_option, m.admin_option
          FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
         WHERE m.member = (SELECT oid FROM pg_roles WHERE rolname = %s)
    """, (API_LOGIN,)).fetchall()
    require(
        not memberships or memberships == [(APP_ROLE, True, False, False)],
        "The API login has unexpected role memberships or membership options",
    )
    return bool(memberships)


def database_oid(conn: Connection, target: Target, *, create: bool = False) -> int:
    query = "SELECT oid, pg_get_userbyid(datdba)::text, datallowconn, datistemplate FROM pg_database WHERE datname = %s"
    row = conn.execute(query, (DATABASE,)).fetchone()
    if row is None and create:
        conn.execute(sql.SQL("CREATE DATABASE real_estate_gis OWNER {} TEMPLATE template0 ENCODING 'UTF8'").format(
            sql.Identifier(target.migration_user)
        ))
        row = conn.execute(query, (DATABASE,)).fetchone()
    if row is None or row[1:] != (target.migration_user, True, False):
        raise AcceptanceError("The acceptance database is missing or has unexpected ownership or attributes")
    return row[0]


# Azure initializes public under its built-in administrator group, not pg_database_owner.
EMPTY_DATABASE = """
    SELECT NOT EXISTS (
        SELECT FROM pg_namespace
         WHERE nspname NOT IN ('public', 'pg_catalog', 'information_schema', 'pg_toast')
           AND nspname !~ '^pg_(toast_)?temp_[0-9]+$'
    ) AND NOT EXISTS (
        SELECT FROM pg_extension WHERE extname NOT IN ('plpgsql', 'postgis', 'pgcrypto')
    ) AND NOT EXISTS (
        SELECT FROM pg_depend d
         WHERE d.refclassid = 'pg_namespace'::regclass AND d.refobjid = 'public'::regnamespace
           AND NOT EXISTS (
               SELECT FROM pg_depend member
               WHERE member.classid = d.classid AND member.objid = d.objid
                 AND member.deptype = 'e' AND member.refclassid = 'pg_extension'::regclass
           )
    ) AND EXISTS (
        SELECT FROM pg_namespace n WHERE n.nspname = 'public'
           AND n.nspowner IN ('pg_database_owner'::regrole, 'azure_pg_admin'::regrole, current_user::regrole)
           AND NOT EXISTS (
               SELECT FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
                WHERE a.privilege_type = 'CREATE' AND a.grantee NOT IN (n.nspowner, current_user::regrole)
           )
    ) AND NOT EXISTS (SELECT FROM pg_default_acl)
      AND NOT EXISTS (SELECT FROM pg_largeobject_metadata)
      AND NOT EXISTS (SELECT FROM pg_publication)
      AND NOT EXISTS (SELECT FROM pg_event_trigger)
      AND NOT EXISTS (SELECT FROM pg_foreign_server)
      AND NOT EXISTS (SELECT FROM pg_foreign_data_wrapper)
      AND NOT EXISTS (SELECT subdbid FROM pg_subscription WHERE subdbid = %s)
"""


def read_receipts(conn: Connection) -> list[Receipt] | None:
    row = conn.execute("""
        SELECT c.relkind = 'r' AND NOT c.relispartition AND NOT c.relrowsecurity
               AND n.nspowner = current_user::regrole AND c.relowner = n.nspowner
               AND NOT EXISTS (
                   SELECT FROM aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
                    WHERE a.grantee <> c.relowner
               )
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'gis_acceptance' AND c.relname = 'applied_inputs'
    """).fetchone()
    if row is None:
        return None
    require(row == (True,), "Unexpected receipt table ownership, type, or privileges")
    return conn.execute("SELECT ordinal, path, sha256 FROM gis_acceptance.applied_inputs ORDER BY ordinal").fetchall()


def review_binding(conn: Connection, policy: str) -> None:
    row = conn.execute("""
        SELECT EXISTS (
            SELECT FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
            JOIN pg_proc f ON f.oid = 'gis_core.require_review_entitlement()'::regprocedure
            JOIN pg_trigger t ON t.tgfoid = f.oid AND t.tgrelid = 'gis_core.run_review'::regclass
            WHERE c.oid = 'gis_core.dataset_entitlement'::regclass
              AND p.polname = %s AND p.polcmd = 'w' AND p.polroles = ARRAY[c.relowner]
              AND pg_get_expr(p.polwithcheck, p.polrelid) = 'false'
              AND c.relowner = current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
              AND f.prosecdef AND f.proowner = c.relowner
              AND t.tgname = 'trg_run_review_scope' AND t.tgenabled = 'O'
        )
    """, (policy,)).fetchone()
    require(row == (True,), "The review policy, definer, and trigger are not bound to the migration owner")


def rls_snapshot(conn: Connection) -> dict[tuple[str, str], tuple[bool, bool, bool, bool]]:
    return {
        (schema, table): (owns, enabled, forced, active)
        for schema, table, owns, enabled, forced, active in conn.execute("""
            SELECT n.nspname::text, c.relname::text, c.relowner = current_user::regrole,
                   c.relrowsecurity, c.relforcerowsecurity, row_security_active(c.oid)
              FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname IN ('gis_core', 'owner_pii', 'gis_audit') AND c.relkind IN ('r', 'p')
        """)
    }


def verify_seed_rls(state: dict[tuple[str, str], tuple[bool, bool, bool, bool]]) -> None:
    require(
        all(state.get(("gis_core", table)) == (True, True, True, True) for table in SEED_RELATIONS),
        "Seed relations must be owner-owned with enabled, forced, and active RLS",
    )


def apply_sql(conn: Connection, item: SqlInput, xact: str) -> None:
    path, body = item
    try:
        conn.execute(body, prepare=False)
        same_xact = conn.execute("SELECT pg_current_xact_id()::text").fetchone() == (xact,)
    except psycopg.Error as exc:
        raise AcceptanceError(f"{path} failed ({postgres_error(exc)})") from None
    require(same_xact, f"{path} left the acceptance migration transaction")


def seed(conn: Connection, item: SqlInput, xact: str) -> None:
    before = rls_snapshot(conn)
    verify_seed_rls(before)
    relaxed = dict(before)
    for table in SEED_RELATIONS:
        conn.execute(sql.SQL("ALTER TABLE {} NO FORCE ROW LEVEL SECURITY").format(sql.Identifier("gis_core", table)))
        relaxed["gis_core", table] = (True, True, False, False)
    require(rls_snapshot(conn) == relaxed, "Unexpected RLS changes during seed preparation")
    apply_sql(conn, item, xact)
    for table in SEED_RELATIONS:
        conn.execute(sql.SQL("ALTER TABLE {} FORCE ROW LEVEL SECURITY").format(sql.Identifier("gis_core", table)))
    require(rls_snapshot(conn) == before, "RLS flags or ownership did not recover before seed commit")


def verify_control_lock(conn: Connection, control_pid: int) -> None:
    row = conn.execute("""
        SELECT EXISTS (
            SELECT FROM pg_locks l JOIN pg_database d ON d.oid = l.database
             WHERE l.locktype = 'advisory' AND l.mode = 'ExclusiveLock' AND l.granted
               AND l.pid = %s AND d.datname = 'postgres' AND l.objsubid = 1
               AND l.classid = %s::oid AND l.objid = %s::oid
        )
    """, (control_pid, LOCK_KEY >> 32, LOCK_KEY & 0xFFFFFFFF)).fetchone()
    require(row == (True,), "The target did not see the control session lock on the same server")


def migrate(
    conn: Connection, target: Target, oid: int, control_pid: int, inputs: list[SqlInput], receipts: list[Receipt],
) -> None:
    with conn.transaction():
        verify_control_lock(conn, control_pid)
        require(database_oid(conn, target) == oid, "The database changed between the two verified sessions")
        lock = conn.execute("SELECT pg_try_advisory_xact_lock(%s)", (LOCK_KEY,)).fetchone()
        require(lock == (True,), "Another acceptance migration holds the database lock")
        conn.execute("SET LOCAL search_path = public, pg_temp")
        applied = read_receipts(conn)
        if applied is None:
            require(conn.execute(EMPTY_DATABASE, (oid,)).fetchone() == (True,), "Refusing a nonempty unreceipted database")
            reserved = conn.execute(
                "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname::text = ANY(%s))",
                ([*MIGRATION_ROLES, "gis_app_user"],),
            ).fetchone()
            require(reserved == (False,), "Refusing to reuse existing GIS migration roles")
            xact = conn.execute("SELECT pg_current_xact_id()::text").fetchone()[0]
            for ordinal, item in enumerate(inputs[:-1], 1):
                apply_sql(conn, item, xact)
                if ordinal == 14:
                    review_binding(conn, "p_dataset_entitlement_review_lock")
            seed(conn, inputs[-1], xact)
            conn.execute("""
                CREATE SCHEMA gis_acceptance;
                REVOKE ALL ON SCHEMA gis_acceptance FROM PUBLIC;
                CREATE TABLE gis_acceptance.applied_inputs (
                    ordinal integer PRIMARY KEY, path text UNIQUE NOT NULL, sha256 text NOT NULL
                );
                REVOKE ALL ON TABLE gis_acceptance.applied_inputs FROM PUBLIC;
            """)
            with conn.cursor() as cursor:
                cursor.executemany("INSERT INTO gis_acceptance.applied_inputs VALUES (%s, %s, %s)", receipts)
        else:
            require(applied == receipts, "Stored migration and seed receipts do not match this image")
        verify_seed_rls(rls_snapshot(conn))
        review_binding(conn, "p_dataset_entitlement_run_lock")
        versions = dict(conn.execute("""
            SELECT extname::text, extversion FROM pg_extension
             WHERE extname::text = ANY(%s) AND extnamespace = 'public'::regnamespace
        """, (list(EXTENSIONS),)).fetchall())
        require(set(versions) == set(EXTENSIONS), "Expected postgis and pgcrypto installed in public")
        server = conn.execute("SHOW server_version").fetchone()[0]
    report("migrations_verified", already_applied=applied is not None, postgres=server, extensions=versions)
    for ordinal, path, digest in receipts:
        report("sql_receipt", ordinal=ordinal, path=path, sha256=digest)


def grant_api(control: Connection, target: Target, oid: int, tenant: str) -> None:
    with control.transaction():
        require(entra_tenant(control, target) == tenant, "The Entra administrator tenant changed")
        group = control.execute("""
            SELECT NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
               AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid)
               AND NOT EXISTS (
                   SELECT FROM pg_shdepend s WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = r.oid
                     AND (s.deptype = 'o' OR (s.deptype IN ('a', 'r') AND s.dbid <> %s))
               )
              FROM pg_roles r WHERE r.rolname = %s
        """, (oid, APP_ROLE)).fetchone()
        require(group == (True,), "The application group has unexpected ownership, memberships, or privileges")
        if not api_granted(control):
            exists = control.execute("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)", (API_LOGIN,)).fetchone()
            if exists == (False,):
                control.execute(
                    "SELECT pg_catalog.pgaadauth_create_principal_with_oid(%s, %s, 'service', false, false)",
                    (API_LOGIN, target.api_principal_id),
                )
                require(entra_tenant(control, target) == tenant, "Could not verify the created Entra API mapping")
                require(not api_granted(control), "The new API login unexpectedly already has a membership")
            control.execute('GRANT gis_app_role TO "gis-api-login" WITH INHERIT TRUE, SET FALSE, ADMIN FALSE')
        require(api_granted(control), "The application role grant did not verify")
    report("api_role_verified")


def run() -> None:
    target = Target.from_env()
    inputs = load_inputs(Path("/app"))
    receipts = [(i, path, sha256(body).hexdigest()) for i, (path, body) in enumerate(inputs, 1)]
    with target.connect("postgres") as control:
        lock = control.execute("SELECT pg_backend_pid(), pg_try_advisory_lock(%s)", (LOCK_KEY,)).fetchone()
        if lock is None or lock[1] is not True:
            raise AcceptanceError("Another acceptance job holds the server lock")
        tenant = entra_tenant(control, target)
        api_granted(control)
        allowlist = control.execute("SHOW azure.extensions").fetchone()
        require(
            allowlist and set(EXTENSIONS).issubset({name.strip().lower() for name in allowlist[0].split(",")}),
            "Azure must allowlist postgis and pgcrypto before database creation",
        )
        oid = database_oid(control, target, create=True)
        with target.connect(DATABASE) as conn:
            migrate(conn, target, oid, lock[0], inputs, receipts)
        grant_api(control, target, oid, tenant)


def main() -> int:
    try:
        run()
    except AcceptanceError as exc:
        report("acceptance_failed", error=str(exc))
        return 1
    except psycopg.Error as exc:
        report("acceptance_failed", error=postgres_error(exc))
        return 1
    except OSError as exc:
        report("acceptance_failed", error=type(exc).__name__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
