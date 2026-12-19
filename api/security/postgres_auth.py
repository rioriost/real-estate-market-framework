"""Open PostgreSQL connections with optional Azure managed identity authentication."""

from __future__ import annotations

import os
import re
from threading import Lock
from typing import Any, cast
from uuid import UUID

import psycopg
from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from psycopg.conninfo import conninfo_to_dict, make_conninfo

_POSTGRES_SCOPE = "https://ossrdbms-aad.database.windows.net/.default"
_AZURE_POSTGRES_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.postgres\.database\.azure\.com",
    re.ASCII | re.IGNORECASE,
)
_FORBIDDEN_DSN_KEYS = {"hostaddr", "service", "password", "passfile", "sslpassword"}
_FORBIDDEN_ENV = ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGPASSWORD", "PGPASSFILE")
_credentials: dict[str, ManagedIdentityCredential] = {}
_credential_lock = Lock()


def _managed_identity_params(dsn: str, client_id: str) -> tuple[str, dict[str, str]]:
    try:
        identity = str(UUID(client_id))
    except ValueError:
        raise ValueError("PostgreSQL managed identity client ID must be a UUID") from None

    if "\0" in dsn:
        raise ValueError("Invalid PostgreSQL managed identity DSN")
    try:
        params = cast(dict[str, str], conninfo_to_dict(dsn))
    except (psycopg.ProgrammingError, ValueError):
        raise ValueError("Invalid PostgreSQL managed identity DSN") from None

    if _FORBIDDEN_DSN_KEYS.intersection(params):
        raise ValueError("PostgreSQL managed identity DSN cannot contain passwords, passfiles, hostaddr, or services")
    for name in _FORBIDDEN_ENV:
        if name in os.environ:
            raise ValueError(f"{name} must not be set with PostgreSQL managed identity authentication")

    if not _AZURE_POSTGRES_HOST.fullmatch(params.get("host", "")):
        raise ValueError("PostgreSQL managed identity DSN requires one Azure PostgreSQL server FQDN")
    if not params.get("user", "").strip() or not params.get("dbname", "").strip():
        raise ValueError("PostgreSQL managed identity DSN requires an explicit user and database name")
    port = params.setdefault("port", "5432")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("PostgreSQL managed identity DSN requires a valid port")
    if params.get("sslmode") != "verify-full" or not params.get("sslrootcert", "").strip():
        raise ValueError("PostgreSQL managed identity DSN requires sslmode=verify-full and an explicit sslrootcert")
    # Explicit settings override ambient libpq defaults, including PGSSLSNI.
    if params.setdefault("sslsni", "1") != "1":
        raise ValueError("PostgreSQL managed identity DSN requires TLS SNI")
    if params.setdefault("gssencmode", "disable") != "disable":
        raise ValueError("PostgreSQL managed identity DSN requires gssencmode=disable")
    if params.setdefault("require_auth", "password") != "password":
        raise ValueError("PostgreSQL managed identity requires password protocol authentication")
    return identity, params


def validate_managed_identity_dsn(dsn: str, client_id: str) -> None:
    """Check managed identity settings without acquiring credentials or opening a connection."""
    _managed_identity_params(dsn, client_id)


def _credential(client_id: str) -> ManagedIdentityCredential:
    with _credential_lock:
        if client_id not in _credentials:
            _credentials[client_id] = ManagedIdentityCredential(client_id=client_id)
        return _credentials[client_id]


def connect_postgres(
    dsn: str,
    *,
    managed_identity_client_id: str | None = None,
    connect_timeout: int | None = None,
    autocommit: bool = False,
) -> psycopg.Connection[tuple[Any, ...]]:
    """Connect with a token requested from the cached SDK credential for each new connection."""
    if managed_identity_client_id is None:
        return psycopg.connect(dsn, connect_timeout=connect_timeout, autocommit=autocommit)

    identity, params = _managed_identity_params(dsn, managed_identity_client_id)
    try:
        token = _credential(identity).get_token(_POSTGRES_SCOPE).token
    except (AzureError, ValueError):
        raise psycopg.OperationalError("PostgreSQL managed identity token acquisition failed") from None
    if not isinstance(token, str) or not token.strip() or "\0" in token:
        raise psycopg.OperationalError("PostgreSQL managed identity token acquisition failed")

    return psycopg.connect(
        make_conninfo("", **params), connect_timeout=connect_timeout, autocommit=autocommit, password=token
    )
