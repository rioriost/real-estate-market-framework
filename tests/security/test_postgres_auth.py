"""Synthetic tests for scoped PostgreSQL managed identity authentication."""

from traceback import format_exception
from unittest.mock import MagicMock, Mock, call

import psycopg
import pytest
from azure.core.credentials import AccessToken
from azure.core.exceptions import ClientAuthenticationError
from psycopg.conninfo import conninfo_to_dict

from api import server
from api.security import postgres_auth

APP_ID = "b106adff-cbbd-4a54-8744-70abed076f7c"
PLATFORM_ID = "21547d64-b310-4bd7-b6c8-e01ffc720e10"
HOST = "fixture.postgres.database.azure.com"
APP_DSN = f"postgresql://gis-app@{HOST}/gis?sslmode=verify-full&sslrootcert=system"
PLATFORM_DSN = f"host={HOST} dbname=gis user=gis-platform sslmode=verify-full sslrootcert=/certs/azure.pem"


@pytest.fixture(autouse=True)
def isolated_postgres_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGPASSWORD", "PGPASSFILE", "PGSSLSNI"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(postgres_auth, "_credentials", {})


def test_managed_postgres_requests_a_token_for_each_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    credential = Mock()
    credential.get_token.side_effect = [AccessToken("fixture-first", 100), AccessToken("fixture-renewed", 200)]
    factory = Mock(return_value=credential)
    connect = Mock()
    monkeypatch.setattr(postgres_auth, "ManagedIdentityCredential", factory)
    monkeypatch.setattr(psycopg, "connect", connect)
    monkeypatch.setenv("PGSSLSNI", "0")
    monkeypatch.setenv("PGSSLMODE", "disable")
    monkeypatch.setenv("PGGSSENCMODE", "require")

    assert postgres_auth.connect_postgres(APP_DSN, managed_identity_client_id=APP_ID) is connect.return_value
    postgres_auth.connect_postgres(
        APP_DSN, managed_identity_client_id=APP_ID.upper(), connect_timeout=3, autocommit=True,
    )

    factory.assert_called_once_with(client_id=APP_ID)
    assert credential.get_token.call_args_list == [call("https://ossrdbms-aad.database.windows.net/.default")] * 2
    first, second = connect.call_args_list
    assert first.kwargs["password"] == "fixture-first"
    assert second.kwargs == {"password": "fixture-renewed", "connect_timeout": 3, "autocommit": True}
    assert first.args == second.args
    params = conninfo_to_dict(first.args[0])
    assert "password" not in params
    assert (params["host"], params["user"], params["dbname"]) == (HOST, "gis-app", "gis")
    assert (params["sslmode"], params["sslrootcert"], params["sslsni"], params["gssencmode"]) == (
        "verify-full", "system", "1", "disable",
    )


def test_managed_postgres_token_failure_does_not_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    credential = Mock()
    credential.get_token.side_effect = ClientAuthenticationError(message="sensitive fixture diagnostic")
    connect = Mock()
    monkeypatch.setattr(postgres_auth, "ManagedIdentityCredential", Mock(return_value=credential))
    monkeypatch.setattr(psycopg, "connect", connect)

    with pytest.raises(psycopg.OperationalError, match="managed identity token acquisition failed") as failure:
        postgres_auth.connect_postgres(APP_DSN, managed_identity_client_id=APP_ID)

    assert "sensitive fixture diagnostic" not in "".join(format_exception(failure.value))
    connect.assert_not_called()


def test_legacy_dsn_is_not_rewritten_or_validated_by_connector(monkeypatch: pytest.MonkeyPatch) -> None:
    credential = Mock()
    connect = Mock()
    monkeypatch.setattr(postgres_auth, "ManagedIdentityCredential", credential)
    monkeypatch.setattr(psycopg, "connect", connect)
    monkeypatch.setenv("PGSERVICE", "legacy")
    dsn = "postgresql://local-user:fixture-password@localhost/gis?sslmode=disable"

    postgres_auth.connect_postgres(dsn, connect_timeout=7, autocommit=True)

    connect.assert_called_once_with(dsn, connect_timeout=7, autocommit=True)
    credential.assert_not_called()


@pytest.mark.parametrize(
    ("dsn", "message"),
    [
        (f"{PLATFORM_DSN} application_name='fixture-private", "Invalid .* DSN"),
        (f"{APP_DSN}\0fixture-private", "Invalid .* DSN"),
        (APP_DSN.replace("@", ":fixture-private@"), "passwords"),
        (f"{APP_DSN}&passfile=fixture-private", "passfiles"),
        (f"{PLATFORM_DSN} hostaddr=127.0.0.1", "hostaddr"),
        (f"{APP_DSN}&service=fixture-private", "services"),
        (APP_DSN.replace(HOST, f"{HOST},localhost"), "FQDN"),
        (APP_DSN.replace(HOST, f"{HOST}.example.org"), "FQDN"),
        (APP_DSN.replace(HOST, ""), "FQDN"),
        (APP_DSN.replace("gis-app@", ""), "explicit user"),
        (APP_DSN.replace("/gis?", "/?"), "database name"),
        (APP_DSN.replace("verify-full", "require"), "sslmode=verify-full"),
        (APP_DSN.removesuffix("&sslrootcert=system"), "explicit sslrootcert"),
        (f"{APP_DSN}&sslsni=0", "TLS SNI"),
        (f"{APP_DSN}&gssencmode=prefer", "gssencmode=disable"),
    ],
)
def test_managed_postgres_rejects_unsafe_or_malformed_dsns(dsn: str, message: str) -> None:
    with pytest.raises(ValueError, match=message) as failure:
        postgres_auth.validate_managed_identity_dsn(dsn, APP_ID)
    assert "fixture-private" not in "".join(format_exception(failure.value))


@pytest.mark.parametrize("name", ["PGHOSTADDR", "PGSERVICE", "PGPASSWORD", "PGPASSFILE"])
def test_managed_postgres_rejects_ambient_target_and_password_settings(
    monkeypatch: pytest.MonkeyPatch, name: str,
) -> None:
    monkeypatch.setenv(name, "fixture-private")
    with pytest.raises(ValueError, match=name) as failure:
        postgres_auth.validate_managed_identity_dsn(APP_DSN, APP_ID)
    assert "fixture-private" not in str(failure.value)


@pytest.fixture
def scoped_api_dsns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", APP_DSN)
    monkeypatch.delenv("GIS_DATABASE_URL", raising=False)
    monkeypatch.setenv("GIS_PLATFORM_DATABASE_URL", PLATFORM_DSN)
    monkeypatch.setenv("GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", APP_ID)
    monkeypatch.setenv("GIS_PLATFORM_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", PLATFORM_ID)


@pytest.mark.usefixtures("scoped_api_dsns")
def test_api_uses_separate_identities_for_readiness_and_tenant_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    factory = Mock(
        side_effect=[
            Mock(get_token=Mock(return_value=AccessToken("fixture-app", 100))),
            Mock(get_token=Mock(return_value=AccessToken("fixture-platform", 100))),
        ],
    )
    connect = MagicMock()
    connect.return_value.__enter__.return_value.execute.return_value.fetchone.return_value = ("test-postgis", True, True)
    monkeypatch.setattr(postgres_auth, "ManagedIdentityCredential", factory)
    monkeypatch.setattr(psycopg, "connect", connect)
    repository = server.get_postgis_repository()
    assert repository is not None
    factory.assert_not_called()

    assert repository.check_readiness()["ready"]
    assert repository.provision_tenant("fixture-tenant", "Fixture Tenant")["tenant_id"] == "fixture-tenant"
    assert factory.call_args_list == [call(client_id=APP_ID), call(client_id=PLATFORM_ID)]
    app, registration = connect.call_args_list
    assert app.kwargs["password"] == "fixture-app" and app.kwargs["connect_timeout"] == 3
    assert registration.kwargs["password"] == "fixture-platform"
    assert conninfo_to_dict(app.args[0])["user"] == "gis-app"
    platform_params = conninfo_to_dict(registration.args[0])
    assert platform_params["user"] == "gis-platform" and platform_params["sslrootcert"] == "/certs/azure.pem"


@pytest.mark.usefixtures("scoped_api_dsns")
@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("DATABASE_URL", "", "DATABASE_URL .* required"),
        ("GIS_PLATFORM_DATABASE_URL", "", "GIS_PLATFORM_DATABASE_URL is required"),
        ("GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", "", "client ID must be a UUID"),
        ("GIS_PLATFORM_POSTGRES_MANAGED_IDENTITY_CLIENT_ID", APP_ID.upper(), "identities must be distinct"),
        ("GIS_PLATFORM_DATABASE_URL", PLATFORM_DSN.replace("verify-full", "prefer"), "sslmode=verify-full"),
    ],
)
def test_api_validates_both_database_configurations_before_startup(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str, error: str,
) -> None:
    credential = Mock()
    monkeypatch.setattr(postgres_auth, "ManagedIdentityCredential", credential)
    monkeypatch.setenv(name, value)

    with pytest.raises(SystemExit, match=error):
        server.run_server()
    credential.assert_not_called()
