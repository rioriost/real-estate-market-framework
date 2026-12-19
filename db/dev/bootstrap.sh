#!/bin/sh

# The Postgres entrypoint may source this file; keep its shell state unchanged.
(
    set -eu
    : "${GIS_DEV_APP_PASSWORD:?}" "${GIS_DEV_REGISTRATION_PASSWORD:?}"

    set --
    for migration in /gis-migrations/*.sql; do
        set -- "$@" --file "$migration"
    done

    psql -Xw --set=ON_ERROR_STOP=1 --single-transaction \
        --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
        "$@" --file=- <<'SQL'
\getenv app_password GIS_DEV_APP_PASSWORD
\getenv registration_password GIS_DEV_REGISTRATION_PASSWORD
CREATE ROLE gis_dev_app LOGIN INHERIT NOBYPASSRLS PASSWORD :'app_password' IN ROLE gis_app_role;
CREATE ROLE gis_dev_registration LOGIN INHERIT NOBYPASSRLS PASSWORD :'registration_password' IN ROLE gis_platform_admin_role;
SQL
)
