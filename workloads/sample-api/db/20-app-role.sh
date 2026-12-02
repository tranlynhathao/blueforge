#!/bin/sh
# Creates the least-privilege runtime role. The workload can read accounts,
# update balances and append transfers; it cannot create, drop or alter
# objects, and it cannot delete ledger rows.
set -eu
APP_PASSWORD="$(cat /run/secrets/db_app_password)"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_password="$APP_PASSWORD" <<'SQL'
CREATE ROLE bf_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 20;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE blueforge FROM PUBLIC;
GRANT CONNECT ON DATABASE blueforge TO bf_app;
GRANT USAGE ON SCHEMA public TO bf_app;
GRANT SELECT, UPDATE (balance_minor) ON accounts TO bf_app;
GRANT SELECT, INSERT ON transfers TO bf_app;
GRANT SELECT, INSERT ON idempotency_keys TO bf_app;
SQL
