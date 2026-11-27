#!/bin/sh
# Least-privilege, read-only login for Trino's PostgreSQL connector.
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE trino_reader LOGIN PASSWORD '${TRINO_PG_PASSWORD}';
SQL
