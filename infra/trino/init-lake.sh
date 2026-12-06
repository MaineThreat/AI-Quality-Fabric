#!/bin/sh
# Registers the lake tables over TLS as platform_admin (password read from the generated secrets).
set -e
TRINO_PASSWORD=$(sed -n 's/.*"platform_admin": "\([^"]*\)".*/\1/p' /secrets/trino_users.local.json)
export TRINO_PASSWORD
exec trino --server https://trino:8443 --truststore-path /secrets/trino/trino.pem \
  --user platform_admin --password --file /sql/01_lake_tables.sql
