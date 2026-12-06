#!/bin/sh
# Superset on Trino: no default credentials - the admin password and secret key come from `aiqf init-secrets`,
# and Superset connects to Trino over TLS as the least-privilege `superset` user (masked columns, dashboards group).
set -e
: "${SUPERSET_SECRET_KEY:?missing}" "${SUPERSET_ADMIN_PASSWORD:?missing}"
pip install --quiet --no-cache-dir "trino[sqlalchemy]>=0.328,<0.341"
superset db upgrade
superset fab create-admin --username admin --firstname Platform --lastname Admin \
  --email admin@example.invalid --password "$SUPERSET_ADMIN_PASSWORD" || true
superset init
python /opt/aiqf/infra/superset/register_trino.py
exec /usr/bin/run-server.sh
