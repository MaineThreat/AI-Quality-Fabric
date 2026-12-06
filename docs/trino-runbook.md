# Trino runbook: federated SQL layer

This runbook covers how the platform uses Trino and how to operate it. Section references point to *Trino: The Definitive Guide* (2nd ed., Fuller, Moser & Traverso), which this design follows.

## 1. Topology (Ch. 4 "Trino Architecture")

| Node | Container | Config |
|---|---|---|
| Coordinator (also schedules work onto itself in this small cluster) | `trino` | `infra/trino/coordinator/config.properties` |
| Worker | `trino-worker` | `infra/trino/worker/config.properties` |
| Shared: JVM, node, catalogs, security, resource groups | both | `infra/trino/etc/` |

```
client ─► coordinator: parse → analyse → plan/optimise → fragment ─► workers: scan / filter / join / aggregate
                       └── metadata + splits from connectors ──────────────────┘
```

Check the topology:

```sql
SELECT node_id, coordinator, state FROM system.runtime.nodes;
-- one row with coordinator = true, one with false, both 'active'
```

## 2. Catalogs and connectors (Ch. 6–7)

| Catalog | Connector | Source | Holds |
|---|---|---|---|
| `pg` | `postgresql` | PostgreSQL 16 | `ops.hc_encounters`, `ops.fin_transactions`, `ops.mfg_supplier_lots`, `ops.org_units` |
| `lake` | `hive` + native S3, file metastore on the bucket | MinIO / S3, Parquet | `quality.model_predictions`, `model_evaluations`, `quality_results`, `test_results`, `audit_events` |
| `system` | built-in | Trino itself | runtime nodes, queries, tasks |

Adding Kafka, MongoDB or Elasticsearch means adding one `etc/catalog/<name>.properties` file. No application code changes are needed, because every query already uses `catalog.schema.table` names.

The DDL is **generated, not hand-written**:

- `aiqf render-sql` builds `infra/postgres/02_tables.sql` from the scenario contracts.
- It builds `sql/trino/01_lake_tables.sql` from the actual Parquet schemas.
- `tests/test_infra.py` and the CI job fail if either file drifts from the code.

## 3a. Engine parity: scope of the claim

`test_same_results_as_local_engine` runs every platform quality check on Trino and on the DuckDB stand-in, and requires identical results. That establishes parity **for these queries, on this data, with this configuration** - enough to let CI and a laptop exercise the same SQL. It does not establish that DuckDB and Trino are equivalent. The queries deliberately avoid known divergence points:

- implicit type coercion;
- NULL ordering without an explicit `NULLS FIRST/LAST`;
- integer division (values are `CAST(... AS DOUBLE)`);
- timestamp precision;
- approximate aggregates (`approx_percentile`).

Any new query must be added to the parity test before it is relied on in both engines.

## 3. Federated queries (Ch. 1 "Federated Queries", Ch. 8–9 SQL)

The quality layer's consistency control anti-joins the two systems in one statement:

```sql
SELECT COUNT(*) AS total_rows,
       SUM(CASE WHEN r.txn_id IS NULL THEN 1 ELSE 0 END) AS orphan_rows
FROM lake.quality.model_predictions p                         -- Parquet on object storage
LEFT JOIN (SELECT DISTINCT txn_id FROM pg.ops.fin_transactions) r   -- PostgreSQL
  ON p.entity_id = r.txn_id
WHERE p.scenario = 'finance'
```

Plan observed on the cluster (abridged, from `EXPLAIN`):

```
Fragment 1 [SOURCE]
  LeftJoin[criteria = (entity_id = expr), distribution = REPLICATED]
    ScanFilterProject[table = lake:quality:model_predictions, filterPredicate = (scenario = 'finance')]
    RemoteSource[2]
Fragment 3 [SOURCE]
  TableScan[table = pg:ops.fin_transactions ... columns=[txn_id]]   <- projection pushed into PostgreSQL
```

More examples, covering CTEs, window functions with a named `WINDOW`, subqueries and `EXPLAIN`, are in [`sql/trino/02_showcase_queries.sql`](../sql/trino/02_showcase_queries.sql).

## 4. Query optimisation (Ch. 12 "Trino in Production", Ch. 4 cost-based optimiser)

- **Predicate and projection pushdown to PostgreSQL.** `test_filter_is_pushed_down_to_postgres` asserts that a `merchant_id = 'MER-007'` filter does not show up as a Trino `ScanFilter`, which means PostgreSQL evaluates it. `join-pushdown.enabled=true` is set on `pg`.
- **Statistics.** The PostgreSQL init runs `ANALYZE` on every table, and the connector exposes those stats to the cost-based optimiser. For the lake, run `ANALYZE lake.quality.model_predictions` after loads. The Hive connector then stores table and column stats in the metastore.
- **Join distribution.** Small dimension sides are broadcast (`REPLICATED` above). Large-to-large joins use `PARTITIONED`. You can override this per session with `SET SESSION join_distribution_type = 'PARTITIONED'`.
- **Columnar formats.** Parquet means only referenced columns are read from object storage.

## 5. Security (Ch. 10 "Security")

| Layer | Control | File |
|---|---|---|
| Authorisation | File-based access control, **default-deny** (`{"allow": "none"}` last), refreshed every 30 s | `etc/rules.json`, `etc/access-control.properties` |
| Column masking | `exec_analyst` and `superset` see hashed encounter and transaction IDs and 10-year age bands | `rules.json` → `columns[].mask` |
| Table denial | Executives and BI cannot read `audit_events`; `ml_service` cannot read master data | `rules.json` |
| Connector credentials | `${ENV:...}` substitution, never stored in files; read-only `trino_reader` in PostgreSQL | `etc/catalog/*.properties`, `infra/postgres/01_roles.sh` |
| Transport | TLS on 8443 with a private CA-signed certificate (`infra/trino/make-certs.sh`); plain HTTP 8080 stays on the private compose network for node-to-node traffic and is never published | `coordinator/config.properties` |
| Authentication | `PASSWORD` with the file authenticator (bcrypt hashes from `aiqf init-secrets`); `internal-communication.shared-secret` authenticates nodes | `etc/password-authenticator.properties` |
| Remaining gap | Organisational PKI instead of the private CA; LDAP / OAuth2 (SSO) instead of a password file | risk assessment, gap G2 |

Verify:

```bash
make test-trino      # includes wrong-password, foreign-CA and plaintext-HTTP negative tests
```

Clients connect with the platform CA and per-user credentials:

```bash
TRINO_CA_FILE=secrets/trino/trino.pem TRINO_CREDENTIALS_FILE=secrets/trino_users.local.json \
  TRINO_USER=qa_engineer aiqf quality
```

## 6. Workload management (Ch. 12 "Resource Groups")

`etc/resource-groups.json` defines these groups:

- `global.pipelines`: Airflow and `aiqf` jobs, weight 4
- `global.dashboards`: Superset, weight 3
- `global.ml`: the `ml_service` user
- `global.adhoc`: the catch-all for everything else
- `admin`: platform administrators

Selectors match on `source` (the client application name) and `user`. `TrinoBackend(source=...)` sets the source, so every platform query lands in the right group. `test_resource_groups_route_by_source` verifies the routing from `system.runtime.queries`.

## 7. Production monitoring (Ch. 12 "Monitoring with the Trino Web UI", system tables)

```bash
aiqf monitor-trino      # nodes, queries by state/source, slowest queries (with resource group), failures
```

Web UI: https://localhost:8443/ui/ (form login with a generated password; trust `secrets/trino/trino.pem`).

Alerting ideas, each one query on `system.runtime.queries`:

- failure rate by `source` over the last hour
- p95 elapsed time for the `dashboards` group
- queued queries per group (`state = 'QUEUED'`)

## 8. Operating procedures

| Task | Command |
|---|---|
| Generate credentials | `make secrets` (idempotent; `aiqf init-secrets --force` rotates all of them) |
| Start the core stack | `make up` (MinIO, built from source) or `make up-seaweedfs` (a different S3 implementation, not MinIO) |
| Run all quality checks on Trino | `make quality-trino` |
| Integration tests | `make test-trino` |
| Interactive SQL | `docker compose exec trino trino --server https://localhost:8443 --truststore-path /etc/trino-secrets/trino.pem --user qa_engineer --password` |
| Reload access rules | edit `infra/trino/etc/rules.json`; it is picked up within 30 s |
| Add a source | add `infra/trino/etc/catalog/<name>.properties`, restart `trino` and `trino-worker` |
| Tear down | `make down` |
