# Apache Superset on Trino

`docker compose --env-file .env.example --profile bi up -d superset` starts Superset on http://localhost:8088 (admin / admin, demo only). It registers the database `trino://superset@trino:8080/lake`.

Superset connects as the Trino user **`superset`**, so it inherits the column masks and table denials in `infra/trino/etc/rules.json`. Its queries carry the source `superset…`, so they run in the `global.dashboards` resource group. Dashboards therefore cannot starve the data pipelines.

Suggested datasets (SQL Lab, then save as a dataset):

| Dataset | SQL |
|---|---|
| Quality results | `SELECT * FROM lake.quality.quality_results` |
| Model monitoring | `SELECT * FROM lake.quality.model_evaluations` |
| Review outcomes (federated) | query 1 in `sql/trino/02_showcase_queries.sql` |
| Supplier trend | query 2 in `sql/trino/02_showcase_queries.sql` |
| Resolution roadmap (Gantt / timeline chart) | `SELECT * FROM lake.quality.resolution_roadmap` |
| 30-day milestones with owners (federated) | query 6 in `sql/trino/02_showcase_queries.sql` |
| Test health | `SELECT run_id, suite, status, count(*) n FROM lake.quality.test_results GROUP BY 1,2,3` |

The static executive dashboard (`reports/executive_dashboard.html`) is computed with the same SQL. The two views therefore reconcile.
