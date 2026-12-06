# Apache Superset on Trino

```bash
aiqf init-secrets                                   # generates SUPERSET_SECRET_KEY and the admin password
docker compose --profile bi up -d superset          # http://localhost:8088 (user: admin, password in .env)
python scripts/check_superset.py                    # validates the integration through Superset's REST API
```

`infra/superset/start.sh` registers the database `trino_lake` (`infra/superset/register_trino.py`):

- **Connection:** HTTPS to `trino:8443`, with the certificate verified against the platform CA.
- **Identity:** the least-privilege Trino user **`superset`**, whose password Superset stores encrypted with its secret key.
- **Governance:** BI traffic inherits Trino's governance. Identifiers are masked, and the audit trail and demographic attributes are denied.
- **Workload:** queries carry the source `superset`, so they run in the `global.dashboards` resource group.

`scripts/check_superset.py` (run in `.github/workflows/integrations.yml`) proves the integration end to end:

1. log in;
2. find the database;
3. run SQL Lab queries, including a federated PostgreSQL × lake join;
4. assert that masking applies and that the denials hold.

Suggested datasets (SQL Lab, then save as a dataset):

| Dataset | SQL |
|---|---|
| Quality results | `SELECT * FROM lake.quality.quality_results` |
| Model monitoring | `SELECT * FROM lake.quality.model_evaluations` |
| Fairness (aggregates only) | `SELECT * FROM lake.quality.fairness_metrics` |
| Resolution roadmap (Gantt / timeline chart) | `SELECT * FROM lake.quality.resolution_roadmap` |
| 30-day milestones with owners (federated) | query 6 in `sql/trino/02_showcase_queries.sql` |
| Test health | `SELECT run_id, suite, status, count(*) n FROM lake.quality.test_results GROUP BY 1,2,3` |

The executive dashboard (`/dashboard`, and its offline copy `reports/executive_dashboard.html`) is computed with the same SQL, so the two views reconcile.
