# Enterprise Data Intelligence & AI Quality Fabric

**An AI-ready enterprise quality and governance architecture.** This project shows how an organisation can do four things without first moving every source into one warehouse:

1. connect distributed data,
2. check its quality,
3. make it available to AI services under control,
4. prove what happened afterwards.

The platform is demonstrated in three regulated domains:

| Scenario | AI use case | Risk tier | Human oversight |
|---|---|---|---|
| 🏥 **Healthcare quality management** | 30-day readmission risk | High | Clinician approves before action |
| 💳 **Financial risk intelligence** | Transaction fraud risk | High | Analyst approves before action |
| 🏭 **Manufacturing supplier quality** | Incoming lot defect risk | Limited | Flags lots for inspection |

![Architecture](docs/img/architecture.png)

## What this repository delivers

| Deliverable | Where | Proof |
|---|---|---|
| **Working automated QA project** | `tests/` (pytest: API contract, SQL, ML, governance, infra drift); `e2e/` (Playwright browser tests) | 58 unit/API tests · 8 live-Trino integration tests · 4 browser tests |
| **Tested ML API with CI/CD** | `src/aiqf/api/` (FastAPI); `.github/workflows/` | lint → tests → **model release gate** → container + Playwright → Trino integration |
| **Enterprise AI architecture diagram** | [`docs/architecture.svg`](docs/architecture.svg) | Every box maps to code in this repo |
| **AI governance & risk assessment** | [`docs/governance/ai-risk-assessment.md`](docs/governance/ai-risk-assessment.md) | NIST AI RMF structure; risk register with controls linked to code and tests; honest gaps |
| **Executive dashboard** | `reports/executive_dashboard.html`, served at `/dashboard` | Outcomes, risks and controls computed by SQL over the federated catalogs |
| **Decision pathways & implementation roadmaps** | `config/pathways.toml` (policy), `src/aiqf/resolution.py`, `reports/executive_brief.md`, `/v1/issues`, `/v1/roadmap` | Every finding becomes a governed issue with a determined pathway, closure authority, SLAs, recommended decisions with evidence, and a dated contain → correct → prevent → assure roadmap ([pathway flowcharts](docs/governance/decision-pathways.md)) |

![Executive dashboard](docs/img/executive_dashboard.png)

## From finding to resolution: decision pathways and roadmaps

Detecting a problem is half the job. The resolution engine turns every finding into a **governed issue** and works out:

| Determined | How | Example |
|---|---|---|
| **Pathway** | finding type × scenario → a template in `config/pathways.toml` | supplier spike → *8D / CAPA*; model decay → *SR 11-7 model risk review*; orphaned records → *data integrity remediation* |
| **Severity** | evidence × risk tier | MER-007 at 6x baseline in a high-risk scenario → **critical** |
| **Closure authority** | severity × tier | critical + high tier → **Executive Risk Committee** (needs `signoff`); serious → Process Owner |
| **Recommended option at each decision, with the reason** | rules on the evidence | model decay *coinciding with input drift* → "fix the source, then recalibrate" (not "retrain", which would learn the defect) |
| **Sequencing** | dependencies between issues | model remediation waits for the upstream data reconciliation |
| **Dated roadmap** | stage durations, decision history, containment and correction SLAs | Gantt by phase, 30/60/90-day milestones, overdue and at-risk flags |

Decisions are recorded in the review console (`/review`) or through `POST /v1/issues/{id}/decisions`. Each one is role-checked, needs a rationale, and is written to the audit chain. Closure sign-off must come from someone other than the previous decision-maker. The platform also tracks how often owners follow its recommendations. The outputs are:

- the roadmap section of the dashboard
- `reports/executive_brief.md`: decisions required, milestones by horizon, and the pathway for each issue with its rationale
- `lake.quality.resolution_roadmap`, queryable from Trino and Superset

## How it works

```
PostgreSQL (system of record) ─┐
Parquet on MinIO/S3 (lake) ────┼─► Trino: coordinator + worker, catalogs pg / lake,
CI JUnit · model cards ────────┘          access control, column masks, resource groups
                                             │
       ┌──────────────┬──────────────────────┼──────────────────┐
  Data quality   AI quality             Governance          Intelligence
  completeness   release gate           RBAC + SoD          federated KPIs
  validity       PSI drift              human approval      risk register
  uniqueness     weekly AUC             hash-chained audit  evidence packs
  consistency*   input contract         lineage             test health
  anomalies
       └──────────────┴──────► Governed model API · Review console · Dashboard · Superset · Airflow
                                                            * federated pg × lake anti-join
```

**Write the SQL once, run it on two engines.** Every quality, monitoring and KPI query uses Trino's `catalog.schema.table` names. `TrinoBackend` runs it on the cluster. `LocalBackend` recreates the same `pg` and `lake` catalogs inside DuckDB, so CI and a laptop demo execute *identical* SQL without a cluster. A live-cluster test (`test_same_results_as_local_engine`) checks that both engines return the same result for every check.

**The synthetic data contains planted defects so the controls have something to find.** It includes:

- missing values and out-of-range values
- duplicate business keys
- a replayed batch (a volume spike)
- a measurement change in the last 30 days (a coding practice, a vendor recalibration, a gauge swap)
- one facility, merchant or supplier per scenario with a defect spike
- three predictions whose source records were purged

Tests assert that every one of these is detected.

## Quick start

**Local, no Docker (about 5 seconds):**

```bash
pip install -e ".[dev]"
aiqf build          # data → gated models → scoring → quality checks → human-review queue → evidence → dashboard
pytest              # 31 tests
aiqf serve          # http://localhost:8000/docs · /review · /dashboard
```

**Full stack (PostgreSQL + object storage + 2-node Trino + API):**

```bash
make up                         # or: make up-seaweedfs (if your registry cannot pull MinIO)
make quality-trino              # every quality check, executed by Trino across both sources
make test-trino                 # federation parity, pushdown, masking, RBAC, resource groups
docker compose exec trino trino --user qa_engineer < sql/trino/02_showcase_queries.sql
make e2e                        # Playwright against the API container
```

Optional profiles: `--profile bi` (Apache Superset on Trino) and `--profile orchestration` (Apache Airflow running `airflow/dags/aiqf_quality_pipeline.py`).

**Try the governed API:**

```bash
curl -s localhost:8000/v1/healthcare/predict -H 'X-API-Key: demo-analyst' -H 'Content-Type: application/json' -d '{"records":[{"entity_id":"E1","age":88,"length_of_stay":21,"prior_admissions_12m":6,"comorbidity_index":9,"medication_count":22,"followup_scheduled":0,"discharge_disposition":"skilled_nursing"}]}'
# → "decision": "pending_human_review", "approval_request_id": "apr-…"
curl -s localhost:8000/v1/roadmap/brief -H 'X-API-Key: demo-executive'   # executive brief (Markdown)
# Open http://localhost:8000/review, add a rationale, approve. Then:
curl -s localhost:8000/v1/audit/verify -H 'X-API-Key: demo-auditor'
```

## Trino capabilities demonstrated

| Capability | Implementation | Verified by |
|---|---|---|
| Federated SQL | Consistency control and outcome KPIs join PostgreSQL with Parquet on S3 | `test_federated_join_spans_two_connectors` |
| Connector architecture | `postgresql` and `hive` (native S3, file metastore) catalogs; one file per extra source | `infra/trino/etc/catalog/` |
| Distributed processing | Coordinator plus worker, distributed join fragments | `test_cluster_has_coordinator_and_worker` |
| Query optimisation | Predicate and projection pushdown, `ANALYZE` statistics, join distribution | `test_filter_is_pushed_down_to_postgres` |
| Security controls | Default-deny file-based access control, column masks, env-injected secrets, read-only DB role | `test_column_masking_for_executives`, `test_access_denied_outside_role` |
| Production monitoring | `system.runtime.*`, resource groups by source and user, `aiqf monitor-trino` | `test_resource_groups_route_by_source` |

Details: [`docs/trino-runbook.md`](docs/trino-runbook.md). SQL skills on show (joins, CTEs, window functions, named windows, subqueries, anti-joins, aggregations): [`src/aiqf/quality.py`](src/aiqf/quality.py) and [`sql/trino/02_showcase_queries.sql`](sql/trino/02_showcase_queries.sql).

## Repository layout

```
config/policies.toml          policy-as-code: gate thresholds, DQ tolerances, risk tiers, role permissions
config/pathways.toml          policy-as-code: resolution pathways, SLAs, closure authority
src/aiqf/
  scenarios.py                the three industry scenarios and their data contracts
  datagen.py                  synthetic enterprise estate with planted defects
  backend.py                  TrinoBackend / LocalBackend (same catalogs, same SQL)
  quality.py                  data-quality, anomaly, recurring-defect and model-deterioration SQL
  ml.py                       training on validated data, release gate, PSI, model cards, monitoring
  governance/ledger.py        append-only hash-chained audit ledger + approval workflow (SoD)
  governance/evidence.py      per-scenario regulatory evidence packs
  api/app.py                  governed FastAPI service; static/review.html, static/dashboard.html
  reporting.py                executive KPIs (federated SQL) → dashboard
  resolution.py               finding → pathway determination, issue lifecycle, roadmap scheduling, executive brief
  pipeline.py · cli.py        orchestration used by the CLI, CI and Airflow
  infra.py · objectstore.py   generated DDL; dependency-free SigV4 uploader for any S3 store
infra/trino/                  coordinator/worker config, catalogs, rules.json, resource groups
infra/postgres/               roles + generated tables
sql/trino/                    generated lake DDL + showcase queries
airflow/dags/                 daily governed-data DAG
tests/ · e2e/                 pytest suites · Playwright browser tests
docs/                         architecture, governance & risk assessment, Trino runbook, Superset
```

## Verification status

| Component | Status |
|---|---|
| Python package, unit/API/SQL/governance/resolution tests | ✅ 58 passing (`pytest`) |
| Docker image (models gated at build time) | ✅ built and served; `/ready` reports all 3 models |
| Trino 476 coordinator + worker, PostgreSQL 16, S3 lake | ✅ 8/8 integration tests passing against the compose stack (object store: SeaweedFS) |
| Playwright browser tests | ✅ 4/4 passing against the API container (5 consecutive runs) |
| Mermaid flowcharts in `docs/governance/decision-pathways.md` | ⚠️ Generated from policy, but rendering not checked in a Mermaid renderer |
| MinIO as the object store | ⚠️ Configured as the default, but its image could not be pulled in the build environment. The same S3 configuration was verified against SeaweedFS. |
| Superset and Airflow profiles | ⚠️ Configured, not yet run end to end |

All data is synthetic. Thresholds and regulatory mappings are illustrative engineering interpretations, not legal or compliance advice.
