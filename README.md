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
| **Working automated QA project** | `tests/` (pytest: API contract, SQL, ML, fairness, security, execution control, governance, infra drift); `e2e/` (Playwright); `scripts/check_*.py` | 198 unit/API tests · 28 live-Trino integration tests (14 each on MinIO and SeaweedFS) · 7 browser tests · Superset and Airflow integration checks |
| **Tested ML API with CI/CD** | `src/aiqf/api/` (FastAPI); `.github/workflows/` | lint → tests → **model release gate (incl. fairness)** → container + Playwright → Trino on MinIO and SeaweedFS → Superset / Airflow |
| **Enterprise AI architecture diagram** | [`docs/architecture.svg`](docs/architecture.svg) | Every box maps to code in this repo |
| **AI governance & risk assessment** | [`docs/governance/ai-risk-assessment.md`](docs/governance/ai-risk-assessment.md), [`fairness-evaluation.md`](docs/governance/fairness-evaluation.md) | NIST AI RMF structure; risk register with controls linked to code and tests; fairness method and limits; honest gaps |
| **Executive dashboard** | `/dashboard` (data fetched with a credential) · offline copy `reports/executive_dashboard.html` | Outcomes, risks and controls computed by SQL over the federated catalogs |
| **Decision pathways & implementation roadmaps** | `config/pathways.toml` (policy), `src/aiqf/resolution.py`, `reports/executive_brief.md`, `/v1/issues`, `/v1/roadmap` | Every finding becomes a governed issue with a determined pathway, closure authority, SLAs, recommended decisions with evidence, and a dated contain → correct → prevent → assure roadmap ([pathway flowcharts](docs/governance/decision-pathways.md)) |

![Executive dashboard](docs/img/executive_dashboard.png)

<sub>Top of [release screenshot 01](docs/img/release-0.1/01-executive-dashboard.png), captured from the running deployment (see its [manifest](docs/img/release-0.1/MANIFEST.json)).</sub>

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

## Execution control at T=0

Logs show what happened. The execution gate decides **whether it may happen**. Before any prediction, approval or issue decision is released, the platform proves four things:

1. **Certification:** a signed certificate binds the model version to its exact artifact hash, its gate and fairness result, and an expiry.
2. **Authority:** the credential is valid, holds the role, and is scoped to this scenario; segregation of duties holds.
3. **Policy lock:** the policy in force is byte-identical to the approved lock.
4. **Admissibility:** the input satisfies the contract, and **governance decisions are enforced as runtime conditions**. For example, "suspend auto-clear" on a model review stops all auto-clearance until the issue closes.

Every outcome, released or refused, produces an **Ed25519-signed, hash-chained decision receipt**. Receipts are kept apart from application logs and are replayable from the sealed input and the certified model (`/v1/receipts/{id}/replay`). Certification and receipt signing use separate keys, and verification needs only public keys.

See [docs/governance/execution-control.md](docs/governance/execution-control.md) for the EU AI Act Art. 12 and 14 and ISO/IEC 42001 mapping and the failure paths.

**Financial-risk controls in 0.1 (implemented and tested).** The `finance` scenario applies these controls to transaction-fraud scoring:

- **Signed certificates.** Each model version has a signed certificate binding its artifact hash, gate and fairness result, policy and expiry. A model executes only while its certificate is valid.
- **Drift is not recalibration.** Input drift opens an investigation, never an automatic recalibration. A retrained model is a new version that must pass the release gate and be certified.
- **Human review.** High-risk scores go to human review, with segregation of duties and receipted approvals.
- **Governed pathways.** Findings follow merchant-risk and SR 11-7 model-risk review pathways defined as locked policy.
- **Replayable evidence.** Every decision cites a signed receipt that an examiner can replay.

Connecting these controls to an external financial-risk platform (for example its model registry or recalibration engine) is **not part of Release 0.1**.

## Regulatory control plane (0.2, in development)

The control plane takes the evidence across the organisational boundary. Companies running autonomous operations connect to it, and so do regulators. Regulators can then **query, trace and audit decisions live and without notice**, under operator-signed, purpose-bound grants with **field-level selective disclosure**. Every answer carries a proof that the regulator can check against the operator's public key alone, and every access lands in a signed transparency log that the operator reads.

| Capability | How | Verified by |
|---|---|---|
| Registry of operators, regulators and operations | `/v1/registry/*`, Ed25519 key per participant | `test_api_end_to_end_and_independent_verification` |
| Evidence that neither side can rewrite | operator-signed, chained envelopes; control-plane countersigned ingest and checkpoints | `test_ingest_rejects_forgery_forks_and_cross_operator_submissions`, `test_evidence_store_is_append_only_and_tampering_is_detected` |
| Selective disclosure | salted per-field commitments; withheld fields stay provable | `test_disclosure_reveals_only_allowed_fields_and_verifies`, `test_live_query_discloses_scope_only_with_verifiable_proofs` |
| Decision pathway traceability | signed `refs`: decision → certificate, policy; ← human review, incident | `test_trace_shows_the_signed_pathway_and_withholds_out_of_scope_content` |
| Regulatory mapping and compliance alignment | [`config/regulatory_map.toml`](config/regulatory_map.toml): 47 frameworks, 106 requirements, 43 pathway rules and 10 industry profiles. Covers AI, healthcare, medical devices, finance, manufacturing, pharma, automotive, logistics and robotics, energy, and employment | `test_compliance_finds_exactly_the_planted_gaps_in_both_views`, `test_regulatory_map_covers_the_regulated_industries`, `test_rule_kinds_across_regimes` |
| Operator-hosted mode: companies keep their data, the control plane holds only seals | evidence node on operator premises; single-use, key-bound disclosure tokens; node-signed fulfilment; regulator-signed findings | `test_control_plane_holds_no_content_of_a_hosted_operation`, `test_tokens_are_bound_single_use_and_bounded_by_the_signed_grant`, `test_node_cannot_substitute_content`, `test_operator_withholding_a_sampled_record_is_itself_a_finding` |
| Certification agreement enforced: the evidence node must be reachable at all times (signed custody challenges on a schedule; unreachable means suspended); non-disclosure is a violation that revokes the certificate | `aiqf cp serve --probe-seconds 60`; `POST /v1/nondisclosures`; `GET /v1/violations` | `test_an_unreachable_evidence_node_takes_the_certificate_out_of_active_status`, `test_a_node_that_lost_sealed_evidence_is_a_custody_violation`, `test_records_missing_from_a_live_query_are_a_violation`, `test_refusing_an_authorised_token_is_a_violation`, `test_the_service_monitors_evidence_nodes_on_a_schedule` |
| Platform certification (QAAPI Certified): Live-Audit Ready / Verified Compliant per framework, signed, continuously re-evaluated, publicly verifiable | operator-signed access commitment; `POST /v1/operations/{id}/certificate`; `GET /v1/public/certificates/{id}`; regulator compliance attestations for operator custody; `scripts/verify_certificate.py` | `test_certificates_certify_exactly_what_the_evidence_supports`, `test_revoking_the_regulators_grant_suspends_and_a_new_grant_reinstates`, `test_operator_withholding_from_an_audit_suspends_its_certificate`, `test_hosted_operation_becomes_verified_compliant_only_on_a_regulators_attestation`, `test_standalone_verifier` |
| What a grant lets a regulator assess | `GET /v1/grants/{id}/coverage` | `test_grant_coverage_tells_both_parties_what_a_grant_lets_the_regulator_assess` |
| Unannounced random audits | sample fixed by the regulator's nonce plus a deterministic signature over the frozen population; re-derivable | `test_random_audit_is_unannounced_reproducible_and_finds_planted_gaps` |
| Real T=0 receipts connected | `OperatorConnector.sync_receipts` | `test_real_t0_receipts_flow_into_the_control_plane_with_their_pathway` |

```bash
aiqf cp init --db artifacts/cp.db && rm artifacts/cp.db && aiqf cp demo --db artifacts/cp.db
aiqf cp serve --db artifacts/cp.db     # console: http://127.0.0.1:8100/console
aiqf node serve                        # the hosted operator's evidence node (content stays here)
aiqf regulator audit                   # unannounced audit of the hosted operation, verified client-side
aiqf regulator attest && aiqf operator certify   # regulator-verified compliance, then re-certification
python scripts/verify_certificate.py cert.json --control-plane-key cp.pem
```

Design, protocol, trust model and limitations: [docs/controlplane/architecture.md](docs/controlplane/architecture.md).

## What the evidence shows, and what it does not

Three distinctions are kept explicit throughout the code, tests and documentation:

1. **SeaweedFS is not MinIO.** The object-storage tests run against **both**, as separate CI jobs and separate evidence artifacts. A pass on one says nothing about the other. MinIO is built from its pinned upstream source release (`infra/minio/Dockerfile`), because no freely pullable MinIO image exists any more: the pinned quay.io tag returned 401 in CI, and the Docker Hub repository is gone.
2. **SQL parity is not engine equivalence.** `test_same_results_as_local_engine` shows that Trino and the DuckDB stand-in return the same results for *the platform's quality queries, on this data, with this configuration*. It does not show that the engines are interchangeable. Differences the queries deliberately avoid include implicit type coercion, NULL ordering, integer division, timestamp precision and approximate aggregates.
3. **Drift detection is not model degradation.** Input distribution shift (PSI) and performance degradation (AUC on labelled outcomes) are separate signals with separate consequences:
   - A shift alone has status *investigate* and opens a watch-level issue.
   - Degradation needs statistical evidence: the AUC confidence bound below the gate, or a persistent breach.
   - On the synthetic estate all three scenarios shift, but only healthcare also degrades, and a test asserts exactly that.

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

**Local, no Docker (about 10 seconds):**

```bash
pip install -e ".[dev]"
aiqf init-secrets   # generates every credential; nothing ships with a default
aiqf build          # data → gated models (incl. fairness) → scoring → quality → oversight → evidence → dashboard
pytest              # 198 tests (+14 live Trino tests with -m trino)
make serve          # API on 127.0.0.1:8000 with the generated hashed keys: /docs · /review · /dashboard
```

**Full stack (PostgreSQL, MinIO built from source, 2-node Trino with TLS and auth, API):**

```bash
make up                         # or: make up-seaweedfs for the alternative S3 store (not MinIO)
make quality-trino              # every quality check, executed by Trino across both sources
make test-trino                 # federation, parity, pushdown, masking, auth, Parquet I/O, resource groups
make e2e                        # Playwright against the API container
```

Optional profiles: `--profile bi` (Apache Superset; checked by `scripts/check_superset.py`) and `--profile orchestration` (Apache Airflow; checked by `scripts/check_airflow_log.py`).

**Try the governed API** (keys come from `secrets/api_keys.local.json`; the server stores only hashes):

```bash
KEY() { python3 -c "import json;print(json.load(open('secrets/api_keys.local.json'))['$1']['key'])"; }
curl -s localhost:8000/v1/healthcare/predict -H "X-API-Key: $(KEY analyst)" -H 'Content-Type: application/json' -d '{"records":[{"entity_id":"E1","age":88,"length_of_stay":21,"prior_admissions_12m":6,"comorbidity_index":9,"medication_count":22,"followup_scheduled":0,"discharge_disposition":"skilled_nursing"}]}'
# → "decision": "pending_human_review", "approval_request_id": "apr-…"
curl -s localhost:8000/v1/roadmap/brief -H "X-API-Key: $(KEY executive)"    # executive brief (Markdown)
curl -s localhost:8000/v1/audit/verify  -H "X-API-Key: $(KEY auditor)"
```

## Security model

| Layer | Control | Verified by |
|---|---|---|
| Credentials | `aiqf init-secrets` generates every password, key and secret. No defaults exist, and Compose refuses to start without them | `docker compose config` fails without `.env` |
| API | Hashed keys (`AIQF_API_KEYS_FILE`), expiry, role validation. The service **refuses to start without keys**. Demo keys exist only under an explicit `AIQF_AUTH_MODE=demo` and are reported on `/health` | `tests/test_security.py`; CI checks the container fails closed and rejects `demo-analyst` |
| Trino | TLS on 8443 with a private CA-signed certificate; bcrypt password file; shared secret between nodes. Plain HTTP is not published | `test_wrong_password_is_rejected`, `test_certificate_from_another_ca_is_refused`, `test_plaintext_http_is_not_exposed` |
| Data access | Default-deny rules, column masks, restricted demographic attributes, read-only PostgreSQL role | `test_access_denied_outside_role`, `test_evaluation_attributes_are_restricted` |
| Execution | T=0 gate (certification, authority with scope, policy lock, admissibility) with signed receipts and replay; certification private key never in the image; the API refuses to start without a receipt key | `tests/test_execution_control.py`; CI replays a live receipt from the container |
| Network | Every published port binds to 127.0.0.1 | `docker-compose.yml` |

Still demo-grade, and listed as gaps in the risk assessment: a single-host secrets directory instead of a secrets manager, a private CA instead of organisational PKI, and API keys instead of SSO/OIDC.

## Trino capabilities demonstrated

| Capability | Implementation | Verified by |
|---|---|---|
| Federated SQL | Consistency control and outcome KPIs join PostgreSQL with Parquet on S3 | `test_federated_join_spans_two_connectors` |
| Connector architecture | `postgresql` and `hive` (native S3, file metastore) catalogs; one file per extra source | `infra/trino/etc/catalog/` |
| Distributed processing | Coordinator plus worker, distributed join fragments | `test_cluster_has_coordinator_and_worker` |
| Query optimisation | Predicate and projection pushdown, `ANALYZE` statistics, join distribution | `test_filter_is_pushed_down_to_postgres` |
| Security controls | TLS + password authentication, shared node secret, default-deny access control, column masks, env-injected secrets, read-only DB role | `test_wrong_password_is_rejected`, `test_column_masking_for_executives`, `test_access_denied_outside_role` |
| Production monitoring | `system.runtime.*`, resource groups by source and user, `aiqf monitor-trino` | `test_resource_groups_route_by_source` |

Details: [`docs/trino-runbook.md`](docs/trino-runbook.md). SQL skills on show (joins, CTEs, window functions, named windows, subqueries, anti-joins, aggregations): [`src/aiqf/quality.py`](src/aiqf/quality.py) and [`sql/trino/02_showcase_queries.sql`](sql/trino/02_showcase_queries.sql).

## Repository layout

```
config/policies.toml          policy-as-code: gate thresholds, DQ tolerances, risk tiers, role permissions
config/pathways.toml          policy-as-code: resolution pathways, SLAs, closure authority
config/policy.lock.json       approved hash of the policy files (`aiqf policy lock --by <approver>`)
src/aiqf/
  scenarios.py                the three industry scenarios and their data contracts
  datagen.py                  synthetic enterprise estate with planted defects
  backend.py                  TrinoBackend / LocalBackend (same catalogs, same SQL)
  quality.py                  data quality, anomaly, recurring-defect, degradation vs. distribution-shift, fairness SQL
  ml.py                       training on validated data, release gate, PSI, AUC intervals, model cards, monitoring
  fairness.py                 group fairness metrics with corrected bootstrap intervals and minimum group sizes
  security.py · bootstrap.py  hashed API keys (fail closed) · generation of every stack credential and signing key
  control/                    T=0 execution gate: certification, policy lock, signed receipts, replay
  governance/ledger.py        append-only hash-chained audit ledger + approval workflow (SoD)
  governance/evidence.py      per-scenario regulatory evidence packs
  api/app.py                  governed FastAPI service; static/review.html, static/dashboard.html
  reporting.py                executive KPIs (federated SQL) → dashboard
  resolution.py               finding → pathway determination, issue lifecycle, roadmap scheduling, executive brief
  pipeline.py · cli.py        orchestration used by the CLI, CI and Airflow
  infra.py · objectstore.py   generated DDL; dependency-free SigV4 uploader for any S3 store
infra/trino/                  coordinator/worker config (TLS, auth), catalogs, rules.json, resource groups, cert script
infra/minio/                  MinIO built from its pinned source release
infra/superset/ · airflow/    Superset start-up + Trino registration · Airflow image
infra/postgres/               roles + generated tables
sql/trino/                    generated lake DDL + showcase queries
airflow/dags/                 daily governed-data DAG
tests/ · e2e/ · scripts/      pytest suites · Playwright browser tests · Superset / Airflow integration checks
docs/                         architecture, governance & risk assessment, Trino runbook, Superset
```

## Next phase

Release 0.1 is limited to the functioning platform, its security controls and the evidence supporting the release ([release notes](docs/release/RELEASE_NOTES_v0.1.0.md)). Future plans are tracked separately and are not part of this release.

## Verification status

**Release 0.1.0 candidate:** [release notes](docs/release/RELEASE_NOTES_v0.1.0.md) · [threat model](docs/assurance/threat-model.md) · [release assurance](docs/assurance/release-assurance.md) · [visual evidence](docs/img/release-0.1/) (captured from the running deployment, with a hash manifest).

| Component | Evidence | Status |
|---|---|---|
| Unit / API / SQL / governance / execution / crypto / resilience / security tests | `pytest` (198) in CI | ✅ [run](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013887) |
| Static analysis + dependency audit | CI `security` job (bandit medium+ gate, pip-audit) | ✅ |
| Model release gate; generated diagrams and DDL match their sources | CI `model-gate` | ✅ |
| Container: non-root, read-only FS, models/trust not writable, unsafe key refused, live receipt replay | CI `e2e` | ✅ |
| Playwright (7 tests) + diagram overflow check (9 diagrams) against the container | CI `e2e` | ✅ |
| Trino 476 on **MinIO** (built from source) and, separately, **SeaweedFS** | CI `trino-integration`, 14 tests each | ✅ [run](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013894) |
| Superset → Trino; Airflow DAG with asserted task outcomes | CI `integrations` | ✅ [run](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013891) |
| Atomic execution (TOCTOU), replay protection, crash-before-commit | `test_atomic_execution.py`, `test_security_closure.py` | ✅ |
| Security review findings F1-F3 (permissions, revocation rollback, backup self-trust) | closed, mutation-checked regression tests | ✅ [threat model §9](docs/assurance/threat-model.md#9-security-review-findings-closure) |
| Backup → revocation → restore drill on the hardened deployment (INV-1) | recorded output + screenshots 06-08 | ✅ |
| Power loss during COMMIT, HA, scale, HSM/KMS, external chain anchoring, real data | not tested / not implemented | ❌ not established |

All data is synthetic. Fairness and performance results demonstrate method, not real-world validation. Thresholds and regulatory mappings are illustrative engineering interpretations, not legal or compliance advice. This is an advanced prototype / release-candidate foundation, not a production system.

## Licence

[MIT](LICENSE). Third-party components keep their own licences. In particular, MinIO is built from its upstream source inside the Docker image (`infra/minio/Dockerfile`) and is licensed under the GNU AGPL v3. It is a separate program used at runtime, not part of this repository's code.
