# AI Governance & Risk Assessment

**System:** Enterprise Data Intelligence & AI Quality Fabric (`aiqf`) · **Version:** 0.1 · **Status:** Portfolio reference implementation on synthetic data

This assessment follows the structure of the **NIST AI Risk Management Framework** (Govern, Map, Measure, Manage). It maps controls to **ISO/IEC 42001** (AI management systems) and to the **EU AI Act** risk tiers, and adds the sector rules for each scenario. Every control named here is implemented and tested in this repository, and each one links to the code and the test that prove it. Items that are *not* implemented are listed in [§7 Gaps](#7-known-gaps-and-remediation-plan). The document does not claim certification or legal compliance. It shows how those obligations translate into engineering controls.

---

## 1. Scope and system inventory

| ID | Use case | Decision supported | Who is affected | Risk tier (policy) | Human oversight |
|---|---|---|---|---|---|
| AI-HC-01 | 30-day readmission risk | Prioritise discharge follow-up calls | Patients | **High** | Clinician approves every score ≥ 0.65 before action |
| AI-FIN-01 | Transaction fraud risk | Hold / release a transaction for analyst review | Account holders | **High** | Analyst approves every score ≥ 0.75 before action |
| AI-MFG-01 | Supplier lot defect risk | Prioritise incoming inspection | Suppliers, downstream customers | **Limited** | Scores ≥ 0.70 are flagged for inspection; the inspector decides the outcome |

Tiers and thresholds are policy-as-code in [`config/policies.toml`](../../config/policies.toml). The SHA-256 of that file is stamped into every evidence pack, so an auditor can confirm which policy version produced a decision.

**Out of scope for all three models:** fully automated adverse decisions (denying care, closing accounts, rejecting a supplier); use outside the training population or time window. This is recorded in each model card under `out_of_scope`.

## 2. Govern: accountability and policy

| Control | Implementation | Evidence |
|---|---|---|
| Documented policy, versioned | `config/policies.toml` (gate thresholds, DQ tolerances, tiers, role permissions) | policy hash in `reports/evidence/evidence_*.json` |
| Role-based access (API) | `analyst`, `service`, `reviewer`, `auditor` roles; permissions in `[access]` | `tests/test_api.py::test_authentication_and_authorisation` |
| Role-based access (data) | Trino file-based access control, default-deny, per-role table rules | `infra/trino/etc/rules.json`; `tests/test_trino_integration.py::test_access_denied_outside_role` |
| Segregation of duties | Requester can never approve their own request, even when holding the reviewer role | `governance/ledger.py::Ledger.decide`; `test_risk_tiered_routing_and_human_approval` (HTTP 409) |
| Named accountable owner | Each facility, merchant and supplier carries an `accountable_owner` in master data; recurring-defect alerts route to them | `pg.ops.org_units`; dashboard risk register |
| Least privilege for engines | PostgreSQL `trino_reader` is a read-only login; credentials are injected from the environment (`${ENV:…}`) | `infra/postgres/01_roles.sh`; `tests/test_infra.py::test_no_secrets_in_catalog_files` |

## 3. Map: context and impact

| Scenario | Primary harm if wrong | Secondary harm | Sector reference |
|---|---|---|---|
| Healthcare | False negative: a high-risk patient gets no follow-up, so a readmission or adverse event follows | False positive: clinician workload, alert fatigue | HIPAA Security Rule §164.312(b) audit controls; FDA CDS guidance (clinician can independently review the basis) |
| Finance | False positive: a legitimate customer is blocked (consumer harm, complaints) | False negative: fraud loss | SR 11-7 (effective challenge, ongoing monitoring, outcomes analysis); EU AI Act Annex III context |
| Manufacturing | False negative: a defective lot reaches production (scrap, recall, field failure) | False positive: inspection cost, supplier friction | ISO 9001 §8.4; IATF 16949 §8.4.2.4 supplier monitoring; 8D / CAPA |

## 4. Measure: what is tested, and the thresholds

### 4.1 Model release gate (CI blocks the release on failure)

| Metric | Threshold | Rationale |
|---|---|---|
| Holdout AUC | ≥ 0.70 | Minimum useful discrimination for triage |
| Brier score (prevalence-corrected) | ≤ 0.20 | Scores must be usable as probabilities |
| Max feature PSI, train vs holdout | ≤ 0.25 | Release is blocked if the evaluation population has already shifted |
| Evaluation rows | ≥ 200 | Guards against a gate passed on a trivial sample |

The split is time-based: train on the first 60% of days, gate on the next 20%. A random split would leak future information. The gate runs in `ml.evaluate_gate`, in the CI job `model-gate` (`aiqf gate` exits non-zero on failure), and at Docker build time, so an image cannot ship a gated-out model. At runtime the API also refuses to serve a model whose card says `passed: false` (HTTP 503).

### 4.2 Data quality controls (run on Trino against live sources)

| Dimension | Check | Tolerance | Blocking? |
|---|---|---|---|
| Completeness | null rate per feature | ≤ 3% | no, alert |
| Validity | range per feature, domain per category | ≤ 1% | training excludes the invalid rows |
| Uniqueness | duplicate business keys | ≤ 0.5% | yes, in the Airflow DAG |
| Consistency | record → master data; **prediction → record (federated pg × lake)** | 0 | yes |
| Anomaly | daily volume z-score vs trailing 28 days | \|z\| ≤ 3 | no, alert |
| Recurring defect | unit's rolling 4-week event rate vs 2× enterprise baseline | none flagged | no, routes to the owner |
| Model | weekly AUC vs gate and vs first window; drift PSI | gate values | no, escalates to model risk |

### 4.3 Runtime input contract

Every API record is checked against the scenario contract (ranges, categorical domain, **no undeclared fields**). A rejection returns HTTP 422 and is audited. The audit entry records the *location and reason* of the violation but **never the submitted value**, so a stray identifier such as an SSN sent by a client never lands in the log (`test_input_contract_rejects_and_audits`).

### 4.4 Results on the synthetic estate (latest build)

| | Healthcare | Finance | Manufacturing |
|---|---|---|---|
| Holdout AUC (gate) | 0.74 ✅ | 0.77 ✅ | 0.78 ✅ |
| Drift detected (injected measurement change) | comorbidity_index | device_risk_score | cpk |
| Recurring-defect unit detected (injected) | FAC-007 | MER-007 | SUP-007 |
| Volume anomaly detected (injected replay) | ✅ | ✅ | ✅ |
| Orphaned predictions (injected) | 0 | **3, consistency control fails** | 0 |

Every defect injected into the synthetic data was detected. Unit and integration tests assert this, so detection cannot regress unnoticed.

## 5. Manage: risk register

Likelihood (L) and impact (I) are scored 1–5. Inherent rating = L × I before controls.

| ID | Risk | Scn | L | I | Inh. | Controls (code) | Residual | Owner |
|---|---|---|---|---|---|---|---|---|
| R1 | Model acts on a high-risk case without human judgement | HC, FIN | 4 | 5 | 20 | Risk-tier routing to `pending_human_review`; approval queue; SoD; mandatory rationale (`api/app.py`, `ledger.py`) | **Low** | Clinical / fraud ops lead |
| R2 | Upstream measurement change silently degrades the model | all | 4 | 4 | 16 | Two separate signals: distribution shift (PSI, status *investigate*, `quality.distribution_shift_sql`) and degradation on labelled outcomes with statistical evidence (AUC confidence bound or persistence vs. gate / holdout baseline, `quality.performance_degradation_sql`); a shift alone never declares the model failed | **Medium**: weekly cadence; outcome labels lag, so degradation is evidenced later than a shift | Model risk |
| R3 | Bad or duplicate source data trains or scores the model | all | 4 | 4 | 16 | `ml.validate_for_training` drops duplicates and out-of-contract rows; lineage counts in the model card; DQ suite | **Low** | Data owner |
| R12 | Default or shared credentials reach a deployment | all | 3 | 5 | 15 | No defaults exist: `aiqf init-secrets` generates all credentials; API fails closed without keys; demo mode only when explicitly selected and reported on `/health`; CI asserts the container refuses to start without keys and rejects demo keys | **Low** | Platform team |
| R13 | An action is released without proven authority, certification or policy integrity (logs would only show it afterwards) | all | 3 | 5 | 15 | T=0 execution gate: certification (signed certificate, artifact hash, expiry), authority (role, scope, segregation of duties), policy lock, admissibility with governance-derived runtime constraints; every release and refusal gets a signed, chained, replayable receipt in a separate store ([execution control](execution-control.md)) | **Low**: keys on disk rather than in an HSM/KMS; chain head not externally anchored (G3) | Platform team + Internal audit |
| R4 | Decision trail altered after the fact | all | 2 | 5 | 10 | Append-only triggers + SHA-256 hash chain; `/v1/audit/verify`; tamper test | **Low**: a privileged DB admin can still rewrite the *entire* chain. See G3 | Internal audit |
| R5 | Sensitive identifiers exposed to broad audiences | HC, FIN | 3 | 4 | 12 | Trino column masks (hashed IDs, age bands) for `exec_analyst` and `superset`; audit table denied | **Low** | Data protection officer |
| R6 | Predictions reference records that were purged or corrected upstream | FIN | 3 | 3 | 9 | Federated anti-join control (blocking in Airflow) | **Low** | Data owner |
| R7 | Analytical workloads starve operational dashboards | all | 3 | 3 | 9 | Trino resource groups with per-source selectors and concurrency limits | **Low** | Platform team |
| R8 | Recurring supplier / merchant / facility issue unnoticed | all | 3 | 4 | 12 | Rolling-window recurring-defect detection with named owner | **Low** | Quality / risk owner |
| R9 | Unfair performance across patient or customer groups | HC, FIN | 3 | 5 | 15 | Group fairness (selection ratio, TPR and FPR gaps) with Bonferroni-corrected bootstrap intervals and minimum group sizes, in the release gate and in production monitoring; `fairness_review` pathway; attributes restricted and never model inputs (`fairness.py`, [method](fairness-evaluation.md)) | **Medium**: demonstrated on synthetic attributes only; low power for TPR on small groups; real deployment needs legal review and real data | Responsible AI lead |
| R10 | Unreviewed model or code reaches production | all | 3 | 4 | 12 | CI gate, Docker build-time gate, runtime refusal, branch CI on every push | **Low** | Engineering lead |
| R11 | Flaky automated tests erode confidence and hide regressions | platform | 3 | 2 | 6 | JUnit ingested into `lake.quality.test_results`; flaky-test ranking on dashboard | **Low** | QA lead |

## 6. Human oversight design

1. The model scores a case. If the score is at or above the scenario threshold and the tier is **high**, no action is taken automatically. The API returns `pending_human_review` with an approval request ID.
2. A reviewer opens the request in the **review console** (`/review`). The console shows the score, model version and requester.
3. The reviewer must enter a rationale (minimum 10 characters) and approve or reject. The API refuses the decision when:
   - the reviewer is the requester (segregation of duties), or
   - the role lacks `approve` (for example auditors or analysts), or
   - the request has already been decided.
4. Each step appends a hash-chained audit event: `prediction.made`, `approval.requested`, `approval.approved` or `approval.rejected`, and `governance.violation`.
5. **Overrides are measured.** Reviewer rejections of model recommendations appear on the executive dashboard. A rising override rate is an early signal of model or data problems.

## 6a. Resolution governance: from finding to closure

Detection without a route to resolution is not a control. Every finding opens an issue in the register (`src/aiqf/resolution.py`). The engine *determines*:

1. the **pathway** (8D/CAPA, clinical RCA, merchant review, SR 11-7 model review, data change reconciliation, data integrity remediation, ingestion incident);
2. the **severity**, from evidence × risk tier;
3. the **closure authority**: Executive Risk Committee for critical issues in high-risk scenarios;
4. **containment and corrective-action SLAs**;
5. a **recommended option** for each decision point, with its rationale;
6. any **dependencies** on other issues.

The pathways themselves are policy-as-code (`config/pathways.toml`). Their flowcharts are [generated from that file](decision-pathways.md), so the documentation cannot drift from what the engine enforces.

| Control | Implementation | Evidence |
|---|---|---|
| Decision rights by stage | Stage decisions need `resolve`; critical closure needs `signoff` | `test_decision_controls_and_full_lifecycle`, `test_issue_decisions_enforce_authority_through_the_api` |
| Segregation of duties at closure | Sign-off actor ≠ preceding decision-maker | same tests (`segregation`) |
| Escalation | A `not_confirmed` / `unclear` outcome raises severity to critical and the authority to executive level | `test_escalation_raises_severity_and_authority` |
| Recommendation accountability | Each decision records whether it followed the recommendation; adoption rate is reported to executives | `followed_recommendation`, dashboard tile |
| Time-bound resolution | Containment and correction SLAs; overdue decisions re-forecast and flagged | `test_roadmap_schedule_overdue_and_dependencies` |
| Traceability | `issue.opened`, `issue.decision`, `issue.escalated` events in the hash chain; issues in every evidence pack | `reports/evidence/*.json` → `issue_resolution` |

## 6b. Execution control at T=0

Governance records (ledger, approvals, evidence packs) show what happened. The [execution gate](execution-control.md) decides whether it may happen. Certification, authority, policy integrity and admissibility are proven *before* any prediction, approval or issue decision is released. Every outcome yields an Ed25519-signed, hash-chained decision receipt that replays independently of application logs. Governance decisions are enforced as runtime conditions: for example, "suspend auto-clear" on a model review is applied to every later decision until the issue closes.

## 7. Known gaps and remediation plan

| ID | Gap | Plan |
|---|---|---|
| G1 | Fairness evaluated on **synthetic** attributes only; small groups give low power for TPR | Real deployment: evaluate on governed real attributes under legal review, choose binding metrics per use case, size monitoring windows for power |
| G2 | **Partly closed.** Done: hashed API keys with fail-closed startup; Trino TLS + password authentication + shared secret; generated credentials with no defaults. Remaining: SSO (OIDC) instead of API keys and a password file; organisational PKI instead of the private CA; a secrets manager instead of a single-host `secrets/` directory | Integrate the organisation's IdP and PKI; move `secrets/` into Vault / cloud KMS |
| G3 | A DB superuser could rebuild the whole hash chain | Periodically anchor the head hash externally (WORM object lock or signed timestamp) |
| G4 | Monitoring is batch (weekly windows) | Stream predictions to Kafka; Trino Kafka connector for near-real-time windows |
| G5 | Model explainability is global (coefficients) | Add per-decision reason codes (top contributing features) to each approval request |
| G7 | Pathway SLAs and durations are illustrative defaults | Calibrate against historical CAPA, incident and model-change cycle times |
| G6 | **Closed.** No freely pullable MinIO image exists (the pinned quay.io tag returned 401 in CI; the Docker Hub repository is gone), so MinIO is built from its pinned source release. The integration suite runs on MinIO **and** SeaweedFS as separate jobs, and a pass on one is not evidence for the other | Keep both jobs. Track MinIO's licensing and distribution changes before production use |

## 8. Evidence index

| Evidence | Location | Produced by |
|---|---|---|
| Model cards (metrics, lineage hash, gate, references) | `artifacts/models/<scenario>/model_card.json` | `aiqf build`, CI `model-gate` artefact |
| Evidence pack per scenario | `reports/evidence/evidence_<scenario>.json`, `GET /v1/evidence/{scenario}` | pipeline, API |
| Audit chain verification | `GET /v1/audit/verify` | API |
| Data-quality results history | `lake.quality.quality_results` | pipeline, Airflow |
| Test results history | `lake.quality.test_results` | CI JUnit → `aiqf ingest-junit` |
| Issue register, decisions, roadmap | `/v1/issues`, `/v1/roadmap`, `reports/executive_brief.md`, `lake.quality.resolution_roadmap` | resolution engine |
| Trino query history and resource groups | `system.runtime.queries`, `aiqf monitor-trino` | Trino |
