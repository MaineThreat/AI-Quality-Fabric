# Release assurance report

**Release candidate:** `claude/upbeat-shannon-94j58v` @ `b0d3f7f` and later documentation commits
**Date:** 2026-11-27
**Scope:** source code, configuration, SQL, tests, CI/CD, governance controls and documentation

This report records how the release was checked, not just whether the tests pass. It has four parts:

1. what was verified, and where the evidence is;
2. what an independent review found, and how each finding was resolved;
3. how the five pre-release priorities and three technical distinctions were addressed;
4. what is still **not** established.

---

## 1. Method

| Activity | How | Evidence |
|---|---|---|
| Independent code review | A full-branch review (initial commit → HEAD) at high effort, run as a separate review process rather than by the author re-reading their own work. It covered correctness, concurrency, security, CI semantics and documentation claims | Findings in §3 |
| CI on GitHub (not a local runner) | Three workflows on every push: `ci`, `trino-integration` (matrix MinIO / SeaweedFS), `integrations` (Superset, Airflow) | Run links in §2 |
| Local end-to-end verification | Full compose stack with MinIO built from source; the integration, browser, Superset and Airflow checks run against it | Commands in §2 |
| Negative testing | Wrong password, untrusted CA, plaintext HTTP, unauthenticated audit writes, concurrent double decisions, concurrent ledger writers, malformed key files, empty source tables | Tests named in §3 |

## 2. Evidence

### GitHub Actions (retained artifacts: JUnit, object-store image and version, cluster health, Superset and Airflow outputs; retention 90 days)

| Workflow | Commit | Run | Result |
|---|---|---|---|
| `ci`: lint, 78 unit/API tests (98 after the review fixes), model gate, container fail-closed, demo key rejected, 4 Playwright tests | `b245fbb` | [46073544042](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46073544042) | ✅ success |
| `trino-integration`: **MinIO** RELEASE.2025-04-22T22-12-26Z (built from source) | `b245fbb` | [46073544117](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46073544117) | ✅ success (job "Trino on minio") |
| `trino-integration`: **SeaweedFS** 3.80 | `b245fbb` | [46073544117](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46073544117) | ✅ success (job "Trino on seaweedfs") |
| `integrations`: Superset and Airflow | `b245fbb` | [46073544142](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46073544142) | ✅ success, but see note ¹ |
| all three, after the review fixes | `b0d3f7f` | ci [46075993781](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46075993781) · trino [46075993616](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46075993616) · integrations [46075993544](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46075993544) | ✅ all three success (authoritative: `pipefail` active) |

¹ Before the review, workflow steps ran without `pipefail`, so `check | tee` could not fail a job. The `b245fbb` Airflow result is therefore not conclusive on its own. The `b0d3f7f` runs are the authoritative evidence, and the same check was also run locally (below).

### Local verification on the hardened stack (MinIO built from source, Trino with TLS and auth)

| Check | Result |
|---|---|
| `pytest -m trino` against MinIO | 14 / 14 passed |
| `pytest -m trino` against SeaweedFS | 13 / 13 passed (before the attribute-restriction test was added) |
| Playwright (`e2e/ui.test.mjs`) against the API container with hashed production keys | 4 / 4 passed (also 5 consecutive runs earlier) |
| `scripts/check_superset.py` | passed: federated queries via SQL Lab; IDs masked (`ENC-…`); audit table and demographic attributes denied |
| `airflow dags test` + `scripts/check_airflow_log.py` | every task outcome as expected; the only failure is the designed blocking control, on the planted federated consistency defect |
| Audit trail across API re-creation | 69 events, identical head hash, before and after `--force-recreate` |

## 3. Review findings and disposition

The review reported 11 important findings and 12 minor ones. Verifying one fix surfaced one more (★). **All 24 are fixed.** Where a defect is testable, a regression test now guards it.

| # | Sev | Area | Finding | Resolution | Guarded by |
|---|---|---|---|---|---|
| 1 | High | API / audit | An unauthenticated caller could write `input.rejected` events (body validation ran before auth) | Authenticate in the validation handler; return 401 with no ledger write | `test_unauthenticated_malformed_request_cannot_write_to_the_audit_ledger` |
| 2 | High | Governance | An approval or issue stage could be decided twice under concurrency | Read-check-write in one locked transaction; guarded `UPDATE … WHERE status/stage` with a rowcount check | `test_an_approval_cannot_be_decided_twice_concurrently`, `test_concurrent_decisions_on_one_stage_are_serialised` |
| 3 | High | Audit integrity | Two processes on one DB could fork the hash chain; issue IDs could collide | `BEGIN IMMEDIATE` write lock + WAL; IDs allocated under the lock | `test_two_writers_on_one_database_keep_the_chain_intact` |
| 4 | High | CI | `cmd \| tee` without `pipefail`: the model gate and the Airflow check could never fail a job | `defaults.run.shell: bash` in every workflow | `test_workflow_and_compose_files_are_valid_yaml` (asserts the default) |
| 5 | High | Deployment | The API in compose used a build-time ledger, separate from Airflow's, and lost its audit trail on re-creation | Mount `./artifacts` and `./data`; set the ledger, model and data paths | local re-creation check (§2) |
| ★ | High | Deployment | `docker compose up` re-ran the bootstrap, which **deleted the governance DB**: every restart wiped the audit trail | `aiqf build --if-missing` in compose; a full rebuild is now an explicit act | `test_build_if_missing_never_wipes_an_existing_audit_trail` |
| 6 | High | Resolution | Escalation kept the old SLA deadlines | Tighten to the critical SLA from the escalation time | `test_escalation_tightens_deadlines_to_the_critical_sla` |
| 7 | High | Secrets | `init-secrets --force` left a keystore Trino could no longer open, and stale PostgreSQL roles | Remove the stale keystore; print the required `down -v` | docstring + CLI message |
| 8 | High | Resolution | Master-data gaps were described and remediated as orphaned predictions | Separate evidence kind, rationale and pathway option | `test_master_data_gap_is_not_treated_as_orphaned_predictions` |
| 9 | High | Resolution | A gate failure and weekly degradation shared a fingerprint, so one overwrote the other's evidence | Distinct subjects | `test_gate_failure_and_degradation_are_separate_issues` |
| 10 | High | Quality | An empty source table crashed the whole run (NULL sums) | `COALESCE` + `_count()`; empty source reported as a failed check | `test_empty_source_table_is_reported_not_a_crash` |
| 11 | High | Fairness | Records without attributes formed a pseudo-group `"nan"` that could block a release | Excluded and reported as `excluded_missing` | `test_missing_attributes_are_excluded_not_a_pseudo_group` |
| 12 | Low | API | `limit=-1` bypassed the 1000-row cap | `Query(ge=1, le=1000)` | `test_audit_listing_limit_is_bounded` |
| 13 | Low | Fairness | The issue headline used the first failing group, not the worst | Largest disparity selected | covered by `test_full_build_opens_issues_for_every_planted_problem` |
| 14 | Low | Seed data | Human approvals were seeded for the limited-tier scenario | Only `human_review` decisions seeded | `test_only_high_tier_scenarios_have_human_approvals` |
| 15 | Low | Audit | Ledger roles were hard-coded (`system`, `reviewer`) | The caller's role is passed through | `test_roles_are_recorded_as_given`, `test_approval_events_carry_the_callers_real_role` |
| 16 | Low | KPIs | The production window included the last holdout day | `>` instead of `>=` | (definition aligned with `ml.score_and_monitor`) |
| 17 | Low | QA analytics | The flaky-test window ranked runs by ID text | Ranked by run time | (SQL) |
| 18 | Low | Secrets | The docstring claimed 0600 for a file written as 0644 | Docstring corrected; single-host limitation recorded as gap G2 | n/a |
| 19 | Low | Airflow | Only some consistency failures blocked downstream | Block on every consistency and uniqueness failure | Airflow CI check |
| 20 | Low | Security | Malformed key files raised raw exceptions; duplicate hashes were silently merged | Validated, with clear `ConfigurationError`s | `test_malformed_key_files_fail_with_a_clear_error` (5 cases) |
| 21 | Low | Workload | `ml_service` was captured by the pipeline selector | User selector moved before the source selectors | `test_user_selectors_precede_source_selectors_in_resource_groups` |
| 22 | Low | CI | The readiness wait could not fail the job | Exits non-zero, with logs | workflow |
| 23 | Low | API | `/metrics` was public | Requires the `audit` permission | `test_evidence_and_model_card` |

Other defects found during this phase, before the review:

- a dashboard JavaScript error (stale variable) that was **caught by the Playwright test in CI**;
- an uncorrected multiple-comparison false alarm in the first fairness implementation (§4);
- a startup race in the cluster test;
- a CA-trust override by environment variables in the Trino client;
- an incorrect MinIO commit pin, caught by the pin check itself.

## 4. Pre-release priorities

| Priority | Status | How |
|---|---|---|
| **Critical: MinIO not verified** | ✅ Verified | No freely pullable MinIO image exists any more: the pinned quay.io tag returned 401 **in GitHub CI**, and the Docker Hub repository is gone. MinIO is therefore built from its pinned source release with a verified commit (`infra/minio/Dockerfile`). Parquet behaviour is proven by two probes: uploads are byte-identical in the store, and Trino writes Parquet whose raw objects are valid Parquet and read back exactly. Locally 14/14; in CI the MinIO job passed |
| **Critical: demo credentials** | ✅ Removed from the default path | `aiqf init-secrets` generates everything; the API keeps hashed keys only and fails closed; demo mode is explicit and reported; Trino uses TLS + bcrypt passwords + a shared secret; ports bind to loopback. CI asserts the fail-closed start and the rejection of demo keys |
| **High: GitHub Actions not executed** | ✅ Executed | Run links in §2; artifacts retained for 90 days. The first real runs found five defects that local runs had not (YAML scalar, unpullable MinIO image, CA path, worker race, dashboard JS error) |
| **High: bias testing missing** | ✅ Added, with stated limits | Synthetic evaluation-only attributes kept in restricted tables; selection-rate, TPR and FPR gaps with Bonferroni-corrected bootstrap CIs and minimum group sizes; part of the release gate and monitoring. The planted finance disparity is the only one detected ([method](../governance/fairness-evaluation.md)) |
| **Medium: Superset and Airflow unverified** | ✅ Validated separately | `integrations.yml`: Superset through its REST API (SQL Lab, federated join, masking, denials); Airflow DAG run with asserted per-task outcomes |

## 5. The three technical distinctions, and where they are enforced

| Distinction | Enforced in |
|---|---|
| SeaweedFS ≠ MinIO | separate CI jobs and artifacts; the README, runbook and compose comments state that a pass on one is not evidence for the other |
| Query parity ≠ engine equivalence | `test_same_results_as_local_engine` docstring; runbook §3a lists the divergence points the queries avoid; local tables typed from the data contract rather than inferred |
| Drift ≠ degradation | separate SQL, check dimensions and statuses (`investigate` vs `fail`); degradation needs statistical evidence on labelled outcomes; a shift alone is a watch-level issue; the test asserts that only healthcare degrades although all three scenarios shift |

## 6. Not established by this release

- **Production readiness.** All data is synthetic. Scale, availability, backup / restore and performance were **not** tested.
- **Real-world fairness.** The method is demonstrated on synthetic attributes. Real use needs legal review, real governed attributes and adequately powered windows.
- **Enterprise identity and secrets.** SSO/OIDC, organisational PKI and a secrets manager are not integrated (gap G2).
- **MinIO in production.** The verification covers one pinned release built from source. Licensing and distribution (AGPL-3.0, no official images) need a decision before production use.
- **Mermaid rendering** of `decision-pathways.md`: the diagrams are generated from policy, but have not been rendered or checked here.

## 7. Release recommendation

**Fit for release as a portfolio reference implementation on synthetic data**, with the limits in §6 stated alongside it. **Not fit for production use** until §6 is addressed. The highest priority is identity and secrets management, followed by the real-data fairness review.


---

## Addendum: execution control at T=0 (after the review)

Prompted by an execution-boundary governance pattern (enforcement at the moment of decision, rather than records afterwards), the platform gained a control plane (`src/aiqf/control/`) that gates every prediction, approval and issue decision. See [execution-control.md](../governance/execution-control.md).

| Evidence | Result |
|---|---|
| `tests/test_execution_control.py`: tampered artifact, expired, untrusted or missing certificate, out-of-scope credential, segregation of duties, policy drift, stale policy, inadmissible input, governance-derived constraint, receipt tampering, model swap after release, wrong verification key, missing receipt key | 14 / 14 pass; 113 tests in total |
| Container: refuses to start without a receipt key; certifies at build with an ephemeral key (no private key in the image); `aiqf policy check` in the build | verified locally |
| Live: decision released with a receipt; seeded "suspend auto-clear" enforced; replay re-derived identical scores and decisions; chain valid | verified locally against the image and the compose stack (MinIO); CI repeats the replay on every push |
| Defect found by the container build | `cryptography` used but not declared as a dependency: fixed |

## Addendum: Release 0.1 candidate (security closure and assurance)

Since the addendum above, the following were completed, each with executed evidence:

| Area | Result | Evidence |
|---|---|---|
| Atomic execution | Check → act → fence → receipt → COMMIT in one transaction across both stores; idempotency; live revocation; crash before commit leaves nothing | `tests/test_atomic_execution.py`, `test_process_killed_inside_the_unit_leaves_no_partial_state` |
| Cryptographic assurance | Strict canonical form; keyring, rotation, compromise and receipt revocation; standalone verifier | `tests/test_crypto_assurance.py`, [cryptographic-assurance.md](cryptographic-assurance.md) |
| Resilience | Signed consistent backups; restore drill; fail closed on storage failure | `tests/test_resilience.py`, [operational-resilience.md](operational-resilience.md) |
| Security review | Scope enforced on reads; route-inventory auth test. Findings F1–F3 closed and mutation-checked | `tests/test_security_review.py`, `tests/test_security_closure.py`, [threat-model.md](threat-model.md) |
| Static analysis | bandit: 37 raw findings, none High; medium+ triaged with justifications in the code (the schema alias was additionally allow-listed). pip-audit: no known vulnerabilities | CI `security` job |
| Visual assurance | Diagrams generated and checked for overflow in CI. Screenshots taken from the running deployment, with a manifest | `docs/img/release-0.1/MANIFEST.json` |

**Recommendation:** ready for **independent review** as release candidate 0.1.0. Tag only after review approval
and green required checks. Production use is out of scope: see the
[release notes §7](../release/RELEASE_NOTES_v0.1.0.md#7-known-limitations).
