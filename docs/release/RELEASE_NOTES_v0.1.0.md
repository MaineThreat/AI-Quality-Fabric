# Release 0.1.0: Governed Execution Foundation (release candidate)

**Enterprise Data Intelligence & AI Quality Fabric**

| | |
|---|---|
| Maturity | **Advanced prototype / release-candidate foundation.** Not production-ready (see [Known limitations](#7-known-limitations)). |
| Data | Synthetic only. Fairness and performance results are a demonstration of method, **not real-world validation**. |
| Status | Release candidate for independent review. **Not tagged.** The tag `v0.1.0` follows review approval and green required checks. |
| Security review | Three findings (F1–F3), **all closed** with regression tests ([threat model §9](../assurance/threat-model.md#9-security-review-findings-closure)) |

## 1. What Release 0.1 demonstrates

| # | Claim | Evidence (executed, not asserted) |
|---|---|---|
| 1 | Data can be federated and quality-tested across independent sources | Trino 476 (TLS and auth, coordinator + worker) over PostgreSQL and Parquet on S3. 14 live integration tests run on **MinIO** (built from pinned source) and, separately, on **SeaweedFS**. Federated quality SQL runs on Trino, with parity against DuckDB for *these* queries only. `tests/test_trino_integration.py`; CI `trino-integration` |
| 2 | AI performance and fairness are evaluated using appropriately governed evidence | A release gate (AUC, Brier, PSI, representativeness, fairness) blocks the pipeline. Degradation needs statistical evidence; drift alone means *investigate*. Fairness attributes are evaluation-only, held in restricted tables and Bonferroni-corrected. `tests/test_ml.py`, `tests/test_fairness.py`; CI `model-gate` |
| 3 | Unauthorized or inadmissible decisions cannot take effect | T=0 gate: certification, authority (role, scope, live credential), policy lock and admissibility. **Validation, action and receipt commit as one transaction, with a commit-time fence.** Scope applies to reads as well as writes. A route-inventory test requires every non-public route to answer 401 without a key. `tests/test_execution_control.py`, `tests/test_atomic_execution.py`, `tests/test_security_review.py` |
| 4 | Every accepted or rejected decision produces independently verifiable evidence | Ed25519-signed, hash-chained receipts for released *and* refused outcomes, with sealed inputs and replay. Key rotation and compromise revocation are supported. `scripts/verify_receipts.py` verifies an exported bundle with no platform code. `tests/test_crypto_assurance.py`; screenshots 03–05 |
| 5 | The system survives realistic operational failures without losing governance integrity | Fail closed on store lock or outage, crash before commit, and concurrent decisions. Backups are signed and consistent, and restore requires an **independent trust anchor**. **INV-1** (security state is never rolled back) is enforced and receipted. `tests/test_resilience.py`, `tests/test_security_closure.py`; live drill, screenshots 06–08 |

## 2. Architecture overview

![Architecture](../img/architecture.png)

The diagram is generated from code (`aiqf render-diagrams`) and checked in CI for drift and for text overflow. The
layers are:
- **Sources:** PostgreSQL, Parquet on S3, and engineering evidence.
- **Trino federation.**
- **Quality intelligence:** data quality, AI quality, governance, intelligence.
- **T=0 execution control:** one atomic unit per decision.
- **Services:** model API, review console, resolution API, keyed dashboard, Superset, Airflow.
- **Trust domains:** least privilege, with start-up refusing unsafe modes.
- **Recovery and independent verification.**

Further reading:
- [execution control](../governance/execution-control.md)
- [decision pathways](../governance/decision-pathways.md) (rendered per pathway in `docs/img/pathways/`)
- [AI risk assessment](../governance/ai-risk-assessment.md)

## 3. What changed since the pre-release review

- **Atomic execution unit.** Check → act → fence → receipt → COMMIT in one SQLite transaction across both stores.
  Idempotency keys. Live revocation of credentials and certificates.
- **Cryptographic assurance.** A strict canonical form (AIQF-C14N-1), a receipt keyring, rotation, compromise
  revocation, receipt revocation, and a standalone verifier.
- **Resilience.** Signed consistent backups, a restore drill, fail-closed behaviour on storage failure, and a
  measured RTO.
- **Security review and closure (F1–F3).** Separate trust domains, verify-then-load models, a startup permission
  posture check, non-root read-only containers, INV-1, and independent backup trust.
- **Visual assurance.** Generated diagrams with an overflow check, the `/verification` console, and reproducible
  screenshots with a manifest.
- **Security CI job.** bandit, with triaged justifications in the code, and pip-audit.

### Defects found by this release's own assurance work (all fixed, each with a regression test)

| Found by | Defect |
|---|---|
| Concurrency test | Threads sharing one SQLite connection could interleave with, or read, an uncommitted transaction |
| Posture check | `Ledger.snapshot()` and backup copies were world-readable |
| Container design review | A single-file key mount would never see a key rotation |
| Live restore drill | Pre-restore measurement silently failed on a store the operator may only read (`receipts_after_backup_point` was null) |
| Visual check | Text overflow in all eight pathway diagrams; covered headers in the architecture diagram; a subtitle overflowing on CI fonts |
| Screenshot review | A misleading replay row on refusals; a clipped data-quality table; wrapped timestamps |

## 4. Security and threat-model summary

Full model: [docs/assurance/threat-model.md](../assurance/threat-model.md). It covers assets, trust boundaries,
actors, 15 threats with their mitigating tests, the container-compromise boundary, the key lifecycle, backup trust,
INV-1, and residual risks.

| Finding | Closure |
|---|---|
| F1 artifact and key permissions | Trust anchors are outside the model tree. Models are verified before they are unpickled. Start-up refuses unsafe modes. The API runs as non-root uid 10001 on a read-only root filesystem, with models and trust mounted read-only; `state/` is the only writable path. Credentials are 0640 and read through a shared group, never world-readable. |
| F2 revocation rollback | INV-1: certificate revocations are the union of the trust list and the ledger; restore merges and carries revocations forward and checks the invariant. |
| F3 backup self-trust | An independent anchor is required for create, verify and restore. Integrity and authenticity are reported separately. A missing or invalid anchor fails closed. |

Each closure was **mutation-checked**: reintroducing the defect makes its tests fail.

## 5. Test and CI evidence

| Suite | Count | Where |
|---|---|---|
| Unit, API, SQL, governance, execution, crypto, resilience, security | **198** | `pytest`, CI `ci / test` |
| Live Trino integration (MinIO and SeaweedFS, run separately) | **14** per store | `pytest -m trino`, CI `trino-integration` |
| Browser (Playwright) against the hardened container | **7** | `e2e/ui.test.mjs`, CI `ci / e2e` |
| Generated-diagram overflow check | **9** diagrams | `e2e/visual_check.mjs`, CI `ci / e2e` |
| Container posture: non-root; models, code and trust not writable; unsafe key refused | 3 steps | CI `ci / e2e` |
| Static analysis + dependency audit | bandit (medium+ gate), pip-audit | CI `ci / security` |
| Superset (SQL Lab, federation, masking, denials) and Airflow (DAG with asserted task outcomes) | 2 jobs | CI `integrations` |

**Local verification on the hardened deployment.** This ran in the development sandbox as a **non-root operator
(uid 1001)**, with all checks executed:
- the compose core stack started;
- Trino integration: 14/14;
- browser: 7/7;
- Superset check, with masks and denials holding (the sandbox needs a proxy-compatible Superset image; CI uses the
  stock one);
- Airflow DAG: every task outcome as expected;
- CI container checks reproduced;
- the backup → revocation → restore drill, with INV-1 holding.

**CI runs for the release candidate:** listed in [§10](#10-ci-runs-for-the-candidate) and on the pull request.

**Not tested:** power loss during COMMIT (this relies on SQLite's super-journal and on storage honouring fsync),
scale and performance, multi-node HA, real data.

## 6. Visual evidence

[`docs/img/release-0.1/`](../img/release-0.1/), captured from the running deployment by
`scripts/capture_release_evidence.sh`. [`MANIFEST.json`](../img/release-0.1/MANIFEST.json) records the source commit,
application version, browser, and a SHA-256 for each image. The raw drill output is in
[`docs/assurance/evidence/`](../assurance/evidence/).

| # | Shows |
|---|---|
| 01 | Executive dashboard (KPIs fetched with an executive credential) |
| 02 | Governance review console |
| 03 | Successful T=0 authorization: every gate and fence check passed; replay verified |
| 04 | Refused execution: replay protection (idempotency key reused with a different input) |
| 05 | Signed receipt chain verified, plus independent replay |
| 06 | Signed backup created and verified against the independent trust anchor |
| 07 | Restore from an older backup: the post-backup revocation is carried forward (INV-1); data lost after the backup point = 1 receipt |
| 08 | After restore: chain verifies; the restore is itself a signed receipt with the INV-1 check |

## 7. Known limitations

These are recorded explicitly, with mitigation paths in [threat model §10](../assurance/threat-model.md#10-residual-risks).

- **Not production-ready.** It runs on a single node, has no HA, and was not tested for scale or performance.
- **Synthetic data only.** The fairness, performance and drift results demonstrate method and are not real-world
  validation. Regulatory mappings are engineering interpretations, not legal advice.
- **Software keys.** The receipt signing key is in process memory. HSM/KMS custody is evaluated
  ([cryptographic assurance §8](../assurance/cryptographic-assurance.md)), not implemented.
- **No external anchoring of the chain head.** Truncation is detectable only against a published head
  (`--expect-head`). Signing time is asserted by the signer.
- **Approval and issue rows are guarded but not hash-chained.** A process with write access to `state/` can edit
  them directly. This is residual R2.
- **Single-version certification key.** Rotating it means re-certifying the models.
- **Secrets on a single host.** These are files with least-privilege modes, not a secrets manager. The Trino keystore
  is readable by the operator group (R6).
- **No rate limiting.** API keys are 256-bit random, but abuse of a valid key is not throttled.
- **Mermaid sources** in `decision-pathways.md` are kept for reference. The rendered, checked diagrams are the SVGs.

## 8. Deployment prerequisites

- Linux host with Docker Engine 24+ and Compose v2. Python 3.12 for the CLI.
- Run **as the operator account, never root**:

  ```bash
  pip install -e .
  aiqf init-secrets          # every credential; writes AIQF_UID/AIQF_GID to .env (no defaults exist)
  docker compose up -d --build
  ```

  The bootstrap runs as the operator, and the API runs as uid 10001 with the operator group added.
- Published ports bind to 127.0.0.1. Put a TLS reverse proxy in front of the API for any non-local use.
- **Upgrading a pre-0.1 checkout.** Earlier layouts made `artifacts/` world-writable and kept trust anchors inside
  it. Run `aiqf init-secrets` (it moves the keyring to `secrets/trust/` and exports the certification public key)
  and remove group and world write from existing artifacts with `chmod -R go-w artifacts`. Otherwise the API
  **refuses to start** and names each unsafe path.

## 9. Recovery instructions

```bash
# take a backup (operator, while the API runs: the copy is consistent across both stores)
aiqf --ledger state/governance.db backup create --out state/backups --receipts-db state/receipts.db
aiqf --ledger state/governance.db backup verify state/backups/<id>   # against secrets/trust (independent anchor)

# restore (operator; models are not writable by any service, so restore runs on the host)
docker compose stop api airflow
aiqf --ledger state/governance.db backup restore state/backups/<id> --by <your-name> --receipts-db state/receipts.db
docker compose start api
```

- The damaged state is preserved as `*.pre-restore-<timestamp>`.
- The restore appends a signed `system.restore` receipt recording:
  - the backup used;
  - the pre-restore damage;
  - how many receipts were lost after the backup point;
  - the INV-1 result;
  - the measured restore time.
- With no valid independent trust anchor (`secrets/trust/receipt_keyring.json`, or `--trusted-keyring`), verify and
  restore fail closed (exit 2).
- Key compromise: `aiqf receipts revoke-key --key-id … --compromised-after … --reason …`, then
  `aiqf receipts rotate-key`.
- Details: [operational resilience](../assurance/operational-resilience.md).

## 10. CI runs for the candidate

See the pull request checks for the head commit. Recorded runs:

All green on `8bc7554` (the last code change before these notes; later commits are documentation only):

| Workflow | Jobs | Run |
|---|---|---|
| ci | security (bandit, pip-audit) · lint + 198 tests · model gate + diagram/DDL drift · container posture + 7 browser tests + diagram visual check | [46109013887](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013887) |
| trino-integration | MinIO and SeaweedFS, 14 live tests each | [46109013894](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013894) |
| integrations | Superset check · Airflow DAG with asserted task outcomes | [46109013891](https://github.com/MaineThreat/AI-Quality-Fabric/actions/runs/46109013891) |

One earlier red (`c15eab8`, ci): the new diagram visual check caught a pathway subtitle overflowing on the runner's fonts; fixed in `8bc7554`.

## 11. Release evidence (immutable record)

The evidence below is fixed in git at the tagged commit. Its hashes are recorded here, so any later change is
detectable.

| Artifact | SHA-256 |
|---|---|
| `docs/img/release-0.1/MANIFEST.json` (lists the SHA-256 of each of the 8 screenshots; source commit `c15eab8`) | `5386fb8c556f740b372c0eb00170abbd2076d11d99963cd7cbcbec00804dba4e` |
| `docs/assurance/evidence/backup-drill-backup.txt` | `35875ac724237bab617800e1976eaab7460dae974d35dfab29c9d9511b9e7438` |
| `docs/assurance/evidence/backup-drill-restore.txt` | `503445eae89602513a96b709e5f408e99bab5e9bd286653e86a4d14f3b233015` |

GitHub Actions artifacts (JUnit, coverage, Trino evidence, Superset and Airflow outputs) **expire after 90 days**,
so they are not immutable. At tagging they are downloaded from the release-check runs on `main` and attached to the
GitHub Release, together with the files above.

## 12. Release procedure (owner-approved steps; nothing here is automated)

1. Review PR #1. Its scope is Release 0.1 only: the functioning platform, its security controls and the release
   evidence. Future-plan documents are preserved unchanged on branch `claude/0.2-planning-governed-agents`, which is
   the source for the roadmap PR after the merge:
   - `docs/roadmap/0.2-governed-agents-impact-assessment.md`
   - `docs/roadmap/industry-fabrics.md`
2. Confirm every required check is green on the PR's final head commit.
3. The owner approves and merges.
4. Run the release checks against the resulting `main` commit: ci, trino-integration, integrations.
5. Tag `v0.1.0` on **that exact commit**, create the GitHub Release, and attach the evidence files and the CI
   artifacts from step 4.
6. Verify the evidence after tagging:

   ```bash
   cd docs/img/release-0.1 && python3 -c "import json;[print(i['sha256']+'  '+i['file']) for i in json.load(open('MANIFEST.json'))['images']]" | sha256sum -c
   ```
