# Threat model: Release 0.1

Scope: the governed model API, execution gate, receipt store, audit ledger, backup and restore, the build and
certification path, and the reference container deployment (`docker-compose.yml`, `Dockerfile`).

Method: STRIDE, applied per trust boundary. Every mitigation listed as *implemented* names the test that
demonstrates it. Anything not demonstrated by a test is listed as residual.

Status: **all three findings of the Release 0.1 security review are closed** (§9). Residual risks are in §10.
This is an advanced prototype. Nothing here claims production readiness.

## 1. Assets

| # | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Model artifacts (`model.joblib`) | They are executed, and unpickling them can run code | `artifacts/models/` |
| A2 | Model certificates | Bind an exact artifact hash to a passed release gate | `artifacts/models/*/certificate.json` |
| A3 | Certification public key | The trust root for A2 | `secrets/trust/` |
| A4 | Certification private key | Can mint certificates | `secrets/signing/` (build only) |
| A5 | Receipt signing key | Can mint decision evidence | `secrets/receipts/` |
| A6 | Receipt keyring | The trust root for receipts and backups, including validity windows | `secrets/trust/` |
| A7 | Revocation state: certificates, credentials, receipts | The security decisions that must never be undone | `secrets/trust/`, `secrets/api_keys.json`, the receipt chain, the ledger |
| A8 | Governance state: approvals, issues, decisions, audit ledger | The system of record for oversight | `state/governance.db` |
| A9 | Decision receipts and sealed inputs | Evidence; sealed inputs would be personal data in a real deployment | `state/receipts.db` |
| A10 | API credentials (hashes) and Trino/DB credentials | Identity | `secrets/` |
| A11 | Backups | Recovery, and a possible way to roll state back | operator-chosen location |
| A12 | Policy files and policy lock | Define what is permitted | `config/` (version-controlled) |

## 2. Trust domains and boundaries

```
 operator (host user, AIQF_UID:AIQF_GID) ──writes──► secrets/trust (0755/0644)   secrets/signing (0700/0600)
        │                                             secrets/receipts (0750/0640) artifacts/models (0755/0644)
        │ CLI: init-secrets, certify --revoke, keys revoke, receipts rotate-key/revoke-key, backup *
        ▼
 ┌──────────── API container: uid 10001, read-only root FS, operator group for 0640 reads ─────────────┐
 │ reads : models (ro) · trust anchors (ro) · receipt key (ro) · api key hashes (ro)                   │
 │ writes: state/ only (governance.db, receipts.db)                                                     │
 └─────────────────────────────────────────────────────────────────────────────────────────────────────┘
        ▲ HTTPS / X-API-Key (loopback bind)                     Airflow (uid 10001): models ro, state rw
 callers (analyst, service, reviewer, risk owner, executive, auditor)     Trino / Superset: TLS + password
```

| Boundary | Crossing | Control |
|---|---|---|
| B1 caller → API | HTTP request | Hashed API key (401 without), role permission, credential **scope on reads and writes**, input contract, body-size cap |
| B2 API → action | the decision | Execution gate: certification, authority, policy lock and admissibility, then the commit-time fence, all in **one transaction** with the receipt |
| B3 service → files | the service user | Models, code and trust anchors are not writable by uid 10001. The only writable path is `state/`. The service refuses to start on unsafe modes. |
| B4 build → runtime | certification | The certification private key never enters a service. The image carries only the public key, outside the model tree. |
| B5 backup → live estate | restore | Verified against an **independent** trust anchor. INV-1 is enforced. Damaged state is preserved. |
| B6 evidence → third party | export | A standalone verifier that shares no code with the platform, plus a trusted keyring and the expected head hash |

**Separation rule:** a trust anchor is never stored inside the tree it protects, and no service can write either
one. Whoever can replace a model cannot also replace the key that the model's certificate is checked against.

## 3. Threat actors

| Actor | Capability assumed | Not assumed |
|---|---|---|
| T-EXT external caller | network access to the API port | any valid credential |
| T-CRED holder of a valid but limited credential | any request their key permits; header and body manipulation | other credentials |
| T-SCOPE holder of a scenario-scoped credential | as above, within one scenario | other scenarios |
| T-LOCAL another local user on the host, or a co-located container | read and write wherever filesystem modes allow | root, the operator account |
| T-SVC an attacker with code execution **inside the API or Airflow container** | anything uid 10001 can do: read its mounted secrets, write `state/` | host root, the operator account, `secrets/signing` |
| T-BACKUP someone who can alter a backup at rest | any change to the backup files, including re-signing with their own key | the live trust directory |
| T-ADMIN a privileged operator acting maliciously | everything the operator account can do | evading attribution in external systems (see §10) |
| T-ROOT host root | everything | n/a: out of scope, and stated as such |

## 4. Threats and mitigations

| ID | Threat (STRIDE) | Required property | Mitigation | Demonstrated by |
|---|---|---|---|---|
| T1 | Model artifact substitution (T) | Only certified, integrity-verified artifacts execute | The artifact's SHA-256 must match a signed, unexpired, unrevoked certificate **before** it is unpickled. The bytes unpickled are exactly the bytes that were hashed. Models are not writable by any service. | `test_unverified_model_is_never_unpickled`, `test_tampered_model_artifact_is_blocked_at_t0`, CI immutability check |
| T2 | Trust-anchor substitution (S, T) | Trust roots cannot be supplied by the object being verified | The certification key and keyring live in `secrets/trust`, mounted read-only. A key planted in the model tree is ignored. A backup's keyring copy is never used. | `test_forged_certificate_with_planted_key_in_model_tree_is_refused`, `test_a_backup_cannot_establish_its_own_trust` |
| T3 | Unsafe filesystem permissions (T, I) | A protected path cannot be changed, or read where private, by anyone but its owner | `trust.posture()` refuses start-up on group- or world-writable models and anchors, a group-writable or world-readable signing key, writable key hashes, or world-accessible evidence stores. `init-secrets` writes least-privilege modes. | `test_unsafe_permissions_prevent_startup` (10 cases), `test_init_secrets_leaves_no_credential_world_readable_and_no_anchor_writable`, CI `badperm` step |
| T4 | Revocation rollback (T, E) | A revocation cannot be undone by restoring older state (**INV-1**) | Revocations are only ever added. The gate reads the trust list **union** the ledger events. Restore merges the lists and carries authentic receipt revocations forward, then checks INV-1 before reporting success. | `test_certificate_revocation_survives_restore_from_an_older_backup`, `test_revocation_recorded_only_on_the_ledger_is_carried_into_the_restored_estate`, `test_receipt_revocation_made_after_the_backup_is_carried_forward`, `test_backup_record_of_revocations_is_merged_never_overwrites` |
| T5 | Receipt replay / duplicate execution (T, R) | A consumed decision cannot be replayed as a new action | An `Idempotency-Key` per credential returns the original receipt and executes nothing. Reusing a key with different input is refused. The hash chain plus the monotonic signing time detect inserted or back-dated receipts. | `test_idempotent_retry_…`, `test_idempotency_key_reused_…`, `test_back_dated_receipt_is_detected` |
| T6 | Cross-scenario access (I, E) | Credentials cannot read or modify unauthorized scenarios | Scope is enforced on every read and write. Out-of-scope ids return 404. Organisation-wide views require an unscoped credential. | `test_scoped_credential_cannot_read_other_scenarios`, `test_scoped_credential_cannot_act_on_other_scenarios` |
| T7 | Backup forgery / self-authentication (S, T) | A backup cannot establish its own trust | Verification requires the live keyring or one the verifier supplies. Integrity and authenticity are reported separately. A missing or invalid anchor fails closed in create, verify and restore, from the API and the CLI. | `test_a_backup_cannot_establish_its_own_trust`, `test_modified_backup_contents_fail_integrity`, `test_missing_or_invalid_independent_anchor_fails_closed` (3 cases) |
| T8 | Time-of-check / time-of-use (T, E) | Authorization cannot change between validation and action | Validation, action and receipt form one SQLite transaction across both files, followed by a commit-time fence on policy, certificate and credential. | `test_policy_change_…`, `test_credential_revoked_mid_flight_…`, `test_certificate_revoked_mid_flight_…`, `test_certificate_expiring_between_validation_and_commit_…` |
| T9 | Concurrent execution (T) | Competing decisions cannot bypass authorization | A single writer (an in-process lock plus SQLite's write lock), statement-locked shared connections, and guarded UPDATEs. | `test_concurrent_decisions_on_one_approval_release_exactly_once` |
| T10 | Evidence-store failure (D, R) | No protected action executes without durable evidence | Any SQLite error inside the unit rolls everything back, and the request fails closed with 503. A crash before commit leaves nothing on either file. | `test_receipt_write_failure_…`, `test_evidence_store_down_…`, `test_process_killed_inside_the_unit_leaves_no_partial_state`, the lock-contention tests |
| T11 | Identity spoofing (S) | Identity comes only from the credential | Role and actor headers and body fields are ignored. Demo keys are rejected in keys mode, and demo mode refuses a network bind. | `test_identity_and_role_come_only_from_the_credential`, `test_demo_mode_refuses_a_network_bind` |
| T12 | Unauthenticated surface (I) | No governance data without a credential | A route-inventory test: every non-public route answers 401. `/ready` and `/health` disclose only status. `/dashboard` is a shell with no data. | `test_every_non_public_route_requires_a_credential`, `test_public_routes_disclose_no_governance_data` |
| T13 | Stored XSS in the consoles (T, E) | Governance records render as text | Every interpolation goes through `esc()`, plus a CSP, `frame-ancestors 'none'` and `nosniff`. | e2e `stored markup … rendered as text`, `test_security_headers` |
| T14 | Signing-key compromise (S) | Forged evidence is detectable from the stated time | Rotation keeps history verifiable. Compromise revocation invalidates signatures after time T. The service refuses to start with an untrusted key. | `test_compromised_key_…`, `test_rotation_keeps_history_…`, `test_service_refuses_to_sign_…` |
| T15 | Privileged administrator abuse (R, E) | Sensitive changes are independently attributable | Every revocation, restore, decision and refusal is a signed receipt or a ledger event carrying the operator's identity. Restore preserves damaged state and records what it changed. **Limit:** see §10 R3. | `test_restore_drill_…` (recovery receipt), the revocation tests |

## 5. The container boundary (T-SVC)

**What uid 10001 can and cannot do in the API container.** Verified in CI (`ci.yml`, "Container runs as non-root…")
and against the local compose stack:

| An attacker with code execution in the API container… | Result |
|---|---|
| replaces a model or its certificate | **Cannot:** models are mounted read-only and the root filesystem is read-only (`touch` fails with EROFS) |
| replaces the certification public key or keyring | **Cannot:** trust is a read-only mount, operator-owned |
| mints a model certificate | **Cannot:** the certification private key is not present in any service |
| deletes the certificate revocation list | **Cannot:** it is in the read-only trust mount. Even if it were deleted, the ledger copy keeps the model blocked (`test_revocation_recorded_only_on_the_ledger_…`). |
| reads the receipt signing key | **Can.** The key must be in process memory to sign. Mitigations are compromise revocation (`revoke-key --compromised-after`) and rotation, and the target is HSM/KMS custody (`cryptographic-assurance.md` §8). |
| edits `state/governance.db` directly with SQLite | **Can**, because state is writable by design. The audit ledger hash chain detects edits to `audit_events`. Approval and issue rows are guarded by the gate but not hash-chained, so a direct SQL edit to those tables is detected only by comparing against receipts. Residual R2. |
| forges receipts with the stolen key | **Can**, until the key is declared compromised. After that, those receipts fail verification. |
| reaches the trust directory of another environment | **Cannot:** it is not mounted |

Host root (T-ROOT) and the operator account (T-ADMIN) are trusted by construction. Their abuse is bounded only by
attribution (§4 T15) and by external anchoring, which is not implemented (R1).

## 6. Signing and verification key lifecycle

| Stage | Certification key | Receipt key |
|---|---|---|
| Create | `init-secrets`: 0600 in `secrets/signing`; public half exported to `secrets/trust` | `init-secrets`: 0640 in `secrets/receipts`; registered in the keyring **before** first use |
| Use | build or CI only (`aiqf build`, `aiqf certify`) | the API, via `FileSigner`: one key snapshot per receipt |
| Rotate | re-certify the models (certificates last 90 days) | `aiqf receipts rotate-key`: new key registered, old key retired, old private key overwritten; the service hot-reloads |
| Revoke | `aiqf certify --revoke CERT` revokes certificates, not keys; rotating this key means re-certifying (R4) | `aiqf receipts revoke-key --compromised-after T` |
| Verify | the gate, against `secrets/trust` | the API, the CLI and `scripts/verify_receipts.py`, all against the keyring |

## 7. Backup integrity and recovery

- **Create.** Refused unless the signing key is active in the independent keyring. Both stores are copied at one
  instant. The manifest records per-file SHA-256 hashes and both chain heads, and is signed.
- **Verify.** Integrity (files against the manifest) and authenticity (signature against the **external**
  keyring, with the key valid at creation time) are checked separately. The chains are re-verified under the
  external keyring.
- **Restore.** Verify first, then:
  - preserve the damaged state;
  - copy in the backup;
  - merge certificate revocations;
  - carry receipt and ledger revocations forward;
  - check INV-1;
  - write a signed `system.restore` receipt.

  If INV-1 does not hold, the restore receipt says so, and the command raises an error instead of reporting
  success.

### INV-1: Monotonic security state (named requirement)

> No restoration, recovery, migration or rollback operation may reduce the security restrictions or revocation
> state that was valid immediately before the operation.

Restrictions covered:
- revoked certificates (the trust list and ledger events);
- revoked receipts;
- the receipt keyring;
- revoked API credentials, which are held outside every backup and untouched by restore.

Restore computes these restrictions before and after, and requires `before ⊆ after`. One exception is stated in the
recovery receipt: a revocation whose target receipt was itself created after the backup point cannot be re-applied,
because its target no longer exists in the restored chain.

## 8. Cross-cutting: concurrency and atomicity

The atomic unit relies on SQLite's documented multi-file atomic commit. A transaction over a main database and an
ATTACHed database commits through a super-journal. That covers a crash or power loss, but only when neither file
uses WAL or an in-memory journal and syncs are on. Both stores are forced to `journal_mode=DELETE` and
`synchronous=FULL`, and a test asserts that neither is in WAL mode.

`test_process_killed_inside_the_unit_leaves_no_partial_state` kills the process (`os._exit`) after the action and the
receipt have been written and before COMMIT. On reopen, neither exists. **Not tested:** power loss during COMMIT
itself. That relies on SQLite's guarantee and on the storage honouring fsync.

## 9. Security review findings: closure

| Finding | Severity | Status | Fix | Regression tests |
|---|---|---|---|---|
| F1 World-writable artifacts; world-readable signing key and Trino passwords; model unpickled before verification; trust anchor inside the model tree | Medium (release blocker) | **Closed** | Separate trust domains; least-privilege modes; startup posture check; verify-then-load; non-root, read-only containers with read-only model and trust mounts; `group_add` instead of world-readable modes; secret mounts narrowed per service | `test_unsafe_permissions_prevent_startup` ×10, `test_unverified_model_is_never_unpickled`, `test_forged_certificate_with_planted_key…`, `test_init_secrets_leaves_no_credential_world_readable…`, `test_evidence_stores_and_backups_are_created_without_world_access`; CI non-root, immutability and `badperm` steps |
| F2 Restore re-enabled revoked certificates | Release blocker | **Closed** | Revocations moved out of the restored tree; merge-only union; ledger union in the gate; receipt revocations carried forward; INV-1 enforced | 4 INV-1 tests in `test_security_closure.py` |
| F3 Backup could vouch for itself | Release blocker | **Closed** | Independent anchor required for create, verify and restore; integrity and authenticity separated; fail closed | `test_a_backup_cannot_establish_its_own_trust`, `test_modified_backup_contents_fail_integrity`, `test_missing_or_invalid_independent_anchor_fails_closed` ×3, `test_backup_and_receipts_verify_after_legitimate_key_rotation` |

Each fix was mutation-checked: reintroducing the defect makes its tests fail. The three mutations were unpickling
before verification, overwriting revocations on restore, and trusting the backup's own keyring.

**Static analysis.**
- **bandit.** It reported 37 raw findings, none of High severity.
  - Every medium-or-higher finding was triaged and given a recorded justification in the code.
  - The receipt-store schema alias was additionally put behind an allow-list, and object-store URLs are now
    restricted to http(s).
  - The CI `security` job fails on any new unexplained finding at that level.
- **pip-audit.** No known vulnerabilities in the resolved dependencies on the date of the run.

## 10. Residual risks

| # | Risk | Why it remains | Mitigation path |
|---|---|---|---|
| R1 | Chain truncation, and back-dating by a holder of the live key | No external anchoring of the chain head and no trusted timestamping | Publish the head hash on a schedule, or anchor it in a transparency log or RFC 3161 TSA |
| R2 | Direct SQL edits to approval and issue rows by T-SVC | These tables are guarded but not hash-chained | Chain them, or derive their state from receipts at read time |
| R3 | Malicious operator (T-ADMIN) | The operator controls the trust directory and the keys | Two-person rule for trust changes; keys in HSM/KMS with separate custodians; external log shipping |
| R4 | Single-version certification key | Rotating it requires re-certifying every model | A certification keyring like the receipt keyring |
| R5 | Receipt signing key in process memory | Software key | HSM/KMS signer (the `KmsSigner` interface point is documented) |
| R6 | The Trino TLS keystore is readable by the operator group (Superset and Airflow join it) | Directory mount, because the keystore is created during the same compose run | Separate the public CA certificate and the keystore into different directories |
| R7 | Single node | Atomicity relies on one SQLite writer | A shared transactional store (PostgreSQL) keeping the same unit and fence |
| R8 | Power loss during COMMIT is untested | It relies on SQLite and on the storage honouring fsync | Fault-injection storage tests (e.g. dm-flakey) |
| R9 | Synthetic data only | The fairness and performance results are not real-world validation | Validation on governed real data under an approved protocol |
| R10 | No rate limiting or lockout on API keys | The keys are 256-bit random, so guessing is infeasible, but abuse of a valid key is not throttled | A reverse proxy with rate limits |
