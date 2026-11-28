# Operational resilience

Release 0.1 claim: *the system can survive realistic operational failures without losing governance integrity.*
Here "integrity" means three things:
- no action takes effect without its signed receipt;
- no evidence is silently lost or altered;
- every recovery is itself recorded as evidence.

Each row in §1 and §2 is backed by a test in `tests/test_resilience.py` or `tests/test_atomic_execution.py`.
§4 states what is **designed but not implemented**.

## 1. Failure behaviour (fail closed)

| Failure | Behaviour | Evidence left | Test |
|---|---|---|---|
| Governance DB locked by another process | 503 after the busy timeout; no action; the service recovers on its own when the lock clears | refusal receipt | `test_governance_db_locked_by_another_process_fails_closed_then_recovers` |
| Receipt store locked or unavailable | 503; no action, because nothing may be released without a receipt | none possible; response says `receipt_id: null` | `test_receipt_store_locked_by_another_process_releases_nothing`, `test_evidence_store_down_fails_closed_without_acting` |
| Receipt write fails inside the unit | whole unit rolls back; 503 | refusal receipt | `test_receipt_write_failure_rolls_back_the_action` |
| Crash after action and receipt were written, before COMMIT | neither is on disk (one transaction across both files) | refusal receipt | `test_commit_failure_leaves_no_partial_state` |
| Concurrent decisions on one item | exactly one released; the rest refused | one release receipt plus refusals | `test_concurrent_decisions_on_one_approval_release_exactly_once` |
| Certificate expires, or policy, certificate or credential changes, mid-request | commit-time fence aborts; rolled back | refusal receipt naming the fence check | `test_certificate_expiring_between_validation_and_commit_rolls_back` and the TOCTOU tests |
| Client retries after a timeout | the original receipt is returned; nothing executes twice | the original receipt | `test_idempotent_retry_returns_the_original_receipt_and_acts_once` |
| Model artifact or policy drift at start or at runtime | `/ready` returns 503; every decision refused | refusal receipts | `test_execution_control.py` |

## 2. Backup and restore

```bash
aiqf backup create  --out backups/                  # consistent, signed
aiqf backup verify  backups/bkp-…                   # against the INDEPENDENT trust anchor (live keyring)
aiqf backup restore backups/bkp-… --by ops.oncall   # verify -> preserve damage -> restore -> carry revocations
                                                    # forward -> check INV-1 -> recovery receipt
```

- **Consistency.** The governance store and the receipt store are copied at **one instant**. The snapshot holds
  SQLite shared locks on both files, and in rollback-journal mode no writer can commit during the copy. A test takes
  five backups while the API is writing continuously, and checks that in each one the approvals equal the released
  prediction receipts: a backup is never torn.
- **Contents.**
  - Included: both databases, the model artifacts, certificates and the revocation list, the policy lock, and the
    public receipt keyring.
  - Excluded: private keys and API key hashes, which are restored from the secrets manager (§4).
  - The manifest records a SHA-256 for every file and both chain heads, and is signed by the receipt key.
- **Independent trust (F3).** A backup never establishes its own trust: verification and restore use the live
  keyring in `secrets/trust/` (or `--trusted-keyring`); the keyring copy inside a backup is a record only. With no
  valid independent anchor, create, verify and restore fail closed (CLI exit 2). Integrity (content vs manifest) and
  authenticity (signature under the external anchor) are reported separately.
- **INV-1, monotonic security state (F2).** Restore never reduces the restrictions in force before it ran:
  certificate revocations are merged (live list ∪ backup record ∪ pre-restore ledger), authentic receipt
  revocations from the pre-restore chain are re-applied, API credentials and the keyring are never touched. The
  invariant is checked before success is reported (threat model §7).
- **Run restore on the host as the operator, with the API stopped** (`docker compose stop api airflow`):
  restore replaces the models, which no service can write. In the setgid `state/` directory the restored stores
  keep group write so the API (operator group) can use them; then `docker compose start api`.
- **Restore is refused** if the backup fails verification. A test forges manifest metadata and confirms the live
  estate is left untouched.
- **Damage is preserved.** The damaged files are moved aside (`*.pre-restore-<timestamp>`) for forensics, never
  deleted.
- **The restore is evidence.** A signed `system.restore` receipt is appended to the restored chain. It records:
  - the backup id and manifest hash;
  - the pre-restore state of both chains, including where they were broken;
  - how many receipts existed after the backup point (the realised data loss);
  - the measured restore time.

  An audit event `system.restored` references that receipt.
- **Drill.** `test_restore_drill_recovers_a_damaged_estate_with_a_recovery_receipt` runs three damage modes:
  - overwritten SQLite header;
  - a receipt edited after bypassing the append-only trigger;
  - a deleted store.

  For each it restores, checks that both chains verify, checks that the recovery receipt is present, and checks
  that the restored service serves decisions again.

## 3. Recovery objectives

| Objective | Release 0.1 (single node, as tested) | Basis |
|---|---|---|
| **RTO** (restore time) | < 10 s for the synthetic estate (asserted in the drill; measured value recorded in the recovery receipt) | `rto_seconds` in the restore report |
| **RPO** (data-loss window) | the backup interval. Nothing after the last backup survives loss of the volume, **and the loss is quantified** in the recovery receipt | `receipts_after_backup_point` |
| Integrity on recovery | 100 %: an unverifiable backup is never restored, and the restored chains are verified before the service is used | `test_restore_refuses_an_unverifiable_backup` |

Recommended operating point, **not implemented**: hourly signed backups shipped off-host, plus export of the
chain head after each backup to an append-only external location. Together these bound the RPO to one hour and make
truncation detectable (see `cryptographic-assurance.md` §7).

## 4. Designed, not implemented

These items are deliberately not claimed for Release 0.1.

- **High availability.** The atomic unit relies on SQLite's single-writer transaction on one node, so HA today
  means cold standby plus restore. Active/passive HA requires moving the governance and receipt tables into
  **one** transactional database (PostgreSQL), keeping the same single transaction and fence. Synchronous replication
  would give RPO ≈ 0 and failover RTO measured in minutes. The gate code is storage-agnostic apart from
  `Ledger.transaction()` and `ReceiptStore.append()`.
- **Secrets manager.** Private keys and API key hashes are files today: mode 0600/0644, git-ignored, and mounted
  read-only. The target design:
  - API key hashes and Trino/PostgreSQL credentials come from Vault or a cloud secrets manager;
  - the receipt key is held in KMS/HSM (`cryptographic-assurance.md` §8);
  - the certification key is in a CI-only KMS key.

  The code paths read through environment-configured locations (`AIQF_API_KEYS_FILE`, `AIQF_RECEIPT_KEY`), so a
  secrets-manager agent that renders files, or a `KmsSigner`, plugs in without changing the gate.
- **Scheduled backups and off-host replication.** The commands exist, but no scheduler is configured. The Airflow
  DAG is the natural place for them.
- **Multi-region disaster recovery.** Out of scope.
