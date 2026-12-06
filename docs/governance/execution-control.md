# Execution control at T=0

**Code:** `src/aiqf/control/` (`gate.py`, `certification.py`, `policy_lock.py`, `receipts.py`, `signing.py`)
**Tests:** `tests/test_execution_control.py` (14 failure-path and valid-path tests), plus a CI receipt and replay check against the container

## Why

Audit logs, approval records and evidence packs show what happened *after* an action. They do not stop an action that should never have happened. This platform therefore adds an **execution boundary**: no consequential action is released unless its preconditions are proven at the moment of decision (T=0). Every outcome, **released or refused**, produces a signed proof artifact at that boundary.

> A log is written after execution. An enforcement record exists *before* the action is released, and the action only happens if that record says it may.

## The gate

```
request ─► certification ─► authority ─► policy lock ─► admissibility ─► RELEASE + receipt ─► side effects
               │                │              │               │
               └────────────────┴──────────────┴───────────────┴──► REFUSE + receipt (nothing is performed)
```

| Gate | What is proven at T=0 | Refused when |
|---|---|---|
| **Certification** | The model holds a certificate signed by the certification authority. The certificate binds the model version to the SHA-256 of the exact artifact, the release-gate result (including fairness), the policy it was judged under, and an expiry date | no certificate; invalid signature; untrusted issuer; expired; artifact on disk or in memory differs from the certified hash |
| **Authority** | The credential is valid and unexpired, the role holds the permission for this action, and the credential is **scoped** to this scenario | missing permission; out-of-scope credential; segregation of duties (requester = approver) |
| **Policy lock** | The policy files on disk, *and* the policy the running process loaded, are byte-identical to the approved lock (`config/policy.lock.json`) | any drift, or a service still running an older policy |
| **Admissibility** | The input satisfies the scenario contract, and **runtime constraints from governance decisions** are applied | contract violation (the raw input is hashed, never stored); invalid state transition |

### Governance decisions become runtime conditions

When an owner records **"suspend auto-clear"** on a model risk review (`route_all_to_review`), the gate enforces it on every later decision for that scenario until the issue is closed: no case can be auto-cleared. "Lower the review threshold" (`raise_threshold`) works the same way. The receipt records which constraint applied, who decided it and when, so the decision and its enforcement sit in one evidence chain.

### Atomicity: no gap between check and use

Validation, the action and its receipt are **one unit of work** (`Gate.execute`). There is no window in which a
policy, certificate or credential can change between the check and the action it authorises.

1. **One transaction.** `BEGIN IMMEDIATE` on the governance database, with the receipt store ATTACHed to the same
   connection. Both files use rollback-journal mode, because SQLite commits attached databases atomically only
   outside WAL mode.
2. **Validate inside the transaction:** certification, authority (role, scope, live credential), the policy lock,
   and the runtime constraints from governance decisions, read as one consistent snapshot.
3. **Act inside the transaction.** Scoring, approval requests, approval and issue decisions with their
   segregation-of-duties guards, and ledger events all join the same transaction.
4. **Fence.** Immediately before commit the gate re-validates:
   - the policy hash is unchanged;
   - the certificate is the same one and is still valid, not revoked or expired;
   - the credential is still active, not revoked.

   If anything differs, the unit aborts.
5. **Append the signed receipt and COMMIT.** The action and its receipt become durable together, or neither does.

On refusal the whole unit rolls back, and a refusal receipt is then written on its own: a refused action leaves
exactly one artifact, the receipt explaining why. If the evidence store itself is unavailable, the request fails
closed (503) with no action. If even the refusal receipt cannot be written, the response says so (`receipt_id: null`).

**Replay protection.** An `Idempotency-Key` header, scoped to the credential, makes retries safe. A repeated key
with the same input returns the original receipt and executes nothing; a repeated key with a different input is
refused (409).

**Concurrency.** Writers are serialised by an in-process re-entrant lock and by SQLite's write lock (across
processes). Every statement on a shared connection runs under that lock, so a concurrent request can neither
interleave with an open transaction nor read its uncommitted writes. A test races eight decisions on one approval;
exactly one is released.

## The receipt

| Field | Content |
|---|---|
| `receipt_id`, `action`, `outcome` | e.g. `predict` / `approval.decide` / `issue.decide`; `released` or `refused` |
| `started_at`, `ended_at` | captured at the execution boundary |
| `operator` | actor, role, credential `key_id`, credential scope |
| `scenario`, `subject` | what was acted on |
| `model` | version, artifact SHA-256, certificate ID |
| `policy` | locked policy hash and approver |
| `input_sha256` | canonical hash of the evaluated input; the input itself is sealed separately for replay |
| `checks` | every gate with passed/failed and the reason |
| `constraints` | runtime conditions applied, with the issue, decision-maker and time |
| `result` | what was released: scores, decisions, thresholds |
| `prev_hash`, `receipt_hash`, `signature`, `signer_key_id` | hash chain plus an Ed25519 signature over the receipt hash |

Receipts live in their own database (`receipts.db`), separate from the application audit ledger (`governance.db`). The receipt table is append-only, enforced by triggers. **Verification needs only the public key** (`GET /v1/receipts/public-key`), so an auditor can check evidence that they could not have created.

### Replay

`GET /v1/receipts/{id}/replay` (or `aiqf receipts replay <id>`) reconstructs a decision without consulting any application log:

1. verify the signature and the hash;
2. verify the sealed input against `input_sha256`;
3. confirm the model artifact on disk still matches the certified hash;
4. re-score the sealed input and re-apply the recorded threshold and constraints;
5. compare with what was released.

The replay report also states whether the locked policy has changed since the receipt was issued.

### Key separation

| Key | Held by | Used for |
|---|---|---|
| Certification key | build / CI only; deleted from the image in the layer that used it | signing model certificates |
| Receipt key | the running service (its own mounted directory; the service refuses to start without it, if the keyring does not list it as active, or if its permissions are unsafe) | signing decision receipts |

Trust anchors (certification public key, receipt keyring, certificate revocations) are a third, operator-written
domain (`secrets/trust/`, read-only to every service). Model artifacts are verified **before** they are unpickled:
the bytes on disk must match a valid, trusted, unrevoked certificate, and those same bytes are what is loaded.
Certificate revocation is the union of the trust-directory list and `certificate.revoked` events on the ledger.

The service can verify certificates but cannot create them. An auditor can verify receipts but cannot create them.
Canonical form, rotation, revocation and the standalone verifier are specified in
[`../assurance/cryptographic-assurance.md`](../assurance/cryptographic-assurance.md).

## Regulatory mapping (engineering interpretation, not legal advice)

| Requirement | How the receipt and gate address it |
|---|---|
| EU AI Act Art. 12 (record-keeping): period of use | `started_at` / `ended_at` captured at the boundary |
| Art. 12: reference database / system | `model` (version, artifact hash, certificate) and `policy` (locked hash) |
| Art. 12: input data | `input_sha256`, with the canonical input sealed for replay |
| Art. 12: persons involved in verification | `operator` (actor, role, credential), bound at authorisation time |
| Art. 14 (human oversight) | Human decisions pass the same gate: identity, role, scope and segregation of duties are proven before the decision takes effect, and governance decisions are enforced on the model at runtime |
| ISO/IEC 42001: risk treatment | hard runtime gates; uncertified or out-of-policy execution is impossible |
| ISO/IEC 42001: monitoring and measurement | chain verification and replay as continuous evidence (CI replays a live receipt on every push) |
| ISO/IEC 42001: governance and accountability | the policy lock makes policy approval an explicit, attributable act; receipts attribute every release and refusal |

## Failure paths demonstrated by tests

| Scenario | Test | Outcome |
|---|---|---|
| Model artifact changed after certification | `test_tampered_model_artifact_is_blocked_at_t0` | 409, refusal receipt, no prediction released, `/ready` 503 |
| Certificate expired | `test_expired_certificate_blocks_execution` | 409 |
| Certificate signed by an untrusted key | `test_certificate_from_an_untrusted_issuer_is_refused` | 409 |
| No certificate | `test_uncertified_model_never_executes` | 409 |
| Credential out of scope | `test_credential_scope_is_enforced` | 403, refusal receipt |
| Requester approves own request | `test_segregation_of_duties_refusal_is_receipted` | 409, refusal receipt |
| Policy drift / stale policy in a running service | `test_policy_drift_blocks_execution`, `test_running_service_with_stale_policy_is_detected` | 409 |
| Inadmissible input | `test_inadmissible_input_is_refused_with_a_receipt` | 422, refusal receipt (input hashed, not stored) |
| Governance decision enforced | `test_governance_decision_becomes_a_runtime_constraint` | low-risk case routed to human review; replay verifies |
| Receipt edited / model swapped after release | `test_receipt_tampering_and_model_swap_are_detected` | chain invalid at that receipt; replay fails |
| Wrong verification key | `test_receipts_cannot_be_verified_with_the_wrong_key` | signature invalid |
| No receipt key | `test_service_refuses_to_start_without_a_receipt_key` | service does not start |
| Policy changed between validation and commit | `test_policy_change_between_validation_and_execution_rolls_back`, `test_approval_decision_rolls_back_when_policy_changes` | 409, action rolled back, refusal receipt with `fence.policy_lock` |
| Credential revoked mid-flight | `test_credential_revoked_mid_flight_rolls_back` | 409 rolled back, then 401 |
| Certificate revoked mid-flight | `test_certificate_revoked_mid_flight_rolls_back` | 409 rolled back, then refused at T=0 |
| Retried request | `test_idempotent_retry_returns_the_original_receipt_and_acts_once` | original receipt, nothing executed twice |
| Idempotency key reused with another input | `test_idempotency_key_reused_with_different_input_is_refused` | 409 `replay_protection` |
| Concurrent decisions on one approval | `test_concurrent_decisions_on_one_approval_release_exactly_once` | exactly one 200 |
| Receipt write fails / evidence store down / crash before commit | `test_receipt_write_failure_rolls_back_the_action`, `test_evidence_store_down_fails_closed_without_acting`, `test_commit_failure_leaves_no_partial_state` | 503, no partial state, chain valid |

## Limits

- **Unauthenticated requests** (unknown or expired key) get 401 *without* a receipt: identity is unproven, so there is no operator to bind. They are counted in `/metrics`.
- **Keys live on disk.** Rotation, a public key history (keyring) and compromise revocation are implemented. Not implemented: HSM/KMS custody and external anchoring of the chain head, for example a periodically signed timestamp. See the evaluation in `cryptographic-assurance.md` §8. This is the same gap as G3 in the risk assessment.
- **Single-node atomicity.** The atomic unit relies on SQLite's single-writer transaction. A multi-node deployment needs a shared transactional store (e.g. PostgreSQL with the receipt table in the same database) or an outbox with a commit-time fence. The design carries over, but the implementation does not.
- **Sealed inputs are personal data** in real deployments and need retention rules and access control. Here they are synthetic.
- **Fairness constraints** that require a group attribute (`route_group_to_review`) cannot be enforced at the API, because attributes are deliberately not model inputs. Enforcing them needs a governed attribute service at the boundary.
