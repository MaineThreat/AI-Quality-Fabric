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

### Ordering: receipt first, then side effects

For predictions, the release receipt is written **before** any side effect, such as opening an approval request or recording the prediction in the ledger. The ledger entry references the receipt that authorised it.

For state-changing human decisions (approvals, issue decisions), state and segregation-of-duties checks are evaluated atomically with the change, under the database write lock. A failure there produces a refusal receipt.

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
| Receipt key | the running service (mounted secret; the service refuses to start without it) | signing decision receipts |

The service can verify certificates but cannot create them. An auditor can verify receipts but cannot create them.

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

## Limits

- **Unauthenticated requests** (unknown or expired key) get 401 *without* a receipt: identity is unproven, so there is no operator to bind. They are counted in `/metrics`.
- **Keys live on disk.** Production needs an HSM or KMS, key rotation with a published key history, and external anchoring of the chain head, for example a periodically signed timestamp. This is the same gap as G3 in the risk assessment.
- **Sealed inputs are personal data** in real deployments and need retention rules and access control. Here they are synthetic.
- **Fairness constraints** that require a group attribute (`route_group_to_review`) cannot be enforced at the API, because attributes are deliberately not model inputs. Enforcing them needs a governed attribute service at the boundary.
