# Regulatory Control Plane

**Status: 0.2 development increment. Design plus working implementation; demo-grade, not production.**

The Release 0.1 platform proves, *inside one organisation*, what an AI system was allowed to do and what it did (T=0 gate, signed receipts, hash-chained ledger). The control plane takes that evidence **across the organisational boundary**:

- Companies that run autonomous operations connect to it.
- Regulators connect to the same registry.
- A regulator can query, trace and audit an operator's decisions **live and without notice**, but only within what the operator has granted.
- Every answer carries a proof that the regulator can check without trusting the control plane.

This replaces audits that have to be prepared and attended in person with continuous, verifiable, selectively disclosed access:

| Today | With the control plane |
|---|---|
| Audit announced weeks ahead; operator assembles evidence | Evidence is committed and countersigned **as it is produced**; nothing to assemble |
| The regulator sees whatever the operator chose to compile | The regulator draws a **random sample that neither side can steer**, from a frozen population |
| A paper trail of screenshots and exports | Each record is **operator-signed and chained**; each disclosure is verifiable against the operator's public key |
| All-or-nothing data sharing (or none) | **Field-level selective disclosure**: personal data is withheld, but its existence and integrity stay provable |
| The operator does not know what was looked at | Every access, released or refused, is written to a **signed transparency log** that the operator reads |

![Regulator compliance view](../img/controlplane/01-regulator-compliance.png)

## Parties and roles

| Party | Roles | Can |
|---|---|---|
| Control plane | `cp_admin` | register participants and their public keys, issue credentials |
| Operator | `operator_admin`, `operator_agent` | register operations; submit signed evidence (agent: submit only); sign and revoke grants; read its compliance and the access log about its evidence |
| Regulator | `regulator` | read the registry; within a grant: live query, trace, compliance, random audit; read its own access log |

Credentials are hashed API keys bound to an organisation and a role. Separately, each organisation has **Ed25519 keys** registered with the control plane (rotation, and compromise revocation with a `compromised_after` time). Operators sign evidence and grants with them. The control plane signs ingest receipts, checkpoints, audit seeds, audit reports and access-log entries with its own key.

## Evidence model

Operators submit records of the types defined in [`config/regulatory_map.toml`](../../config/regulatory_map.toml):

- `decision_receipt`
- `human_oversight`
- `model_certificate`
- `policy_version`
- `monitoring_report`
- `incident_report`
- `operational_log`

Each record has two parts:

- **fields**: the content, which can be disclosed field by field;
- a public **envelope**: who, which operation, which type, when, which earlier records it `refs`, its position in the chain, and the commitment.

### Commitment and selective disclosure (`src/aiqf/controlplane/proofs.py`)

```
digest(f)     = SHA-256( C14N([salt_f, name_f, value_f]) )         128-bit random salt per field
commitment    = SHA-256( C14N(sorted(all field digests)) )
envelope      = {format, record_id, org_id, operation_id, record_type, occurred_at, refs, seq, prev, commitment}
envelope_hash = SHA-256( C14N(envelope) )            operator signs envelope_hash (Ed25519)
```

A disclosure contains:

- the envelope and the operator's signature;
- `{name: {value, salt}}` for the granted fields;
- the bare digests of the withheld fields, without their names.

The regulator recomputes the commitment. A match proves two things: the disclosed values are exactly what the operator signed when the record was made, and no field was added or removed. Withheld values and their names stay hidden; only the number of withheld fields is revealed. C14N is the platform's existing AIQF-C14N-1 ([cryptographic assurance](../assurance/cryptographic-assurance.md)).

### Two-party integrity

1. **The control plane cannot forge or alter evidence.** Every envelope is operator-signed, and every disclosure verifies against the operator's public key.
2. **The operator cannot rewrite evidence after the fact.** Each envelope names its predecessor (`seq`, `prev`). The control plane accepts only the next link, which rules out forks, gaps and rewrites. It then countersigns each ingest (`aiqf-cp-ingest/1`) and can publish signed heads (`aiqf-cp-checkpoint/1`). Once a regulator holds a countersigned head, nothing before it can change unnoticed.
3. **Insider tampering in the store is detected.** Evidence tables are append-only (SQLite triggers). If someone bypasses the triggers, `verify_operation` still recomputes every commitment from the vaulted fields, every chain link and both signatures (tested by dropping a trigger and editing a stored decision).

## Disclosure grants

A grant is an `aiqf-cp-grant/1` document **signed by the operator**. It names:

- the regulator and the operation;
- the purpose and the legal basis;
- the scope as `{record_type: [fields] | ["*"]}`;
- the data window (which records) and the validity window (when access is allowed);
- whether random audits are permitted.

Every regulator action names exactly one grant, so each access has one stated purpose and legal basis. Grant rules:

- Revocation and expiry take effect on the next request.
- A regulator cannot filter on a field it cannot see. A filter on a hidden value would let it probe that value.
- Personal-data fields are marked in the mapping, which makes them easy to leave out of scope. In the demo, the transaction id and the reviewer's rationale are withheld.

## Live query, traceability, compliance

**Live query** (`POST /v1/disclosure/query`) returns every matching record within scope. Each comes with its proof and ingest receipt, plus a fresh signed checkpoint.

**Decision pathway trace** (`GET /v1/records/{id}/trace`) walks the signed `refs` in two directions:

- *provenance* (what a decision cites): its model certificate and its locked policy;
- *consequence* (what cites it): the human review, and any incident.

Records in scope come with proofs. Records outside it appear as **signed envelopes only**: the regulator can see that a human review exists and is linked to the decision, even when the review's content is withheld.

![Query and trace](../img/controlplane/03-query-and-trace.png)

**Regulatory mapping and compliance alignment** (`GET /v1/operations/{id}/compliance`) has three layers, all validated at load time:

1. record types;
2. **pathway rules**: structural rules over the signed decision pathway, PW-1 to PW-4 (decision cites its certified model; decision cites its locked policy; human review is recorded when required; serious incidents are reported within 15 days);
3. **requirements** in four frameworks: EU AI Act Art. 9, 12, 14, 15, 26 and 73; ISO/IEC 42001; NIST AI RMF; SR 11-7. Each maps to evidence types, rules and integrity checks.

Each requirement gets one status: `met`, `partial`, `not_met`, or, in a regulator's view, `not_disclosed`. Evidence outside the grant is never reported as missing.

Each rule result also carries a **basis**:

- *verified*: the regulator can recheck it from the disclosed fields;
- *attested*: the control plane evaluated it on fields withheld from the regulator.

## Unannounced random audits

`POST /v1/audits` with `{grant_id, nonce, sample_size}`:

1. The **population** is frozen: the records of the audited type in the grant's data window, identified by its hash and the current signed head.
2. The control plane signs a seed statement over {audit id, nonce, population hash, head, sample size}. Ed25519 signatures are **deterministic**, so the control plane cannot try again for a different result, and the regulator cannot predict the signature when it picks its nonce. The audit id comes from the nonce, so each nonce gives exactly one audit.
3. `seed = SHA-256(seed_signature)`. The sample is the `n` records with the smallest `SHA-256(seed:record_id)`.
4. For each sampled record, the report includes its disclosure proof, the pathway rule results and its pathway. The report also covers chain integrity and the compliance alignment. The control plane signs it, stores it, and logs it for the operator.

Anyone holding the report and the control plane's public key can re-derive the sample (`/v1/audits/{id}/verify`, or the standalone verifier). The operator cannot prepare for the audit, because its evidence was fixed when it was submitted.

![Random audit](../img/controlplane/02-random-audit.png)

## Access transparency log

Every regulator action and grant change is written as a hash-chained entry signed by the control plane, whether it was released or refused. Each entry records who acted, under which grant, and which records and fields were disclosed. Each party reads the entries that concern it. A regulator keeps the `access_receipt` returned with each answer. `GET /v1/access-log/verify?expect=<entry_hash>` shows that the entry is still in the log, which also catches truncation of the newest entries; a chain alone cannot detect that.

![Operator access log](../img/controlplane/04-operator-access-log.png)

## Connecting an operation

`OperatorConnector` (`src/aiqf/controlplane/connector.py`) runs on the operator's side and holds the operator's signing key. It salts, commits, chains, signs and submits each record. It checks each countersigned ingest receipt before it moves its head forward.

`sync_receipts` bridges the platform's real T=0 decision receipts, and the test suite drives it from the governed API:

- each `predict` receipt becomes a `decision_receipt`;
- each released `approval.decide` receipt becomes a `human_oversight` record that cites its decision;
- the certificate and policy behind each receipt are linked;
- the original receipt hash and signature are carried along, so a regulator can also check them against the operator's receipt keyring.

## Running it

```bash
aiqf cp init --db artifacts/cp.db         # control-plane signing key + first admin credential (shown once)
rm artifacts/cp.db && aiqf cp demo --db artifacts/cp.db [--receipts-db artifacts/receipts.db]
aiqf cp serve --db artifacts/cp.db        # http://127.0.0.1:8100/console  ·  /docs for the OpenAPI
python scripts/verify_disclosure.py response.json --participants participants.json --control-plane-key cp.pem
```

The demo seeds two fictional operators, a bank (autonomous fraud interdiction) and a logistics company (an autonomous guided-vehicle fleet), and two fictional regulators, plus signed grants and 90 days of evidence. As in the rest of the platform, the data carries **planted defects**: two decisions routed to review have no recorded human decision, and one serious incident was reported after 21 days. Tests assert that compliance and a full-population audit find exactly those defects, and that the clean operator is `met` on every requirement.

`scripts/verify_disclosure.py` imports nothing from `aiqf`. It re-checks query, trace and audit responses against independently obtained public keys, and exits 1 on any tampering (tested).

## Limitations (not established)

- **Confidentiality relies on the control plane.** It holds full records so that it can answer live. Integrity does not rely on it, but confidentiality does. Next steps: encryption at rest under operator-held keys, or an operator-hosted vault mode in which the control plane keeps only commitments and the connector answers disclosures.
- **"Attested" rule results** on withheld fields are the control plane's word. Zero-knowledge predicate proofs would remove this.
- **Completeness:** the control plane proves that nothing submitted was changed, not that everything was submitted. Mitigations: decision receipts that the T=0 gate makes before acting, gap detection between receipt sequences, and reconciliation against operational volumes.
- **Signed times are asserted by the signer.** There is no external timestamp authority or public transparency-log anchoring yet.
- **Infrastructure is demo-grade:** a single SQLite node, API keys instead of mutual TLS/OIDC, no HSM/KMS, and no participant onboarding or verification workflow.
- **The regulatory mapping** consists of illustrative engineering interpretations, not legal advice. Whether a grant satisfies a statutory access right is a legal question the platform records but does not decide.
