# Cryptographic assurance

This document specifies how decision evidence is serialised, signed, chained, rotated, revoked and independently
verified, and states the limits of each guarantee. Every claim maps to a test in
`tests/test_crypto_assurance.py` or `tests/test_atomic_execution.py`.

## 1. Authorities and keys

| Key | Holder | Signs | Private key at runtime? | Public material |
|---|---|---|---|---|
| Certification (`secrets/signing/certification_ed25519.pem`) | build / CI | model certificates | **No.** The API image contains only the public key, and the build key is ephemeral. | `secrets/trust/certification_ed25519.pub.pem` (in the image: `/app/trust`, outside the model tree) |
| Receipt (`secrets/receipts/receipts_ed25519.pem`) | API service | decision receipts | Yes, mounted read-only from its own directory (0640, operator group) | `secrets/trust/receipt_keyring.json` |

All signatures are Ed25519 (RFC 8032). A key's id is the first 16 hex characters of SHA-256 over the raw 32-byte
public key. Public trust anchors (certification public key, receipt keyring, certificate revocations) live in
`secrets/trust/`, a separate operator-written domain that every service mounts read-only and that is never inside
the tree it protects (threat model T2). The receipt key sits in a directory of its own for two reasons:
- the container mounts that **directory**, so an atomic key replacement is visible without a restart (a
  single-file bind mount pins the old inode);
- the runtime never sees the certification key.

## 2. Canonical form: AIQF-C14N-1

Only canonical bytes are ever hashed or signed. A value is serialised as JSON with:

1. object keys sorted by Unicode code point, at every depth;
2. no insignificant whitespace (`,` and `:` separators only);
3. all non-ASCII characters escaped as `\uXXXX` (UTF-16 surrogate pairs above U+FFFF), so the bytes are ASCII;
4. integers in decimal with no exponent, of arbitrary size;
5. floats in the **shortest representation that round-trips** to the same IEEE-754 double (Python `repr`), with
   `-0.0` preserved;
6. `NaN`, `Infinity` and `-Infinity` **rejected**;
7. no implicit conversion. The only non-JSON types accepted are `datetime`/`date` (ISO 8601 via `isoformat()`),
   `Path` (string), and NumPy scalars (their exact Python value). Anything else, a `set` for example, raises
   instead of being converted to a string whose order depends on the run.

**Invariant:** `C14N(parse(C14N(x))) == C14N(x)`. The verifier re-serialises the parsed body, so this must hold
for every value. The test suite checks it on 2,000 randomised nested documents (Unicode including astral-plane
characters and U+2028, extreme floats, large integers). The same test checks that the independent implementation
in `scripts/verify_receipts.py` produces **identical bytes**. A golden vector pins the specification, so any change
to it is visible as a breaking change.

*Relation to RFC 8785 (JCS):* JCS sorts keys by UTF-16 code units and formats numbers in the ECMAScript style.
AIQF-C14N-1 sorts by code point and uses Python's shortest round-trip floats. The two agree for every key in this
platform (all ASCII), but they are not interchangeable in general. A verifier in another language must follow the
rules above, not JCS.

## 3. Receipts

```
receipt_hash = SHA-256( prev_hash_hex_ascii || C14N(body) )
signature    = Ed25519( receipt_key, bytes.fromhex(receipt_hash) )
```

`body` includes:
- `receipt_id`, `ended_at` (the signing time), `signer_key_id` and `prev_hash`;
- every gate check;
- the operator, model, certificate and policy hash;
- `input_sha256` (the hash of the sealed canonical input) and the released `result`.

The first receipt chains to 64 zeros. Receipts are append-only: database triggers reject UPDATE and DELETE. They
are written in the **same transaction** as the action they authorise; see `execution-control.md` §Atomicity.

## 4. Key rotation

`aiqf receipts rotate-key` (also run by `aiqf init-secrets --force`) does four things:

1. generates a new key and **registers it in the keyring before use**;
2. atomically replaces the key file; the running service's `FileSigner` picks up the new key on its next receipt
   with no restart. Each receipt takes one immutable key snapshot, so a key id can never be paired with another
   key's signature;
3. marks the old key `retired_at`;
4. overwrites the old private key. It is never needed again, because old receipts verify with the old **public**
   key kept in the keyring.

The verifier accepts a receipt only if its key was active at the signing time:
`activated_at ≤ t ≤ retired_at + 60 s`. The 60-second grace covers requests in flight during the switch. At
start-up the service refuses to run if a keyring exists and its own key is not an active entry in it, because it
would otherwise sign evidence that no verifier trusts.

## 5. Revocation

There are three kinds of revocation, and none of them edits or deletes evidence.

| What | Command | Effect |
|---|---|---|
| API credential | `aiqf keys revoke --key-id … --by … --reason …` | The key file is re-read on change. The credential stops authenticating, and an in-flight request using it fails the commit-time fence and rolls back. |
| Model certificate | `aiqf certify --revoke CERT_ID --by … --reason …` | The gate refuses every decision by that model, including one in flight (fence). The revocation is written to the audit ledger. |
| Receipt key (compromise) | `aiqf receipts revoke-key --key-id … --compromised-after T --reason …` | Receipts that key signed at or after `T` no longer verify; earlier receipts remain valid. The service refuses to start with a revoked key. |
| A decision receipt | `POST /v1/receipts/{id}/revoke` (role with `signoff`) | Appends a signed `receipt.revoke` receipt through the same atomic gate. The original stays valid as evidence of what happened and is reported as *revoked*. A revocation cannot itself be revoked, and a receipt cannot be revoked twice. |

## 6. Independent verification

```bash
aiqf receipts export --out bundle/            # receipts.jsonl, sealed_inputs.jsonl, keyring.json, manifest.json
python -I scripts/verify_receipts.py bundle/ --trusted-keyring published_keyring.json --expect-head <hash>
```

The verifier is one file. It imports nothing from `aiqf` (enforced by a test) and depends only on the standard
library and `cryptography`. It checks:
- the file hashes in the manifest;
- content hashes, chain links and signatures;
- key validity at signing time;
- that signing time is monotonic;
- that each sealed input matches the hash its receipt committed to;
- the expected head.

The tests prove that it accepts a genuine bundle across a key rotation. They also prove that it rejects each of
the following, even when the attacker recomputes the manifest:
- an edited score;
- a deleted receipt;
- a reordered pair;
- a truncation that leaves an orphaned sealed input;
- a consistent truncated prefix (caught only with `--expect-head`);
- a keyring that does not contain the signer.

## 7. Limits (stated, not hidden)

1. **The keyring is the trust anchor.** If the verifier uses the keyring inside the bundle, an attacker who
   rewrites the whole bundle under their own key passes. The verifier warns in that case. A real verification uses
   a keyring obtained independently, for example published with the release or held by the second line of defence.
2. **Truncation of the newest receipts** is detectable only against a head hash published out of band
   (`--expect-head`). Anchoring the head periodically to an external transparency log or RFC 3161 timestamp
   authority would make this automatic. That is not implemented.
3. **Signing time is asserted by the signer.** The chain and the monotonic-time check bound back-dating to the gap
   between neighbouring receipts. A test shows that a correctly signed, back-dated receipt is detected. An insider
   holding the live key can still write *new* receipts with plausible times until the key is revoked. Only
   external timestamping or hardware-held keys (§8) narrow that window.
4. **Certificate keys are single-version.** Model certificates are short-lived (90 days) and re-issued by CI, so
   rotating the certification key means re-certifying. A keyring for certificates is a planned extension.
5. **Ed25519 only.** This is not a post-quantum scheme. Receipts record `signer_key_id`, so a future algorithm can
   be introduced as a new key version without invalidating history.

## 8. Hardware-backed signing: evaluation

| Option | What it adds | Cost / constraint | Fit for v0.1 |
|---|---|---|---|
| Cloud KMS / HSM (AWS KMS, GCP Cloud KMS, Azure Managed HSM). Ed25519 support varies by provider: confirm per provider. | The private key is non-exportable; signing is an authenticated, logged API call; rotation and disable are native. | Network round-trip per receipt (~5–20 ms), vendor dependency, and receipts must be batched or rate-planned. | **Recommended next step** for any hosted deployment. |
| PKCS#11 HSM / YubiHSM 2 | Non-exportable key on premises; tamper-evident. | Hardware, PKCS#11 integration, physical custody. | Appropriate for regulated on-prem deployments. |
| TPM 2.0 | Key sealed to the host. | Ed25519 is not universally supported; host-bound, which complicates HA. | Not recommended as the primary option. |
| Software key + secrets manager (current design + Vault/KMS-wrapped file) | Encrypted at rest, access-audited delivery. | The key is in process memory while running. | Minimum for shared environments. |

**Integration point.** `ReceiptStore` needs only an object with `current()` returning something with `key_id` and
`sign(bytes) -> base64`. A `KmsSigner` implementing that interface replaces `FileSigner` without touching the
gate, the chain format or the verifier. The verifier is unchanged because it needs only public keys.

**Decision for Release 0.1:** software Ed25519 keys with rotation and compromise revocation, documented as such.
HSM/KMS signing is the first hardening item for a production deployment. It is not claimed as implemented.
