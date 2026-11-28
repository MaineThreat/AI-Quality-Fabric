#!/usr/bin/env python3
"""Independent verifier for an AIQF decision-receipt evidence bundle.

    python scripts/verify_receipts.py BUNDLE_DIR [--trusted-keyring FILE] [--expect-head HASH]

Deliberately standalone: it imports NOTHING from the aiqf package - only the Python standard library and the
`cryptography` package for Ed25519 - and re-implements the canonical form (AIQF-C14N-1) from its specification
in docs/assurance/cryptographic-assurance.md. A reviewer can read this one file and trust the result without
trusting the platform that produced the evidence.

Checks, for every receipt in chain order:
  1. manifest: every bundle file matches the SHA-256 recorded in manifest.json;
  2. content: receipt_hash == SHA-256(prev_hash || C14N(body));
  3. chain: prev_hash equals the previous receipt's hash (genesis = 64 zeros) - nothing removed or reordered;
  4. signature: Ed25519 over the receipt hash by the key named in the receipt, found in the TRUSTED keyring;
  5. key validity: the key was active at the receipt's signing time (activation, retirement + grace, compromise);
  6. time: signing time never goes backwards along the chain;
  7. sealed inputs: each sealed input hashes to the input_sha256 its receipt committed to;
  8. head: optionally, the final hash equals one published out of band (--expect-head) - detects truncation.
Receipts withdrawn by a released `receipt.revoke` receipt are reported as revoked (still authentic).

Trust: by default the keyring inside the bundle is used and a warning says so; pass --trusted-keyring with a copy
obtained independently (e.g. from the published release) for a real verification.
Exit status: 0 = valid, 1 = invalid, 2 = usage / unreadable bundle.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS = "0" * 64
ROTATION_GRACE = timedelta(seconds=60)
KEYRING_FORMAT = "aiqf-receipt-keyring/1"


def c14n(obj) -> bytes:
    """AIQF-C14N-1: sorted keys, no whitespace, ASCII-escaped, shortest round-trip floats, no NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_keyring(doc: dict) -> dict:
    if doc.get("format") != KEYRING_FORMAT:
        raise ValueError("keyring has an unknown format")
    ring = {}
    for e in doc["keys"]:
        pub = serialization.load_pem_public_key(e["public_pem"].encode())
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError(f"keyring entry {e['key_id']} is not Ed25519")
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if h(raw)[:16] != e["key_id"]:
            raise ValueError(f"keyring entry {e['key_id']} does not match its public key")
        ring[e["key_id"]] = e | {"_pub": pub}
    return ring


def key_valid(k: dict | None, t: str) -> str | None:
    if k is None:
        return "signer key is not in the trusted keyring"
    at = datetime.fromisoformat(t)
    if at < datetime.fromisoformat(k["activated_at"]):
        return "signed before the key was activated"
    if k.get("compromised_after") and at >= datetime.fromisoformat(k["compromised_after"]):
        return f"signed after the key was compromised ({k.get('reason')})"
    if k.get("retired_at") and at > datetime.fromisoformat(k["retired_at"]) + ROTATION_GRACE:
        return "signed after the key was retired"
    return None


def verify_bundle(bundle: Path, trusted_keyring: Path | None = None, expect_head: str | None = None) -> dict:
    manifest = json.loads((bundle / "manifest.json").read_text())
    problems: list[str] = []
    for name, digest in manifest["files"].items():
        if h((bundle / name).read_bytes()) != digest:
            problems.append(f"manifest: {name} does not match its recorded hash")
    warnings = []
    if trusted_keyring:
        ring = load_keyring(json.loads(trusted_keyring.read_text()))
    else:
        ring = load_keyring(json.loads((bundle / "keyring.json").read_text()))
        warnings.append("verified against the keyring INSIDE the bundle; pass --trusted-keyring for independent trust")

    prev, last_t, n, revoked, inputs, signed_by = GENESIS, "", 0, {}, {}, {}
    for line in (bundle / "receipts.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        body, rid = r["body"], r["receipt_id"]
        where = f"receipt {n + 1} ({rid})"
        if body.get("receipt_id") != rid:
            problems.append(f"{where}: receipt id differs from its signed body")
        if h(r["prev_hash"].encode() + c14n(body)) != r["receipt_hash"]:
            problems.append(f"{where}: content altered")
        if r["prev_hash"] != prev or body.get("prev_hash") != prev:
            problems.append(f"{where}: chain link broken (receipt removed, inserted or reordered)")
        if body.get("signer_key_id") != r["signer_key_id"]:
            problems.append(f"{where}: signer key id differs from its signed body")
        k = ring.get(r["signer_key_id"])
        try:
            if k is None:
                raise InvalidSignature
            k["_pub"].verify(base64.b64decode(r["signature"]), bytes.fromhex(r["receipt_hash"]))
        except (InvalidSignature, ValueError):
            problems.append(f"{where}: signature invalid")
        why = key_valid(k, body.get("ended_at", ""))
        if why:
            problems.append(f"{where}: {why}")
        if body.get("ended_at", "") < last_t:
            problems.append(f"{where}: signing time goes backwards (back-dated)")
        if body.get("action") == "receipt.revoke" and body.get("outcome") == "released":
            revoked[body.get("subject")] = rid
        if "input_sha256" in body:
            inputs[rid] = body["input_sha256"]
        signed_by[r["signer_key_id"]] = signed_by.get(r["signer_key_id"], 0) + 1
        prev, last_t, n = r["receipt_hash"], body.get("ended_at", ""), n + 1

    sealed_path = bundle / "sealed_inputs.jsonl"
    for line in sealed_path.read_text().splitlines() if sealed_path.exists() else []:
        if not line.strip():
            continue
        s = json.loads(line)
        if h(c14n(s["input"])) != s["input_sha256"] or inputs.get(s["receipt_id"]) != s["input_sha256"]:
            problems.append(f"sealed input for {s['receipt_id']} does not match the hash its receipt committed to")
    if n != manifest["receipts"] or prev != manifest["head_hash"]:
        problems.append("receipt count or head hash differs from the manifest (truncated or extended)")
    if expect_head and prev != expect_head:
        problems.append(f"head hash {prev[:16]}... differs from the expected published head")
    return {"valid": not problems, "receipts": n, "head_hash": prev, "signed_by": signed_by,
            "revoked_receipts": revoked, "problems": problems, "warnings": warnings}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("bundle", type=Path)
    ap.add_argument("--trusted-keyring", type=Path)
    ap.add_argument("--expect-head")
    a = ap.parse_args(argv)
    try:
        res = verify_bundle(a.bundle, a.trusted_keyring, a.expect_head)
    except (OSError, ValueError, KeyError) as e:
        print(f"cannot read bundle: {e}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
