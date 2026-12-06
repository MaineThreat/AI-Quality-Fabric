"""Receipt signing keyring: key versions, rotation, retirement and compromise revocation.

The keyring is PUBLIC (no private material). It is the trust anchor a verifier needs: for every receipt it says
which key may have signed it and when that key was valid.

    {"format": "aiqf-receipt-keyring/1",
     "keys": [{"key_id", "public_pem", "activated_at", "retired_at", "compromised_after", "reason"}]}

Verification rule for a receipt signed by key K at time t (the receipt's ``ended_at``):
  * K must be in the keyring;
  * activated_at(K) <= t;
  * t <= retired_at(K) + ROTATION_GRACE, if K was retired (normal rotation);
  * t <  compromised_after(K), if K was revoked as compromised - receipts signed earlier remain valid.

Rotation (`aiqf receipts rotate-key`) writes the new private key first (the service hot-reloads it), then retires
the old key and overwrites its private half, which is never needed again: old receipts verify with the public key.
Limitation (documented in docs/assurance/cryptographic-assurance.md): t is asserted by the signer. The hash chain
plus the monotonic-time check bounds back-dating to the gap between neighbouring receipts; an external timestamp
anchor removes it.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aiqf.control.signing import Signer, key_id

FORMAT = "aiqf-receipt-keyring/1"
ROTATION_GRACE = timedelta(seconds=60)  # in-flight requests that picked up the old key just before rotation
EPOCH = "1970-01-01T00:00:00+00:00"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s)


@dataclass
class KeyVersion:
    key_id: str
    public: Ed25519PublicKey
    activated_at: str
    retired_at: str | None = None
    compromised_after: str | None = None
    reason: str | None = None


class Keyring:
    def __init__(self, keys: list[KeyVersion]):
        self.keys = {k.key_id: k for k in keys}

    @classmethod
    def single(cls, public: Ed25519PublicKey) -> Keyring:
        return cls([KeyVersion(key_id(public), public, EPOCH)])

    @classmethod
    def from_doc(cls, doc: dict) -> Keyring:
        if doc.get("format") != FORMAT:
            raise ValueError(f"not a {FORMAT} document")
        out = []
        for e in doc["keys"]:
            pub = serialization.load_pem_public_key(e["public_pem"].encode())
            if not isinstance(pub, Ed25519PublicKey) or key_id(pub) != e["key_id"]:
                raise ValueError(f"keyring entry {e.get('key_id')} does not match its public key")
            out.append(KeyVersion(e["key_id"], pub, e["activated_at"], e.get("retired_at"),
                                  e.get("compromised_after"), e.get("reason")))
        return cls(out)

    @classmethod
    def load(cls, path: str | Path) -> Keyring:
        return cls.from_doc(json.loads(Path(path).read_text()))

    def check(self, kid: str, signed_at: str | None) -> tuple[bool, str]:
        k = self.keys.get(kid)
        if k is None:
            return False, f"signer key {kid} is not in the trusted keyring"
        if signed_at is None:
            return False, "receipt carries no signing time"
        t = _t(signed_at)
        if t < _t(k.activated_at):
            return False, f"signed at {signed_at}, before key {kid} was activated ({k.activated_at})"
        if k.compromised_after and t >= _t(k.compromised_after):
            return False, f"signed by key {kid} after its compromise at {k.compromised_after} ({k.reason})"
        if k.retired_at and t > _t(k.retired_at) + ROTATION_GRACE:
            return False, f"signed by key {kid} after it was retired at {k.retired_at}"
        return True, "key valid at signing time"

    def active(self) -> list[str]:
        return [k.key_id for k in self.keys.values() if not k.retired_at and not k.compromised_after]


# ---------------------------------------------------------------------- file operations (operator side)
def _read(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {"format": FORMAT, "keys": []}


def _write(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2))
    os.chmod(tmp, 0o644)  # public material
    os.replace(tmp, path)


def register(path: Path, signer: Signer, at: str | None = None) -> dict:
    doc = _read(path)
    if not any(e["key_id"] == signer.key_id for e in doc["keys"]):
        doc["keys"].append({"key_id": signer.key_id, "public_pem": signer.public_pem().decode(),
                            "activated_at": at or _now(), "retired_at": None, "compromised_after": None,
                            "reason": None})
        _write(path, doc)
    return doc


def rotate(key_path: Path, keyring_path: Path) -> tuple[str, str]:
    """Retire the current receipt key and activate a new one. Returns (old_key_id, new_key_id)."""
    old = Signer.load(key_path)
    register(keyring_path, old, EPOCH)  # an unregistered legacy key becomes valid for its history
    new = Signer.generate()
    tmp = key_path.with_suffix(".new")
    new.save(tmp)
    os.chmod(tmp, os.stat(key_path).st_mode & 0o777)
    register(keyring_path, new)  # trusted before it is used
    os.replace(tmp, key_path)    # the running service hot-reloads; the old private key is gone
    doc = _read(keyring_path)
    for e in doc["keys"]:
        if e["key_id"] == old.key_id and not e["retired_at"]:
            e["retired_at"] = _now()
    _write(keyring_path, doc)
    return old.key_id, new.key_id


def revoke(keyring_path: Path, kid: str, compromised_after: str, reason: str) -> dict:
    """Declare a key compromised from ``compromised_after``: receipts it signed from then on no longer verify."""
    _t(compromised_after)  # validate
    doc = _read(keyring_path)
    for e in doc["keys"]:
        if e["key_id"] == kid:
            e["compromised_after"], e["reason"] = compromised_after, reason
            _write(keyring_path, doc)
            return e
    raise KeyError(kid)
