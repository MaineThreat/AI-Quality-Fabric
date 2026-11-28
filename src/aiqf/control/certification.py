"""Model certification: a signed statement that a specific model artifact passed its release gate.

The certificate binds the model version to the SHA-256 of the exact artifact file, the gate outcome (including
fairness), the policy it was judged under, and an expiry. At T=0 the service refuses to act on a model whose
certificate is missing, unsigned, expired, issued by an unknown key, or whose artifact bytes no longer match.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aiqf.control import policy_lock, trust
from aiqf.control.signing import Signer, canonical, key_id, sha256, verify
from aiqf.scenarios import policies

CERT_FILE = "certificate.json"
PUBKEY_FILE = trust.CERT_PUBLIC_KEY
REVOCATIONS_FILE = trust.CERT_REVOCATIONS


def revocations(path: Path | None = None) -> dict:
    """The certificate revocation list in the trust directory (never inside the model tree it governs)."""
    path = path or trust.revocations_path()
    return json.loads(path.read_text()) if path.exists() else {}


def revoke(certificate_id: str, by: str, reason: str, path: Path | None = None) -> dict:
    """Revoke a certificate: from this moment the gate refuses every decision by that model.

    Monotonic: entries are only ever added; an existing revocation is never changed or removed."""
    path = path or trust.revocations_path()
    revs = revocations(path)
    if certificate_id in revs:
        return revs[certificate_id]
    revs[certificate_id] = {"revoked_at": datetime.now(UTC).replace(microsecond=0).isoformat(), "by": by,
                            "reason": reason}
    _atomic_write(path, json.dumps(revs, indent=2))
    return revs[certificate_id]


def merge_revocations(incoming: dict, path: Path | None = None) -> list[str]:
    """Union ``incoming`` into the live list (restore path). Live entries always win; nothing is removed.
    Returns the certificate ids that were added."""
    path = path or trust.revocations_path()
    live = revocations(path)
    added = [cid for cid in incoming if cid not in live]
    if added:
        _atomic_write(path, json.dumps(live | {cid: incoming[cid] for cid in added}, indent=2))
    return added


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text)
    os.chmod(tmp, 0o644)  # public, owner-writable only
    os.replace(tmp, path)


def export_public(signer: Signer, path: Path | None = None) -> Path:
    """Publish the certification public key as a trust anchor (operator / build step, not the pipeline)."""
    path = path or trust.cert_public_key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(signer.public_pem())
    os.chmod(path, 0o644)
    return path


def artifact_sha256(model_dir: Path, scenario: str) -> str:
    return sha256((model_dir / scenario / "model.joblib").read_bytes())


def issue(model_dir: Path, scenario: str, card: dict, signer: Signer, now: datetime | None = None) -> dict | None:
    """Certify a released model. A model that failed its gate gets no certificate - it can never be executed."""
    if not card["release_gate"]["passed"]:
        (model_dir / scenario / CERT_FILE).unlink(missing_ok=True)
        return None
    now = now or datetime.now(UTC)
    days = policies()["execution"]["certificate_validity_days"]
    body = {
        "certificate_id": f"cert-{uuid.uuid4().hex[:12]}",
        "scenario": scenario,
        "model_version": card["model_version"],
        "artifact_sha256": artifact_sha256(model_dir, scenario),
        "release_gate_passed": True,
        "fairness_passed": bool(card["release_gate"]["checks"].get("fairness", {}).get("passed", True)),
        "policy_sha256": policy_lock.combined(policy_lock.current_hashes()),
        "issued_at": now.replace(microsecond=0).isoformat(),
        "expires_at": (now + timedelta(days=days)).replace(microsecond=0).isoformat(),
        "issuer_key_id": signer.key_id,
    }
    doc = {"certificate": body, "signature": signer.sign(canonical(body))}
    (model_dir / scenario / CERT_FILE).write_text(json.dumps(doc, indent=2))
    return doc  # the public key is published to the trust directory separately (export_public), never here


def check(model_dir: Path, scenario: str, loaded_sha256: str | None, model_version: str | None,
          public_key, now: datetime | None = None, revoked: dict | None = None) -> tuple[bool, str, dict | None]:
    """(passed, reason, certificate body) for the T=0 certification gate."""
    path = model_dir / scenario / CERT_FILE
    if not path.exists():
        return False, "no certificate: model is not certified for execution", None
    if public_key is None:
        return False, "no certification public key configured", None
    doc = json.loads(path.read_text())
    body = doc.get("certificate", {})
    if not verify(public_key, canonical(body), doc.get("signature", "")):
        return False, "certificate signature invalid (tampered or wrong issuer)", body
    if body.get("issuer_key_id") != key_id(public_key):
        return False, "certificate issued by an untrusted key", body
    rev = (revocations() if revoked is None else revoked).get(body.get("certificate_id"))
    if rev:
        return False, f"certificate revoked at {rev['revoked_at']} by {rev['by']}: {rev['reason']}", body
    now = now or datetime.now(UTC)
    if datetime.fromisoformat(body["expires_at"]) <= now:
        return False, f"certificate expired at {body['expires_at']}", body
    if body.get("model_version") != model_version:
        return False, "certificate is for a different model version", body
    on_disk = artifact_sha256(model_dir, scenario)
    if on_disk != body["artifact_sha256"]:
        return False, "model artifact on disk does not match the certified hash", body
    if loaded_sha256 != body["artifact_sha256"]:
        return False, "model loaded in memory does not match the certified hash", body
    return True, f"certified until {body['expires_at']}", body
