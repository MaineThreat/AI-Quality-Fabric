"""Operational resilience: consistent signed backups, verification, and restore with a recovery receipt.

    aiqf backup create  --out backups/           # consistent snapshot of governance + receipt stores (+ models)
    aiqf backup verify  backups/<id>             # against the INDEPENDENT trust anchor (live keyring)
    aiqf backup restore backups/<id> --by NAME   # verify first; preserve damage; restore; carry revocations forward

Consistency: both stores are captured at ONE instant (SHARED locks on both files during the copy; in
rollback-journal mode no writer can commit while they are held).

Trust (threat model T7): a backup can never establish its own trust. Verification and restore require the live
receipt keyring from the trust directory, or one the verifier supplies; the keyring copy inside the backup is kept
only as a record and is never consulted. With no independent anchor, verification and restore fail closed.

INV-1, monotonic security state: no restore, recovery, migration or rollback may reduce the security restrictions
or revocation state in force immediately before the operation. Concretely, restore:
  * never touches the trust directory except to ADD certificate revocations (live list, the backup's record of it
    and `certificate.revoked` events from the pre-restore ledger are unioned);
  * never touches API credentials or the receipt keyring;
  * re-applies every authentic `receipt.revoke` found in the pre-restore chain to the restored chain;
  * re-records carried-forward certificate revocations on the restored audit ledger;
  * checks the invariant before reporting success, and refuses to report success if it does not hold.

Not in a backup: private keys and API key hashes (secrets manager; docs/assurance/operational-resilience.md).
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from aiqf.control import certification, policy_lock
from aiqf.control import trust as trust_paths
from aiqf.control.keyring import Keyring
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import canonical, sha256, verify
from aiqf.governance.ledger import Ledger, create_private

FORMAT = "aiqf-backup/2"


class TrustAnchorMissing(RuntimeError):
    """No independent trust anchor: a backup must not be verified against keys it supplies itself."""


class InvariantViolation(RuntimeError):
    """INV-1 would be violated: the operation would weaken security state."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _hash_file(p: Path) -> str:
    return sha256(p.read_bytes())


class _NullSigner:
    """Read-only access to a receipt store (verification never signs)."""

    key_id = "none"

    def current(self):
        raise RuntimeError("read-only receipt store")


def _chain_state(gov: Path, rc: Path, trust: Keyring) -> dict:
    out: dict = {}
    try:
        led = Ledger(gov, readonly=True)  # verification never writes: works on a store we may only read
        out["ledger"] = led.verify()
        led.close()
    except sqlite3.DatabaseError as e:
        out["ledger"] = {"valid": False, "error": f"unreadable: {e}"}
    try:
        st = ReceiptStore(rc, _NullSigner(), readonly=True)
        out["receipts"] = st.verify_chain(trust)
        st.db.close()
    except sqlite3.DatabaseError as e:
        out["receipts"] = {"valid": False, "error": f"unreadable: {e}"}
    return out


def _require_anchor(trust: Keyring | None) -> Keyring:
    if not isinstance(trust, Keyring) or not trust.keys:
        raise TrustAnchorMissing("no independent trust anchor (receipt keyring) available: refusing to treat a "
                                 "backup as authentic. Supply the live keyring or --trusted-keyring.")
    return trust


def load_anchor(path: Path | None = None) -> Keyring:
    path = path or trust_paths.keyring_path()
    if not path.exists():
        raise TrustAnchorMissing(f"trust anchor {path} not found")
    try:
        return _require_anchor(Keyring.load(path))
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        raise TrustAnchorMissing(f"trust anchor {path} is invalid: {e}") from None


# ---------------------------------------------------------------------- create
def create(out_root: Path, ledger_path: Path, receipts_path: Path, model_dir: Path, signer,
           keyring_path: Path | None = None) -> dict:
    anchor = load_anchor(keyring_path)  # a backup nobody could verify independently is refused up front
    s = signer.current()
    if s.key_id not in anchor.active():
        raise TrustAnchorMissing(f"signing key {s.key_id} is not active in the trust anchor: the backup could "
                                 "not be verified independently")
    backup_id = "bkp-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
    out = out_root / backup_id
    out.mkdir(parents=True)
    t0 = time.perf_counter()
    src = sqlite3.connect(ledger_path, isolation_level=None, timeout=30)
    try:
        src.execute("ATTACH DATABASE ? AS rc", (str(receipts_path),))
        src.execute("BEGIN")  # deferred: the two SELECTs take SHARED locks on both files and hold them
        src.execute("SELECT COUNT(*) FROM main.audit_events").fetchone()
        src.execute("SELECT COUNT(*) FROM rc.receipts").fetchone()
        for name, schema in (("governance.db", "main"), ("receipts.db", "rc")):
            create_private(out / name)  # backups hold sealed inputs too: no world access
            dst = sqlite3.connect(out / name)
            src.backup(dst, name=schema)
            dst.close()
        src.execute("COMMIT")
    finally:
        src.close()
    shutil.copytree(model_dir, out / "models", ignore=shutil.ignore_patterns("*.tmp"))
    record = out / "trust_record"  # for the record only: NEVER used to verify this backup
    record.mkdir()
    for p in (trust_paths.revocations_path(), keyring_path or trust_paths.keyring_path()):
        if p.exists():
            shutil.copy2(p, record / p.name)
    shutil.copy2(policy_lock.lock_path(), out / "policy.lock.json")
    chains = _chain_state(out / "governance.db", out / "receipts.db", anchor)
    files = {str(p.relative_to(out)): _hash_file(p) for p in sorted(out.rglob("*")) if p.is_file()}
    body = {"format": FORMAT, "backup_id": backup_id, "created_at": _now(),
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "ledger": chains["ledger"], "receipts": {k: v for k, v in chains["receipts"].items()
                                                     if k in ("valid", "receipts", "head_hash")},
            "files": files}
    manifest = {"manifest": body, "signer_key_id": s.key_id, "signature": s.sign(canonical(body))}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return {"path": str(out)} | body


# ---------------------------------------------------------------------- verify
def check(backup: Path, trust: Keyring | None) -> dict:
    """Verify a backup against an INDEPENDENT trust anchor. Reports integrity (does the content match its own
    manifest?) and authenticity (was the manifest signed by a key the external anchor trusts at that time?)
    separately; valid only if both hold. Raises TrustAnchorMissing when no anchor is supplied."""
    ring = _require_anchor(trust)
    doc = json.loads((backup / "manifest.json").read_text())
    body = doc["manifest"]
    integrity: list[str] = []
    for name, digest in body["files"].items():
        p = backup / name
        if not p.exists():
            integrity.append(f"missing file {name}")
        elif _hash_file(p) != digest:
            integrity.append(f"file {name} does not match the manifest")
    present = {str(p.relative_to(backup)) for p in backup.rglob("*") if p.is_file()} - {"manifest.json"}
    if present - set(body["files"]):
        integrity.append(f"unexpected files: {sorted(present - set(body['files']))[:5]}")
    authenticity: list[str] = []
    k = ring.keys.get(doc.get("signer_key_id"))
    if k is None:
        authenticity.append(f"manifest signer {doc.get('signer_key_id')} is not in the independent trust anchor")
    elif not verify(k.public, canonical(body), doc.get("signature", "")):
        authenticity.append("manifest signature invalid")
    else:
        ok, why = ring.check(k.key_id, body.get("created_at"))
        if not ok:
            authenticity.append(why)
    if not integrity and not authenticity:
        chains = _chain_state(backup / "governance.db", backup / "receipts.db", ring)
        if not chains["ledger"].get("valid") or chains["ledger"].get("head_hash") != body["ledger"].get("head_hash"):
            integrity.append("audit ledger chain invalid or differs from the manifest")
        if not chains["receipts"].get("valid") or \
                chains["receipts"].get("head_hash") != body["receipts"].get("head_hash"):
            authenticity.append("receipt chain invalid under the independent trust anchor, or differs from the "
                                "manifest")
    return {"valid": not integrity and not authenticity, "backup_id": body["backup_id"],
            "created_at": body["created_at"], "receipts": body["receipts"].get("receipts"),
            "events": body["ledger"].get("events"),
            "integrity": {"ok": not integrity, "problems": integrity},
            "authenticity": {"ok": not authenticity, "problems": authenticity,
                             "trust_anchor_keys": sorted(ring.keys)},
            "problems": integrity + authenticity}


# ---------------------------------------------------------------------- security state (INV-1)
def _authentic_receipt_revocations(receipts_path: Path, ring: Keyring) -> dict[str, dict]:
    """target receipt_id -> revocation, from every receipt.revoke row whose signature verifies under the anchor.
    Read even from a damaged chain: carrying a revocation forward only ever ADDS a restriction."""
    out: dict[str, dict] = {}
    if not receipts_path.exists():
        return out
    try:
        db = sqlite3.connect(f"file:{receipts_path}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT * FROM receipts WHERE action='receipt.revoke' AND outcome='released'").fetchall()
        db.close()
    except sqlite3.DatabaseError:
        return out
    for r in rows:
        k = ring.keys.get(r["signer_key_id"])
        if k is None or not verify(k.public, bytes.fromhex(r["receipt_hash"]), r["signature"]):
            continue
        body = json.loads(r["body"])
        if sha256(r["prev_hash"].encode() + canonical(body)) != r["receipt_hash"]:
            continue
        out.setdefault(r["subject"], {"revoking_receipt_id": r["receipt_id"],
                                      "reason": (body.get("result") or {}).get("reason", ""),
                                      "revoked_at": body.get("ended_at")})
    return out


def _ledger_cert_revocations(ledger_path: Path) -> dict[str, dict]:
    if not ledger_path.exists():
        return {}
    try:
        db = sqlite3.connect(f"file:{ledger_path}?mode=ro", uri=True)
        rows = db.execute("SELECT subject_id, actor, event_time, payload FROM audit_events "
                          "WHERE action='certificate.revoked'").fetchall()
        db.close()
    except sqlite3.DatabaseError:
        return {}
    return {r[0]: {"revoked_at": r[2], "by": r[1], "reason": json.loads(r[3]).get("reason", "see ledger")}
            for r in rows}


def security_state(ledger_path: Path, receipts_path: Path, ring: Keyring) -> dict:
    """The restrictions in force, as sets (used to check INV-1 before and after an operation)."""
    certs = set(certification.revocations()) | set(_ledger_cert_revocations(ledger_path))
    receipts = set(_authentic_receipt_revocations(receipts_path, ring))
    return {"revoked_certificates": certs, "revoked_receipts": receipts,
            "keyring_sha256": _hash_file(trust_paths.keyring_path()) if trust_paths.keyring_path().exists() else None}


# ---------------------------------------------------------------------- restore
def restore(backup: Path, ledger_path: Path, receipts_path: Path, model_dir: Path, signer, by: str,
            keyring_path: Path | None = None) -> dict:
    """Restore a backup verified against the INDEPENDENT trust anchor, preserving the damaged state and every
    security decision made after the backup point (INV-1). The restore itself is receipted."""
    t0 = time.perf_counter()
    ring = load_anchor(keyring_path)
    v = check(backup, ring)
    if not v["valid"]:
        raise RuntimeError(f"refusing to restore an unverifiable backup: {v['problems']}")

    # ---- security state in force BEFORE the operation (from every source that survives the damage)
    before = security_state(ledger_path, receipts_path, ring)
    pre_receipt_revs = _authentic_receipt_revocations(receipts_path, ring)
    pre_cert_revs = _ledger_cert_revocations(ledger_path)
    pre_chains = _chain_state(ledger_path, receipts_path, ring) if receipts_path.exists() else {}

    # ---- certificate revocations: monotonic union into the LIVE trust list (never overwritten)
    record = backup / "trust_record" / trust_paths.CERT_REVOCATIONS
    backup_revs = json.loads(record.read_text()) if record.exists() else {}
    added_certs = certification.merge_revocations(backup_revs | pre_cert_revs)

    # ---- swap the stores (damaged state preserved for forensics, never deleted)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    preserved = []
    for p in (ledger_path, receipts_path, model_dir):
        for q in (p, Path(str(p) + "-journal"), Path(str(p) + "-wal"), Path(str(p) + "-shm")):
            if q.exists():
                aside = q.with_name(f"{q.name}.pre-restore-{stamp}")
                q.rename(aside)
                preserved.append(str(aside))
    shutil.copy2(backup / "governance.db", ledger_path)
    shutil.copy2(backup / "receipts.db", receipts_path)
    for p in (ledger_path, receipts_path):
        # A setgid state directory is shared with the service through the operator group (compose layout): keep
        # group write so the API can use the restored stores. Never world access.
        os.chmod(p, 0o660 if p.parent.stat().st_mode & stat.S_ISGID else 0o640)
    shutil.copytree(backup / "models", model_dir)

    # ---- carry forward security decisions made after the backup point
    store = ReceiptStore(receipts_path, signer)
    restored_ids = {r[0] for r in store.db.execute("SELECT receipt_id FROM receipts").fetchall()}
    already = store.revocations()
    carried, lost_targets = [], []
    operator = {"actor": by, "role": "operator", "key_id": None, "scenarios": None}
    for target, rev in sorted(pre_receipt_revs.items()):
        if target in already:
            continue
        if target not in restored_ids:
            lost_targets.append(target)  # the revoked receipt itself post-dates the backup: nothing to revoke
            continue
        r = store.issue({"action": "receipt.revoke", "outcome": "released", "scenario": None, "subject": target,
                         "started_at": _now(), "operator": operator,
                         "checks": [{"gate": "inv1_carry_forward", "passed": True,
                                     "detail": "revocation made after the backup point, re-applied on restore"}],
                         "result": {"revoked_receipt_id": target, "reason": rev["reason"],
                                    "carried_forward_from": rev["revoking_receipt_id"]}})
        carried.append({"target": target, "receipt_id": r["receipt_id"], "from": rev["revoking_receipt_id"]})
    led = Ledger(ledger_path)
    restored_ledger_certs = _ledger_cert_revocations(ledger_path)
    for cid, rev in sorted(pre_cert_revs.items()):
        if cid not in restored_ledger_certs:
            led.record(by, "operator", "certificate.revoked", None, cid,
                       {"reason": rev["reason"], "carried_forward": True, "originally_revoked_at": rev["revoked_at"]})

    # ---- INV-1: nothing that was restricted before may be unrestricted now
    after = security_state(ledger_path, receipts_path, ring)
    weakened = {
        "revoked_certificates": sorted(before["revoked_certificates"] - after["revoked_certificates"]),
        "revoked_receipts": sorted((before["revoked_receipts"] - after["revoked_receipts"]) - set(lost_targets)),
        "keyring_changed": before["keyring_sha256"] != after["keyring_sha256"],
    }
    inv1 = not weakened["revoked_certificates"] and not weakened["revoked_receipts"] and \
        not weakened["keyring_changed"]

    manifest_sha = _hash_file(backup / "manifest.json")
    rb = pre_chains.get("receipts", {})
    lost = None
    if rb.get("receipts") is not None and v["receipts"] is not None:
        lost = max(0, rb["receipts"] - v["receipts"])
    rto = round(time.perf_counter() - t0, 3)
    receipt = store.issue({
        "action": "system.restore", "outcome": "released" if inv1 else "refused", "scenario": None,
        "subject": v["backup_id"], "started_at": _now(), "operator": operator,
        "checks": [{"gate": "backup_verification", "passed": True,
                    "detail": "integrity and authenticity verified against the independent trust anchor"},
                   {"gate": "inv1_monotonic_security_state", "passed": inv1,
                    "detail": "no revocation or trust restriction was lost" if inv1 else f"weakened: {weakened}"}],
        "result": {"backup_id": v["backup_id"], "backup_created_at": v["created_at"],
                   "backup_manifest_sha256": manifest_sha, "restored_receipts": v["receipts"],
                   "restored_events": v["events"], "pre_restore_state": pre_chains,
                   "receipts_after_backup_point": lost, "preserved_damaged_state": preserved,
                   "certificate_revocations_merged": added_certs, "receipt_revocations_carried_forward": carried,
                   "revoked_receipts_lost_with_their_target": lost_targets, "restore_seconds": rto}})
    store.db.close()
    led.record(by, "operator", "system.restored", None, v["backup_id"],
               {"receipt_id": receipt["receipt_id"], "backup_manifest_sha256": manifest_sha, "inv1": inv1})
    post = {"ledger": led.verify()}
    led.close()
    post["receipts"] = _chain_state(ledger_path, receipts_path, ring)["receipts"]
    if not inv1:
        raise InvariantViolation(f"restore would weaken security state {weakened}; recorded in {receipt['receipt_id']}")
    return {"restored": v["backup_id"], "recovery_receipt_id": receipt["receipt_id"], "rto_seconds": rto,
            "receipts_after_backup_point": lost, "preserved": preserved, "pre_restore": pre_chains,
            "post_restore": post, "inv1_monotonic_security_state": inv1,
            "certificate_revocations_merged": added_certs, "receipt_revocations_carried_forward": carried,
            "policy_lock_ok": policy_lock.status()["ok"],
            "valid": post["ledger"]["valid"] and post["receipts"]["valid"]}
