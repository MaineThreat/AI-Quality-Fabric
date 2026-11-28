"""Operational resilience: consistent signed backups, verification, and restore with a recovery receipt.

    aiqf backup create  --out backups/           # consistent snapshot of governance + receipt stores (+ models)
    aiqf backup verify  backups/<id>             # signature, file hashes, both hash chains, recorded heads
    aiqf backup restore backups/<id> --by NAME   # verify first; preserve the damaged state; restore; receipt it

Consistency: the governance store and the receipt store are captured at ONE instant. The snapshot connection holds
SQLite SHARED locks on both files for the duration of the copy; in rollback-journal mode no writer can commit while
a shared lock is held, so an action can never be captured without its receipt (or vice versa).

What is NOT in a backup: private keys and API key hashes. They belong in a secrets manager with its own backup
(docs/assurance/operational-resilience.md). The public receipt keyring IS included so the backup verifies alone.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from aiqf.control import policy_lock
from aiqf.control.keyring import Keyring
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import canonical, sha256, verify
from aiqf.governance.ledger import Ledger

FORMAT = "aiqf-backup/1"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _hash_file(p: Path) -> str:
    return sha256(p.read_bytes())


def _chain_state(gov: Path, rc: Path, trust) -> dict:
    out: dict = {}
    try:
        led = Ledger(gov)
        out["ledger"] = led.verify()
        led.close()
    except sqlite3.DatabaseError as e:
        out["ledger"] = {"valid": False, "error": f"unreadable: {e}"}
    try:
        st = ReceiptStore(rc, _NullSigner())
        out["receipts"] = st.verify_chain(trust)
        st.db.close()
    except sqlite3.DatabaseError as e:
        out["receipts"] = {"valid": False, "error": f"unreadable: {e}"}
    return out


class _NullSigner:
    """Read-only access to a receipt store (verification never signs)."""

    key_id = "none"

    def current(self):
        raise RuntimeError("read-only receipt store")


def create(out_root: Path, ledger_path: Path, receipts_path: Path, model_dir: Path, keyring_path: Path,
           signer) -> dict:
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
            dst = sqlite3.connect(out / name)
            src.backup(dst, name=schema)
            dst.close()
        src.execute("COMMIT")
    finally:
        src.close()
    shutil.copytree(model_dir, out / "models", ignore=shutil.ignore_patterns("*.tmp"))
    for extra in (model_dir.parent / "certification_ed25519.pub.pem", model_dir.parent / "revoked_certificates.json"):
        if extra.exists():
            shutil.copy2(extra, out / extra.name)
    if keyring_path.exists():
        shutil.copy2(keyring_path, out / "receipt_keyring.json")
    shutil.copy2(policy_lock.lock_path(), out / "policy.lock.json")
    trust = Keyring.load(keyring_path) if keyring_path.exists() else Keyring.single(signer.public)
    chains = _chain_state(out / "governance.db", out / "receipts.db", trust)
    files = {str(p.relative_to(out)): _hash_file(p) for p in sorted(out.rglob("*")) if p.is_file()}
    body = {"format": FORMAT, "backup_id": backup_id, "created_at": _now(),
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "ledger": chains["ledger"], "receipts": {k: v for k, v in chains["receipts"].items()
                                                     if k in ("valid", "receipts", "head_hash")},
            "files": files}
    s = signer.current()
    manifest = {"manifest": body, "signer_key_id": s.key_id, "signature": s.sign(canonical(body))}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return {"path": str(out)} | body


def check(backup: Path, trust: Keyring | None = None) -> dict:
    """Verify a backup on its own: manifest signature, every file hash, both chains, and the recorded heads."""
    doc = json.loads((backup / "manifest.json").read_text())
    body, problems = doc["manifest"], []
    if trust is None:
        ring = backup / "receipt_keyring.json"
        if not ring.exists():
            return {"valid": False, "problems": ["no keyring in the backup and none supplied"]}
        trust = Keyring.load(ring)
    k = trust.keys.get(doc["signer_key_id"])
    if k is None or not verify(k.public, canonical(body), doc["signature"]):
        problems.append("manifest signature invalid or signer not trusted")
    for name, digest in body["files"].items():
        p = backup / name
        if not p.exists():
            problems.append(f"missing file {name}")
        elif _hash_file(p) != digest:
            problems.append(f"file {name} does not match the manifest")
    present = {str(p.relative_to(backup)) for p in backup.rglob("*") if p.is_file()} - {"manifest.json"}
    if present - set(body["files"]):
        problems.append(f"unexpected files: {sorted(present - set(body['files']))[:5]}")
    if not problems:
        chains = _chain_state(backup / "governance.db", backup / "receipts.db", trust)
        if not chains["ledger"].get("valid") or chains["ledger"].get("head_hash") != body["ledger"].get("head_hash"):
            problems.append("audit ledger chain invalid or differs from the manifest")
        if not chains["receipts"].get("valid") or \
                chains["receipts"].get("head_hash") != body["receipts"].get("head_hash"):
            problems.append("receipt chain invalid or differs from the manifest")
    return {"valid": not problems, "backup_id": body["backup_id"], "created_at": body["created_at"],
            "receipts": body["receipts"].get("receipts"), "events": body["ledger"].get("events"),
            "problems": problems}


def restore(backup: Path, ledger_path: Path, receipts_path: Path, model_dir: Path, keyring_path: Path,
            signer, by: str) -> dict:
    """Restore a verified backup. The damaged state is preserved (moved aside, never deleted) and the restore is
    itself recorded: a signed `system.restore` receipt appended to the restored chain, plus an audit event."""
    t0 = time.perf_counter()
    trust = Keyring.load(keyring_path) if keyring_path.exists() else None
    v = check(backup, trust)
    if not v["valid"]:
        raise RuntimeError(f"refusing to restore an unverifiable backup: {v['problems']}")
    trust = trust or Keyring.load(backup / "receipt_keyring.json")
    before = _chain_state(ledger_path, receipts_path, trust) if receipts_path.exists() else {}
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    preserved = []
    for p in (ledger_path, receipts_path, model_dir):
        if p.exists():
            aside = p.with_name(f"{p.name}.pre-restore-{stamp}")
            p.rename(aside)
            preserved.append(str(aside))
        for side in (Path(str(p) + "-journal"), Path(str(p) + "-wal"), Path(str(p) + "-shm")):
            if side.exists():
                side.rename(side.with_name(f"{side.name}.pre-restore-{stamp}"))
    shutil.copy2(backup / "governance.db", ledger_path)
    shutil.copy2(backup / "receipts.db", receipts_path)
    shutil.copytree(backup / "models", model_dir)
    if (backup / "revoked_certificates.json").exists():
        shutil.copy2(backup / "revoked_certificates.json", model_dir.parent / "revoked_certificates.json")
    manifest_sha = _hash_file(backup / "manifest.json")
    rb = before.get("receipts", {})
    lost = None
    if rb.get("receipts") is not None and v["receipts"] is not None:
        lost = max(0, rb["receipts"] - v["receipts"])  # valid receipts after the backup point (the RPO, in receipts)
    store = ReceiptStore(receipts_path, signer)
    rto = round(time.perf_counter() - t0, 3)
    receipt = store.issue({
        "action": "system.restore", "outcome": "released", "scenario": None, "subject": v["backup_id"],
        "started_at": _now(), "operator": {"actor": by, "role": "operator", "key_id": None, "scenarios": None},
        "checks": [{"gate": "backup_verification", "passed": True, "detail": "signature, files and chains valid"}],
        "result": {"backup_id": v["backup_id"], "backup_created_at": v["created_at"],
                   "backup_manifest_sha256": manifest_sha, "restored_receipts": v["receipts"],
                   "restored_events": v["events"], "pre_restore_state": before,
                   "receipts_after_backup_point": lost, "preserved_damaged_state": preserved,
                   "restore_seconds": rto}})
    store.db.close()
    led = Ledger(ledger_path)
    led.record(by, "operator", "system.restored", None, v["backup_id"],
               {"receipt_id": receipt["receipt_id"], "backup_manifest_sha256": manifest_sha, "preserved": preserved})
    after = {"ledger": led.verify()}
    led.close()
    after |= {"receipts": _chain_state(ledger_path, receipts_path, trust)["receipts"]}
    policy = policy_lock.status()
    return {"restored": v["backup_id"], "recovery_receipt_id": receipt["receipt_id"], "rto_seconds": rto,
            "receipts_after_backup_point": lost, "preserved": preserved, "pre_restore": before, "post_restore": after,
            "policy_lock_ok": policy["ok"], "valid": after["ledger"]["valid"] and after["receipts"]["valid"]}
