"""Release 0.1 security closure: regression tests for the three findings of the security review and INV-1.

F1  artifact and key permissions          -> unsafe modes refuse start-up; unverified models are never unpickled
F2  revocation continuity (INV-1)         -> restore never reinstates a revoked certificate or receipt
F3  independent backup trust              -> a backup can never establish its own trust; no anchor = fail closed
plus: verification across legitimate key rotation, and crash-atomicity of the execution unit.
"""

import json
import os
import pickle
import sqlite3
import subprocess
import sys
import textwrap

import pytest
from test_atomic_execution import counts
from test_execution_control import HIGH, LOW, H, client_for, predict

from aiqf import resilience
from aiqf.api.app import create_app
from aiqf.control import certification, keyring
from aiqf.control.signing import FileSigner, Signer, canonical, sha256
from aiqf.control.trust import UnsafePermissions


def _app(e):
    return create_app(e["models"], str(e["tmp"] / "gov.db"), e["platform"]["reports"])


def _paths(e):
    return dict(ledger_path=e["tmp"] / "gov.db", receipts_path=e["models"].parent / "receipts.db",
                model_dir=e["models"], keyring_path=e["ring"])


def _cert_id(e, scenario="healthcare"):
    return json.loads((e["models"] / scenario / certification.CERT_FILE).read_text())["certificate"]["certificate_id"]


# ================================================================ F1: permissions
@pytest.mark.parametrize("target, mode, what", [
    (lambda e: e["models"], 0o777, "model artifact directory"),
    (lambda e: e["models"] / "healthcare" / "model.joblib", 0o666, "model artifact"),
    (lambda e: e["models"] / "finance", 0o775, "model artifact"),
    (lambda e: e["trust"] / "certification_ed25519.pub.pem", 0o666, "trust anchor"),
    (lambda e: e["trust"], 0o777, "trust anchor directory"),
    (lambda e: e["ring"], 0o646, "trust anchor"),
    (lambda e: e["key"], 0o644, "receipt signing key"),
    (lambda e: e["key"], 0o660, "receipt signing key"),
    (lambda e: e["tmp"] / "keys.json", 0o666, "API key hashes"),
    (lambda e: e["tmp"] / "gov.db", 0o644, "governance / evidence store"),
])
def test_unsafe_permissions_prevent_startup(keyed, target, mode, what):
    _app(keyed)  # control: the safe layout starts (and creates gov.db privately)
    with client_for(keyed) as c:
        assert predict(c).status_code == 200
    p = target(keyed)
    os.chmod(p, mode)
    with pytest.raises(UnsafePermissions, match=what):
        _app(keyed)


def test_evidence_stores_and_backups_are_created_without_world_access(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c)
    for p in (keyed["tmp"] / "gov.db", keyed["models"].parent / "receipts.db"):
        assert os.stat(p).st_mode & 0o007 == 0, p
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    for name in ("governance.db", "receipts.db"):
        assert os.stat(tmp_path / "bk" / b["backup_id"] / name).st_mode & 0o007 == 0


class _Marker:
    """Unpickling this object creates a file: proof of code execution during joblib.load."""

    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return (open, (self.path, "w"))


def test_unverified_model_is_never_unpickled(keyed, tmp_path):
    marker = tmp_path / "pwned"
    art = keyed["models"] / "healthcare" / "model.joblib"
    art.write_bytes(pickle.dumps({"model": _Marker(str(marker)), "card": {"model_version": "x"}}))
    with client_for(keyed) as c:
        assert not marker.exists(), "the substituted artifact was deserialised before verification"
        r = predict(c)
        assert r.status_code == 409 and "does not match the certified hash" in r.json()["detail"]
        assert c.get("/ready").status_code == 503
        assert predict(c, LOW).status_code == 409


def test_forged_certificate_with_planted_key_in_model_tree_is_refused(keyed):
    """An attacker with write access to the model tree can replace the model, its certificate AND drop a key
    there - none of which is the trust anchor."""
    forger = Signer.generate()
    card = json.loads((keyed["models"] / "healthcare" / "model_card.json").read_text())
    certification.issue(keyed["models"], "healthcare", card, forger)
    (keyed["models"].parent / certification.PUBKEY_FILE).write_bytes(forger.public_pem())
    with client_for(keyed) as c:
        r = predict(c)
        assert r.status_code == 409 and ("signature invalid" in r.json()["detail"] or "untrusted" in r.json()["detail"])


# ================================================================ F2: revocation continuity (INV-1)
def test_certificate_revocation_survives_restore_from_an_older_backup(keyed, tmp_path):
    with client_for(keyed) as c:
        assert predict(c).status_code == 200
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))  # before revocation
    cid = _cert_id(keyed)
    certification.revoke(cid, "model.validation", "defect found after the backup")
    out = resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert out["inv1_monotonic_security_state"]
    assert cid in certification.revocations(), "the live revocation list was not rolled back"
    with client_for(keyed) as c:
        r = predict(c)
        assert r.status_code == 409 and "revoked" in r.json()["detail"]


def test_revocation_recorded_only_on_the_ledger_is_carried_into_the_restored_estate(keyed, tmp_path):
    """Even if the trust-directory list is lost, a revocation on the hash-chained ledger survives restore."""
    from aiqf.cli import main

    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    cid = _cert_id(keyed)
    assert main(["--models", str(keyed["models"]), "--ledger", str(keyed["tmp"] / "gov.db"), "certify",
                 "--revoke", cid, "--by", "mv.lee", "--reason", "post-release defect"]) == 0
    (keyed["trust"] / certification.REVOCATIONS_FILE).unlink()  # the file-based record is destroyed
    with client_for(keyed) as c:
        assert "revoked" in predict(c).json()["detail"], "ledger record alone keeps the model blocked"
    out = resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert cid in out["certificate_revocations_merged"]
    led = sqlite3.connect(keyed["tmp"] / "gov.db")
    assert led.execute("SELECT COUNT(*) FROM audit_events WHERE action='certificate.revoked' AND subject_id=?",
                       (cid,)).fetchone()[0] >= 1, "re-recorded on the restored ledger"
    with client_for(keyed) as c:
        assert predict(c).status_code == 409


def test_backup_record_of_revocations_is_merged_never_overwrites(keyed, tmp_path):
    certification.revoke("cert-old-one", "ops", "revoked before the backup")
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    certification.revoke("cert-newer", "ops", "revoked after the backup")
    resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert {"cert-old-one", "cert-newer"} <= set(certification.revocations())


def test_receipt_revocation_made_after_the_backup_is_carried_forward(keyed, tmp_path):
    with client_for(keyed) as c:
        target = predict(c, HIGH).json()["receipt_id"]
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    with client_for(keyed) as c:
        r = c.post(f"/v1/receipts/{target}/revoke", json={"reason": "decision withdrawn by the model owner"},
                   headers={"X-API-Key": "k-exec"})
        assert r.status_code == 200
    out = resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert [x["target"] for x in out["receipt_revocations_carried_forward"]] == [target]
    with client_for(keyed) as c:
        v = c.get("/v1/receipts/verify", headers=H["k-audit"]).json()
        assert v["valid"] and target in v["revoked_receipts"]


# ================================================================ F3: independent backup trust
def _forge(bdir, attacker: Signer):
    """A careful attacker: puts their key in the backup's keyring copy, alters content, fixes every hash, re-signs."""
    rec = bdir / "trust_record" / "receipt_keyring.json"
    keyring.register(rec, attacker, keyring.EPOCH)
    (bdir / "models" / "healthcare" / "model_card.json").write_text("{}")
    m = json.loads((bdir / "manifest.json").read_text())
    body = m["manifest"]
    body["files"] = {str(p.relative_to(bdir)): sha256(p.read_bytes()) for p in sorted(bdir.rglob("*"))
                     if p.is_file() and p.name != "manifest.json"}
    (bdir / "manifest.json").write_text(json.dumps({"manifest": body, "signer_key_id": attacker.key_id,
                                                    "signature": attacker.sign(canonical(body))}))


def test_a_backup_cannot_establish_its_own_trust(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    bdir = tmp_path / "bk" / b["backup_id"]
    attacker = Signer.generate()
    _forge(bdir, attacker)
    v = resilience.check(bdir, resilience.load_anchor())
    assert not v["valid"] and v["integrity"]["ok"] and not v["authenticity"]["ok"]
    assert "not in the independent trust anchor" in " ".join(v["authenticity"]["problems"])
    before = (keyed["models"] / "healthcare" / "model_card.json").read_bytes()
    with pytest.raises(RuntimeError, match="unverifiable"):
        resilience.restore(bdir, signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert (keyed["models"] / "healthcare" / "model_card.json").read_bytes() == before, "live estate untouched"


def test_modified_backup_contents_fail_integrity(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    bdir = tmp_path / "bk" / b["backup_id"]
    (bdir / "policy.lock.json").write_text("{}")  # content changed, manifest (and its signature) not
    v = resilience.check(bdir, resilience.load_anchor())
    assert not v["valid"] and not v["integrity"]["ok"] and v["authenticity"]["ok"]


@pytest.mark.parametrize("anchor_state", ["missing", "garbage", "empty"])
def test_missing_or_invalid_independent_anchor_fails_closed(keyed, tmp_path, anchor_state):
    from aiqf.cli import main

    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    bdir = tmp_path / "bk" / b["backup_id"]
    assert (bdir / "trust_record" / "receipt_keyring.json").exists(), "the backup does carry a keyring copy..."
    if anchor_state == "missing":
        keyed["ring"].unlink()
    elif anchor_state == "garbage":
        keyed["ring"].write_text("not json")
    else:
        keyed["ring"].write_text(json.dumps({"format": keyring.FORMAT, "keys": []}))
    with pytest.raises(resilience.TrustAnchorMissing):
        resilience.load_anchor()
    with pytest.raises(resilience.TrustAnchorMissing):
        resilience.check(bdir, None)
    receipts_before = (keyed["models"].parent / "receipts.db").read_bytes()
    with pytest.raises(resilience.TrustAnchorMissing):
        resilience.restore(bdir, signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert (keyed["models"].parent / "receipts.db").read_bytes() == receipts_before
    with pytest.raises(resilience.TrustAnchorMissing):
        resilience.create(tmp_path / "bk2", signer=FileSigner(keyed["key"]), **_paths(keyed))
    env = {**os.environ, "AIQF_RECEIPT_KEY": str(keyed["key"])}
    base = [sys.executable, "-m", "aiqf.cli", "--models", str(keyed["models"]), "--ledger",
            str(keyed["tmp"] / "gov.db"), "backup"]
    for action in (["verify", str(bdir)], ["restore", str(bdir), "--by", "ops"]):
        r = subprocess.run([*base, *action], capture_output=True, text=True, env=env)
        assert r.returncode == 2 and "fail closed" in r.stderr, (action, r.stderr)
    assert main(["backup", "verify", str(bdir)]) == 2


# ================================================================ rotation
def test_backup_and_receipts_verify_after_legitimate_key_rotation(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c, HIGH)
        b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
        keyring.rotate(keyed["key"], keyed["ring"])
        predict(c, HIGH)
        v = c.get("/v1/receipts/verify", headers=H["k-audit"]).json()
        assert v["valid"] and len(v["signed_by"]) == 2
    bdir = tmp_path / "bk" / b["backup_id"]
    assert resilience.check(bdir, resilience.load_anchor())["valid"], "signed by the now-retired key"
    out = resilience.restore(bdir, signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert out["valid"] and out["inv1_monotonic_security_state"]
    late = Signer.generate()
    keyring.register(keyed["ring"], late)  # activated NOW: cannot vouch for a backup created earlier
    m = json.loads((bdir / "manifest.json").read_text())
    (bdir / "manifest.json").write_text(json.dumps(m | {"signer_key_id": late.key_id,
                                                        "signature": late.sign(canonical(m["manifest"]))}))
    assert "before key" in " ".join(resilience.check(bdir, resilience.load_anchor())["problems"])


# ================================================================ crash-atomicity of the execution unit
def test_process_killed_inside_the_unit_leaves_no_partial_state(keyed):
    """Kill -9 equivalent (os._exit) after the action AND receipt rows were written but before COMMIT. On reopen
    SQLite rolls back the hot journals of both files: neither the approval nor the receipt exists."""
    with client_for(keyed) as c:
        predict(c)
    before = counts(keyed)
    n_receipts = sqlite3.connect(keyed["models"].parent / "receipts.db").execute(
        "SELECT COUNT(*) FROM receipts").fetchone()[0]
    script = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(keyed['tmp'].parent)!r})
        from fastapi.testclient import TestClient
        from aiqf.api.app import create_app
        app = create_app({str(keyed['models'])!r}, {str(keyed['tmp'] / 'gov.db')!r}, {str(keyed['platform']['reports'])!r})
        HIGH = {json.dumps(HIGH)}
        with TestClient(app) as c:
            def crash(u):
                assert u.result["results"][0]["approval_request_id"]  # the action really was written
                os._exit(137)
            app.state.gate.before_commit = crash
            c.post("/v1/healthcare/predict", json={{"records": [HIGH]}}, headers={{"X-API-Key": "k-analyst"}})
    """)
    r = subprocess.run([sys.executable, "-c", script], env=os.environ.copy(), capture_output=True, text=True)
    assert r.returncode == 137, r.stderr
    leftovers = [p.name for p in keyed["tmp"].rglob("*-journal")]
    assert counts(keyed) == before, f"partial action survived the crash (journals: {leftovers})"
    after = sqlite3.connect(keyed["models"].parent / "receipts.db").execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
    assert after == n_receipts, "a receipt for an action that never committed survived"
    with client_for(keyed) as c:
        assert c.get("/v1/receipts/verify", headers=H["k-audit"]).json()["valid"]
        assert predict(c, HIGH).status_code == 200


def test_restore_into_a_shared_setgid_state_dir_keeps_group_write_and_no_world_access(keyed, tmp_path):
    import stat

    state = keyed["tmp"]
    os.chmod(state, 0o2770)
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    mode = stat.S_IMODE((state / "gov.db").stat().st_mode)
    assert mode & 0o060 == 0o060 and mode & 0o007 == 0, oct(mode)


def test_restore_measures_pre_restore_state_from_a_store_it_may_only_read(keyed, tmp_path):
    """Container layout: the operator can read, not write, the service-owned receipt store. The pre-restore
    measurement (data lost after the backup point, INV-1 'before' state) must still work - found by the live drill,
    where it silently returned nothing."""
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    with client_for(keyed) as c:
        predict(c)  # one receipt after the backup point
    rc = keyed["models"].parent / "receipts.db"
    real_connect = sqlite3.connect

    def read_only_connect(target, *a, **k):  # every connection may read, none may write (root ignores chmod)
        conn = real_connect(target, *a, **k)
        conn.execute("PRAGMA query_only=ON")
        return conn

    resilience.sqlite3.connect = read_only_connect
    try:
        state = resilience._chain_state(keyed["tmp"] / "gov.db", rc, resilience.load_anchor())
    finally:
        resilience.sqlite3.connect = real_connect
    assert state["receipts"].get("valid") and state["receipts"]["receipts"] == 2, state
    assert state["ledger"].get("valid"), state
    out = resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert out["receipts_after_backup_point"] == 1

