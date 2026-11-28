"""Failure injection and recovery: real lock contention, certificate expiry mid-flight, corrupted stores, and a
timed backup -> damage -> restore drill whose recovery is itself receipted."""

import json
import sqlite3
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta

import pytest
from test_atomic_execution import counts
from test_execution_control import HIGH, H, client_for, predict

from aiqf import resilience
from aiqf.control import certification
from aiqf.control.keyring import Keyring
from aiqf.control.signing import FileSigner

RTO_BUDGET_S = 10.0  # restore objective asserted by the drill (synthetic estate; see operational-resilience.md)


def _hold_lock(path, seconds: float):
    """Another PROCESS takes an exclusive lock on a database file and keeps it (a real interruption)."""
    code = (f"import sqlite3,time; c=sqlite3.connect({str(path)!r}, isolation_level=None); "
            f"c.execute('BEGIN EXCLUSIVE'); print('locked', flush=True); time.sleep({seconds})")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "locked"
    return p


def _short_timeouts(c, ms=300):
    c.app.state.ledger.db.raw.execute(f"PRAGMA busy_timeout={ms}")
    c.app.state.gate.store.db.raw.execute(f"PRAGMA busy_timeout={ms}")


# ---------------------------------------------------------------- database interruption
def test_governance_db_locked_by_another_process_fails_closed_then_recovers(env):
    with client_for(env) as c:
        _short_timeouts(c)
        before = counts(env)
        p = _hold_lock(env["tmp"] / "gov.db", 3)
        try:
            r = predict(c, HIGH)
            assert r.status_code == 503 and "evidence store unavailable" in r.json()["detail"]
            assert r.json()["receipt_id"], "the receipt store is still up: the refusal is receipted"
        finally:
            p.kill()
            p.wait()
        assert counts(env) == before
        assert predict(c, HIGH).status_code == 200, "service recovers without restart once the lock clears"


def test_receipt_store_locked_by_another_process_releases_nothing(env):
    with client_for(env) as c:
        _short_timeouts(c)
        before = counts(env)
        p = _hold_lock(env["models"].parent / "receipts.db", 3)
        try:
            r = predict(c, HIGH)
            assert r.status_code == 503 and r.json()["receipt_id"] is None, "no evidence store -> no action"
        finally:
            p.kill()
            p.wait()
        assert counts(env) == before
        assert predict(c, HIGH).status_code == 200


def test_certificate_expiring_between_validation_and_commit_rolls_back(env, monkeypatch):
    with client_for(env) as c:
        before = counts(env)
        real = certification.datetime

        class Later(real):
            @classmethod
            def now(cls, tz=None):
                return real.now(tz) + timedelta(days=3650)

        c.app.state.gate.before_commit = lambda u: monkeypatch.setattr(certification, "datetime", Later)
        r = predict(c, HIGH)
        assert r.status_code == 409 and counts(env) == before
        checks = c.get(f"/v1/receipts/{r.json()['receipt_id']}", headers=H["k-audit"]).json()["checks"]
        assert any(ch["gate"] == "fence.certification" and not ch["passed"] and "expired" in ch["detail"]
                   for ch in checks)


# ---------------------------------------------------------------- backup / restore drill
def _paths(e):
    return dict(ledger_path=e["tmp"] / "gov.db", receipts_path=e["models"].parent / "receipts.db",
                model_dir=e["models"], keyring_path=e["ring"])


def test_backup_is_consistent_signed_and_self_verifying(keyed, tmp_path):
    with client_for(keyed) as c:
        for _ in range(3):
            predict(c, HIGH)
        b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    v = resilience.check(tmp_path / "bk" / b["backup_id"], resilience.load_anchor())
    assert v["valid"], v
    assert b["receipts"]["valid"] and b["ledger"]["valid"]
    bdir = tmp_path / "bk" / b["backup_id"]
    db = sqlite3.connect(bdir / "governance.db")
    approvals = db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]
    rc = sqlite3.connect(bdir / "receipts.db")
    released = rc.execute("SELECT COUNT(*) FROM receipts WHERE outcome='released'").fetchone()[0]
    assert approvals == 3 and released == 3, "every approval in the backup has its receipt, and vice versa"
    (bdir / "models" / "healthcare" / "model_card.json").write_text("{}")  # tamper with a backed-up file
    assert not resilience.check(bdir, resilience.load_anchor())["valid"]


def test_backup_taken_during_writes_is_never_torn(keyed, tmp_path):
    """Backups run while the API is writing; each one must contain matched action/receipt pairs."""
    import threading

    with client_for(keyed) as c:
        stop = threading.Event()

        def load():
            while not stop.is_set():
                predict(c, HIGH)

        t = threading.Thread(target=load)
        t.start()
        try:
            ids = [resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))["backup_id"]
                   for _ in range(5)]
        finally:
            stop.set()
            t.join()
    seen = set()
    for bid in ids:
        d = tmp_path / "bk" / bid
        assert resilience.check(d, resilience.load_anchor())["valid"]
        a = sqlite3.connect(d / "governance.db").execute("SELECT COUNT(*) FROM approvals").fetchone()[0]
        r = sqlite3.connect(d / "receipts.db").execute(
            "SELECT COUNT(*) FROM receipts WHERE action='predict' AND outcome='released'").fetchone()[0]
        assert a == r, f"torn backup {bid}: {a} approvals vs {r} released receipts"
        seen.add(a)
    assert len(seen) > 1, "backups must have overlapped live writes for this test to mean anything"


@pytest.mark.parametrize("damage", ["corrupt_bytes", "tampered_row", "deleted"])
def test_restore_drill_recovers_a_damaged_estate_with_a_recovery_receipt(keyed, tmp_path, damage):
    with client_for(keyed) as c:
        for _ in range(2):
            predict(c, HIGH)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    with client_for(keyed) as c:
        predict(c, HIGH)  # activity after the backup point: will be reported as lost, not silently dropped
    rc_path = keyed["models"].parent / "receipts.db"
    if damage == "corrupt_bytes":
        raw = bytearray(rc_path.read_bytes())
        raw[0:100] = b"\x00" * 100  # destroy the SQLite header
        rc_path.write_bytes(bytes(raw))
    elif damage == "tampered_row":
        db = sqlite3.connect(rc_path)
        db.execute("DROP TRIGGER receipts_no_update")  # an attacker with file access bypasses append-only
        db.execute("UPDATE receipts SET body = replace(body, 'released', 'refused') WHERE seq = 1")
        db.commit()
        db.close()
    else:
        rc_path.unlink()

    t0 = time.perf_counter()
    out = resilience.restore(tmp_path / "bk" / b["backup_id"], signer=FileSigner(keyed["key"]), by="ops.oncall",
                             **_paths(keyed))
    elapsed = time.perf_counter() - t0
    assert out["valid"] and out["post_restore"]["receipts"]["valid"] and out["post_restore"]["ledger"]["valid"]
    assert elapsed < RTO_BUDGET_S and out["rto_seconds"] <= elapsed
    assert any(".pre-restore-" in p for p in out["preserved"]) or damage == "deleted"
    if damage == "tampered_row":
        assert out["pre_restore"]["receipts"]["valid"] is False, "the damage was detected and recorded"
    with client_for(keyed) as c:
        rec = c.get(f"/v1/receipts/{out['recovery_receipt_id']}", headers=H["k-audit"]).json()
        assert rec["action"] == "system.restore" and rec["result"]["backup_id"] == b["backup_id"]
        assert c.get("/v1/receipts/verify", headers=H["k-audit"]).json()["valid"]
        assert predict(c, HIGH).status_code == 200, "the restored estate serves decisions again"


def test_restore_refuses_an_unverifiable_backup(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c)
    b = resilience.create(tmp_path / "bk", signer=FileSigner(keyed["key"]), **_paths(keyed))
    d = tmp_path / "bk" / b["backup_id"]
    m = json.loads((d / "manifest.json").read_text())
    m["manifest"]["created_at"] = datetime.now(UTC).isoformat()  # forged metadata
    (d / "manifest.json").write_text(json.dumps(m))
    before = (keyed["models"].parent / "receipts.db").read_bytes()
    with pytest.raises(RuntimeError, match="unverifiable"):
        resilience.restore(d, signer=FileSigner(keyed["key"]), by="ops", **_paths(keyed))
    assert (keyed["models"].parent / "receipts.db").read_bytes() == before, "nothing touched"


def test_backup_cli_round_trip(keyed, tmp_path):
    import os

    with client_for(keyed) as c:
        predict(c)
    env = {**os.environ, "AIQF_RECEIPT_KEY": str(keyed["key"])}
    base = [sys.executable, "-m", "aiqf.cli", "--models", str(keyed["models"]), "--ledger", str(keyed["tmp"] / "gov.db"),
            "backup"]
    r = subprocess.run([*base, "create", "--out", str(tmp_path / "bk")], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    bdir = json.loads(r.stdout)["path"]
    assert subprocess.run([*base, "verify", bdir], capture_output=True, env=env).returncode == 0
    r = subprocess.run([*base, "restore", bdir, "--by", "ops"], capture_output=True, text=True, env=env)
    assert r.returncode == 0 and json.loads(r.stdout)["valid"], r.stdout + r.stderr
    assert Keyring.load(keyed["ring"]).active()
