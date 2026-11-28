"""Time-of-check/time-of-use: validation, action and receipt are ONE atomic unit.

Each test changes the world *between validation and commit* (through the gate's fault-injection seam) and proves
that the action did not take effect, that a refusal receipt explains why, and that the evidence chain stays valid.
"""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from test_execution_control import HIGH, KEYS, LOW, H, client_for, predict

from aiqf.control import certification, policy_lock
from aiqf.security import revoke_key

REVIEW = {"decision": "approved", "rationale": "Clinician confirmed the risk drivers."}


def counts(env) -> dict:
    db = sqlite3.connect(env["tmp"] / "gov.db")
    out = {"approvals": db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0],
           "predictions": db.execute("SELECT COUNT(*) FROM audit_events WHERE action='prediction.made'").fetchone()[0],
           "decided": db.execute("SELECT COUNT(*) FROM approvals WHERE status!='pending'").fetchone()[0]}
    db.close()
    return out


def receipt(c, rid):
    return c.get(f"/v1/receipts/{rid}", headers=H["k-audit"]).json()


def failed_gates(c, rid) -> set[str]:
    return {ch["gate"] for ch in receipt(c, rid)["checks"] if not ch["passed"]}


def chain_valid(c) -> bool:
    gate = c.app.state.gate
    return gate.store.verify_chain(gate.store.signer.public)["valid"]


def assert_rolled_back(c, env, before, r, gate_name):
    assert r.status_code == 409, r.text
    assert counts(env) == before, "the action must not take effect"
    assert gate_name in failed_gates(c, r.json()["receipt_id"])
    assert receipt(c, r.json()["receipt_id"])["outcome"] == "refused"
    assert chain_valid(c)


# ---------------------------------------------------------------- state changes between validation and commit
def test_policy_change_between_validation_and_execution_rolls_back(env, monkeypatch):
    lock = json.loads(policy_lock.lock_path().read_text())
    lock["files"]["config/policies.toml"] = "0" * 64
    drifted = env["tmp"] / "policy.lock.json"
    drifted.write_text(json.dumps(lock))
    with client_for(env) as c:
        before = counts(env)
        c.app.state.gate.before_commit = lambda u: monkeypatch.setenv("AIQF_POLICY_LOCK", str(drifted))
        r = predict(c, HIGH)  # HIGH would create an approval request and a prediction event
        assert_rolled_back(c, env, before, r, "fence.policy_lock")


def test_credential_revoked_mid_flight_rolls_back(env):
    keyfile = env["tmp"] / "keys.json"
    with client_for(env) as c:
        before = counts(env)
        c.app.state.gate.before_commit = lambda u: revoke_key(keyfile, "test-0", "secops", "laptop stolen")
        r = predict(c, HIGH)
        assert_rolled_back(c, env, before, r, "fence.authority")
        assert predict(c).status_code == 401, "a revoked credential no longer authenticates at all"


def test_certificate_revoked_mid_flight_rolls_back(env):
    cert = json.loads((env["models"] / "healthcare" / certification.CERT_FILE).read_text())["certificate"]
    with client_for(env) as c:
        before = counts(env)
        c.app.state.gate.before_commit = lambda u: certification.revoke(
            env["models"], cert["certificate_id"], "model.validation", "post-release defect found")
        r = predict(c, HIGH)
        assert_rolled_back(c, env, before, r, "fence.certification")
        c.app.state.gate.before_commit = None
        again = predict(c)
        assert again.status_code == 409 and "revoked" in again.json()["detail"]


def test_approval_decision_rolls_back_when_policy_changes(env, monkeypatch):
    lock = json.loads(policy_lock.lock_path().read_text())
    lock["files"]["config/pathways.toml"] = "0" * 64
    drifted = env["tmp"] / "policy.lock.json"
    drifted.write_text(json.dumps(lock))
    with client_for(env) as c:
        rid = predict(c, HIGH).json()["results"][0]["approval_request_id"]
        before = counts(env)
        c.app.state.gate.before_commit = lambda u: monkeypatch.setenv("AIQF_POLICY_LOCK", str(drifted))
        r = c.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"], json=REVIEW)
        assert_rolled_back(c, env, before, r, "fence.policy_lock")
        assert c.get("/v1/approvals", headers=H["k-audit"]).json()[0]["status"] == "pending"


# ---------------------------------------------------------------- replay protection
def test_idempotent_retry_returns_the_original_receipt_and_acts_once(env):
    with client_for(env) as c:
        hdr = H["k-analyst"] | {"Idempotency-Key": "batch-2026-11-28-001"}
        first = c.post("/v1/healthcare/predict", json={"records": [HIGH]}, headers=hdr)
        after_first = counts(env)
        second = c.post("/v1/healthcare/predict", json={"records": [HIGH]}, headers=hdr)
        assert first.status_code == second.status_code == 200
        assert second.json()["idempotent_replay"] is True
        assert second.json()["receipt_id"] == first.json()["receipt_id"]
        assert second.json()["results"] == first.json()["results"]
        assert counts(env) == after_first, "a retried request must not execute twice"


def test_idempotency_key_reused_with_different_input_is_refused(env):
    with client_for(env) as c:
        hdr = H["k-analyst"] | {"Idempotency-Key": "k1"}
        assert c.post("/v1/healthcare/predict", json={"records": [LOW]}, headers=hdr).status_code == 200
        r = c.post("/v1/healthcare/predict", json={"records": [HIGH]}, headers=hdr)
        assert r.status_code == 409 and "different request" in r.json()["detail"]
        assert "replay_protection" in failed_gates(c, r.json()["receipt_id"])


def test_idempotency_keys_are_per_credential(env):
    """The same key from a different credential is a different request: no cross-caller replay of results."""
    with client_for(env) as c:
        a = c.post("/v1/finance/predict", json={"records": []}, headers=H["k-analyst"])  # contract check only
        assert a.status_code == 422
        hdr = {"Idempotency-Key": "x"}
        first = c.post("/v1/healthcare/predict", json={"records": [LOW]}, headers=H["k-analyst"] | hdr)
        other = c.post("/v1/healthcare/predict", json={"records": [LOW]}, headers=H["k-rev"] | hdr)
        assert first.status_code == 200
        assert other.status_code == 403 and "idempotent_replay" not in other.text, "no result leaks to another caller"


def test_concurrent_decisions_on_one_approval_release_exactly_once(env):
    with client_for(env) as c:
        rid = predict(c, HIGH).json()["results"][0]["approval_request_id"]
        two = {"k-rev2": ["sqe.patel", "reviewer"]}
        from conftest import write_keyfile
        write_keyfile(env["tmp"] / "keys.json", KEYS | {"k-scoped": ["fin.analyst", "analyst"]} | two)

        def decide(key):
            return c.post(f"/v1/approvals/{rid}/decision", headers={"X-API-Key": key}, json=REVIEW).status_code

        with ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(decide, ["k-rev", "k-rev2"] * 4))
        assert codes.count(200) == 1 and set(codes) <= {200, 409}
        assert counts(env)["decided"] == 1
        assert chain_valid(c)


# ---------------------------------------------------------------- storage failure: fail closed
def test_receipt_write_failure_rolls_back_the_action(env, monkeypatch):
    with client_for(env) as c:
        before = counts(env)

        real = c.app.state.gate.store.append

        def broken(conn, schema, *a, **k):  # only the in-unit write fails; the standalone refusal path works
            if schema == "rc":
                raise sqlite3.OperationalError("disk I/O error")
            return real(conn, schema, *a, **k)

        monkeypatch.setattr(c.app.state.gate.store, "append", broken)
        r = predict(c, HIGH)
        assert r.status_code == 503 and "evidence store unavailable" in r.json()["detail"]
        assert counts(env) == before, "no action without its receipt"
        assert receipt(c, r.json()["receipt_id"])["outcome"] == "refused"


def test_evidence_store_down_fails_closed_without_acting(env, monkeypatch):
    with client_for(env) as c:
        before = counts(env)

        def broken(*a, **k):
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(c.app.state.gate.store, "append", broken)
        monkeypatch.setattr(c.app.state.gate.store, "issue", broken)
        r = predict(c, HIGH)
        assert r.status_code == 503 and r.json()["receipt_id"] is None
        assert counts(env) == before


def test_commit_failure_leaves_no_partial_state(env):
    """A failure after the action and receipt were written but before COMMIT leaves neither on disk."""
    with client_for(env) as c:
        before = counts(env)
        n_receipts = len(c.app.state.gate.store.list(1000))

        def crash(u):
            raise sqlite3.OperationalError("simulated crash before commit")

        c.app.state.gate.before_commit = crash
        r = predict(c, HIGH)
        assert r.status_code == 503
        assert counts(env) == before
        released = [x for x in c.app.state.gate.store.list(1000) if x["outcome"] == "released"]
        assert len(c.app.state.gate.store.list(1000)) == n_receipts + 1 and len(released) == n_receipts
        assert chain_valid(c)


def test_stores_use_rollback_journal_for_cross_file_atomicity(env):
    """SQLite commits ATTACHed databases atomically only outside WAL mode."""
    with client_for(env) as c:
        db = c.app.state.ledger.db
        modes = {db.execute(f"PRAGMA {s}.journal_mode").fetchone()[0].lower() for s in ("main", "rc")}
        assert modes <= {"delete", "truncate", "persist"}, modes


def test_revocation_commands(env, tmp_path):
    from aiqf.cli import main

    keyfile = env["tmp"] / "keys.json"
    assert main(["keys", "revoke", "--file", str(keyfile), "--key-id", "test-0", "--by", "secops",
                 "--reason", "rotation"]) == 0
    assert json.loads(keyfile.read_text())[0]["revoked"] is True
    cert = json.loads((env["models"] / "healthcare" / certification.CERT_FILE).read_text())["certificate"]
    assert main(["--models", str(env["models"]), "--ledger", str(tmp_path / "l.db"), "certify",
                 "--revoke", cert["certificate_id"], "--by", "mv.lee", "--reason", "defect"]) == 0
    assert cert["certificate_id"] in certification.revocations(env["models"])
    with client_for(env) as c:
        assert predict(c).status_code == 401
        assert predict(c, key="k-owner").status_code == 403
