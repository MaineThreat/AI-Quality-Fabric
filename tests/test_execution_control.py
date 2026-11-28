"""T=0 execution control: every failure path blocks before action and still yields a signed refusal receipt;
the valid path releases with a receipt that replays exactly."""

import json
import os
import shutil
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from conftest import write_keyfile
from fastapi.testclient import TestClient

from aiqf.api.app import create_app
from aiqf.control import certification, policy_lock
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import Signer
from aiqf.governance.ledger import Ledger

KEYS = {"k-analyst": ["analyst.jones", "analyst"], "k-audit": ["auditor.kim", "auditor"],
        "k-rev": ["dr.ortiz", "reviewer"], "k-owner": ["model.owner", "risk_owner"]}
LOW = {"entity_id": "E-LOW", "age": 35, "length_of_stay": 1, "prior_admissions_12m": 0, "comorbidity_index": 0,
       "medication_count": 1, "followup_scheduled": 1, "discharge_disposition": "home"}
HIGH = LOW | {"entity_id": "E-HIGH", "age": 88, "length_of_stay": 21, "prior_admissions_12m": 6,
              "comorbidity_index": 9, "medication_count": 22, "followup_scheduled": 0,
              "discharge_disposition": "skilled_nursing"}
H = {k: {"X-API-Key": k} for k in KEYS}


@pytest.fixture
def env(platform, tmp_path, monkeypatch):
    """An isolated copy of the certified models (so tests can tamper with them) and a fresh ledger."""
    models = tmp_path / "artifacts" / "models"
    shutil.copytree(platform["models"], models)
    shutil.copy(platform["models"].parent / certification.PUBKEY_FILE, models.parent / certification.PUBKEY_FILE)
    keys = KEYS | {"k-scoped": ["fin.analyst", "analyst"]}
    path = write_keyfile(tmp_path / "keys.json", keys)
    entries = json.loads(path.read_text())
    entries[-1]["scenarios"] = ["finance"]  # credential scoped to finance only
    path.write_text(json.dumps(entries))
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(path))
    return {"models": models, "tmp": tmp_path, "platform": platform}


def client_for(env, ledger_path=None):
    app = create_app(env["models"], str(ledger_path or env["tmp"] / "gov.db"), env["platform"]["reports"])
    return TestClient(app)


def predict(c, record=LOW, key="k-analyst"):
    return c.post("/v1/healthcare/predict", json={"records": [record]}, headers={"X-API-Key": key})


# ---------------------------------------------------------------- valid path
def test_valid_path_releases_with_signed_receipt_that_replays(env):
    with client_for(env) as c:
        r = predict(c, HIGH)
        assert r.status_code == 200
        rid = r.json()["receipt_id"]
        receipt = c.get(f"/v1/receipts/{rid}", headers=H["k-audit"]).json()
        assert receipt["outcome"] == "released"
        assert {ch["gate"] for ch in receipt["checks"]} == {"certification", "authority", "policy_lock", "admissibility"}
        assert all(ch["passed"] for ch in receipt["checks"])
        assert receipt["operator"]["actor"] == "analyst.jones" and receipt["model"]["certificate_id"].startswith("cert-")
        assert len(receipt["input_sha256"]) == 64 and receipt["policy"]["policy_sha256"]
        rep = c.get(f"/v1/receipts/{rid}/replay", headers=H["k-audit"]).json()
        assert rep["replay_verified"] and rep["scores_match"] and rep["decisions_match"], rep
        assert c.get("/v1/receipts/verify", headers=H["k-audit"]).json()["valid"]
        # the ledger event points at the receipt that authorised it
        ev = c.get("/v1/audit/events", headers=H["k-audit"]).json()
        assert any(json.loads(e["payload"]).get("receipt_id") == rid for e in ev if e["action"] == "prediction.made")


# ---------------------------------------------------------------- certification gate
def test_tampered_model_artifact_is_blocked_at_t0(env):
    with client_for(env) as c:
        assert predict(c).status_code == 200
        art = env["models"] / "healthcare" / "model.joblib"
        art.write_bytes(art.read_bytes() + b"\0")  # artifact changed after certification
        r = predict(c)
        assert r.status_code == 409 and r.json()["control"] == "execution_gate"
        assert "does not match the certified hash" in r.json()["detail"]
        refused = c.get(f"/v1/receipts/{r.json()['receipt_id']}", headers=H["k-audit"]).json()
        assert refused["outcome"] == "refused" and "results" not in (refused.get("result") or {})
        before = len([e for e in c.get("/v1/audit/events", headers=H["k-audit"]).json() if e["action"] == "prediction.made"])
        assert before == 1, "no prediction was released after the block"
        assert c.get("/ready").status_code == 503


def test_expired_certificate_blocks_execution(env):
    card = json.loads((env["models"] / "healthcare" / "model_card.json").read_text())
    signer = Signer.load(os.environ["AIQF_CERT_SIGNING_KEY"])
    certification.issue(env["models"], "healthcare", card, signer, now=datetime.now(UTC) - timedelta(days=400))
    with client_for(env) as c:
        r = predict(c)
        assert r.status_code == 409 and "certificate expired" in r.json()["detail"]


def test_certificate_from_an_untrusted_issuer_is_refused(env):
    card = json.loads((env["models"] / "healthcare" / "model_card.json").read_text())
    certification.issue(env["models"], "healthcare", card, Signer.generate())  # forged by another key
    # issue() also wrote the forger's public key; restore the trusted one
    trusted = env["platform"]["models"].parent / certification.PUBKEY_FILE
    shutil.copy(trusted, env["models"].parent / certification.PUBKEY_FILE)
    with client_for(env) as c:
        r = predict(c)
        assert r.status_code == 409 and ("signature invalid" in r.json()["detail"] or "untrusted" in r.json()["detail"])


def test_uncertified_model_never_executes(env):
    (env["models"] / "finance" / certification.CERT_FILE).unlink()
    with client_for(env) as c:
        r = c.post("/v1/finance/predict", headers=H["k-analyst"], json={"records": [
            {"entity_id": "T1", "amount": 50, "velocity_1h": 1, "device_risk_score": 0.1, "account_age_days": 400,
             "cross_border": 0, "channel": "ecommerce"}]})
        assert r.status_code == 409 and "no certificate" in r.json()["detail"]


# ---------------------------------------------------------------- authority
def test_credential_scope_is_enforced(env):
    with client_for(env) as c:
        r = predict(c, key="k-scoped")  # finance-scoped credential on healthcare
        assert r.status_code == 403 and "not scoped" in r.json()["detail"]
        assert c.get(f"/v1/receipts/{r.json()['receipt_id']}", headers=H["k-audit"]).json()["outcome"] == "refused"


def test_segregation_of_duties_refusal_is_receipted(env, monkeypatch):
    with client_for(env) as c:
        rid = predict(c, HIGH).json()["results"][0]["approval_request_id"]
    # the requester (analyst.jones) also holds a reviewer credential: still may not approve their own request
    sod = {"k-self": ["analyst.jones", "reviewer"]} | KEYS
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(write_keyfile(env["tmp"] / "keys2.json", sod)))
    with client_for(env) as c:
        r = c.post(f"/v1/approvals/{rid}/decision", headers={"X-API-Key": "k-self"},
                   json={"decision": "approved", "rationale": "I raised it and approve it"})
        assert r.status_code == 409 and "segregation" in r.json()["detail"]
        assert c.get(f"/v1/receipts/{r.json()['receipt_id']}", headers=H["k-audit"]).json()["outcome"] == "refused"
        ok = c.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"],
                    json={"decision": "approved", "rationale": "Clinician confirmed the risk drivers."})
        assert ok.status_code == 200 and ok.json()["receipt_id"]


# ---------------------------------------------------------------- policy lock
def test_policy_drift_blocks_execution(env, monkeypatch):
    lock = json.loads(policy_lock.lock_path().read_text())
    lock["files"]["config/policies.toml"] = "0" * 64  # the approved policy is not the one on disk
    drifted = env["tmp"] / "policy.lock.json"
    drifted.write_text(json.dumps(lock))
    monkeypatch.setenv("AIQF_POLICY_LOCK", str(drifted))
    with client_for(env) as c:
        r = predict(c)
        assert r.status_code == 409 and "policy drift" in r.json()["detail"]


def test_running_service_with_stale_policy_is_detected():
    stale = {f: "f" * 64 for f in policy_lock.POLICY_FILES}
    st = policy_lock.status(effective=stale)
    assert not st["ok"] and "restart required" in st["reason"]
    assert policy_lock.status()["ok"], "the committed lock must match the committed policy files"


# ---------------------------------------------------------------- admissibility
def test_inadmissible_input_is_refused_with_a_receipt(env):
    with client_for(env) as c:
        r = predict(c, LOW | {"age": 999})
        assert r.status_code == 422 and r.json()["receipt_id"]
        rc = c.get(f"/v1/receipts/{r.json()['receipt_id']}", headers=H["k-audit"]).json()
        assert rc["outcome"] == "refused" and rc["checks"][0]["gate"] == "admissibility"
        assert "raw_input_sha256" in rc and "input_sha256" not in rc  # invalid input is hashed, never sealed


def test_governance_decision_becomes_a_runtime_constraint(env, platform):
    """The seeded estate has 'suspend auto-clear' decided on the healthcare model review: a low-risk case that
    would be auto-cleared must instead go to human review, and the receipt must record why."""
    ledger_copy = Ledger(platform["ledger"]).snapshot(env["tmp"] / "seeded.db")
    with client_for(env, ledger_copy) as c:
        status = c.get("/v1/execution/status", headers=H["k-analyst"]).json()
        assert any(x["type"] == "no_auto_clear" for x in status["runtime_constraints"]["healthcare"])
        r = predict(c, LOW).json()
        assert r["results"][0]["decision"] == "pending_human_review" and r["constraints"]
        rep = c.get(f"/v1/receipts/{r['receipt_id']}/replay", headers=H["k-audit"]).json()
        assert rep["replay_verified"], rep
    with client_for(env) as c:  # fresh ledger: no such decision, so the same case auto-clears
        assert predict(c, LOW).json()["results"][0]["decision"] == "auto_clear"


# ---------------------------------------------------------------- evidence integrity
def test_receipt_tampering_and_model_swap_are_detected(env):
    with client_for(env) as c:
        rid = predict(c).json()["receipt_id"]
        predict(c)
        db = env["models"].parent / "receipts.db"
        art = env["models"] / "healthcare" / "model.joblib"
        art.write_bytes(art.read_bytes() + b"\0")
        rep = c.get(f"/v1/receipts/{rid}/replay", headers=H["k-audit"]).json()
        assert rep["model_artifact_matches"] is False and not rep["replay_verified"]
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER receipts_no_update")
    con.execute("UPDATE receipts SET body = replace(body, 'auto_clear', 'pending_human_review') WHERE receipt_id=?", (rid,))
    con.commit()
    store = ReceiptStore(db, Signer.load(os.environ["AIQF_RECEIPT_KEY"]))
    res = store.verify_chain(store.signer.public)
    assert res["valid"] is False and res["broken_at"] == rid


def test_receipts_cannot_be_verified_with_the_wrong_key(env):
    with client_for(env) as c:
        predict(c)
    store = ReceiptStore(env["models"].parent / "receipts.db", Signer.load(os.environ["AIQF_RECEIPT_KEY"]))
    assert store.verify_chain(store.signer.public)["valid"]
    assert store.verify_chain(Signer.generate().public)["problems"] == ["signature invalid"]


def test_service_refuses_to_start_without_a_receipt_key(env, monkeypatch):
    from aiqf.security import ConfigurationError

    monkeypatch.setenv("AIQF_RECEIPT_KEY", str(env["tmp"] / "missing.pem"))
    with pytest.raises(ConfigurationError, match="receipt signing key"):
        create_app(env["models"], str(env["tmp"] / "g.db"), env["platform"]["reports"])
