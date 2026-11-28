import json

import pytest
from conftest import write_keyfile
from fastapi.testclient import TestClient

from aiqf.api.app import create_app

KEYS = {"k-analyst": ["analyst.jones", "analyst"], "k-rev": ["dr.ortiz", "reviewer"],
        "k-rev-self": ["analyst.jones", "reviewer"], "k-audit": ["auditor.kim", "auditor"]}
H = {k: {"X-API-Key": k} for k in KEYS}

HC_HIGH = {"entity_id": "E-HIGH", "age": 88, "length_of_stay": 21, "prior_admissions_12m": 6, "comorbidity_index": 9,
           "medication_count": 22, "followup_scheduled": 0, "discharge_disposition": "skilled_nursing"}
HC_LOW = HC_HIGH | {"entity_id": "E-LOW", "age": 35, "length_of_stay": 1, "prior_admissions_12m": 0,
                    "comorbidity_index": 0, "medication_count": 1, "followup_scheduled": 1,
                    "discharge_disposition": "home"}


@pytest.fixture
def client(platform, tmp_path, monkeypatch):
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(write_keyfile(tmp_path / "keys.json", KEYS)))
    app = create_app(platform["models"], str(tmp_path / "api.db"), platform["reports"])
    with TestClient(app) as c:
        yield c


def test_health_and_readiness(client):
    health = client.get("/health").json()
    assert health["status"] == "ok" and health["auth_mode"] == "keys" and len(health["receipt_signer"]) == 16
    assert client.get("/ready").json() == {"status": "ready"}, "unauthenticated probe discloses nothing else"


def test_authentication_and_authorisation(client):
    assert client.post("/v1/healthcare/predict", json={"records": [HC_LOW]}).status_code == 401
    r = client.post("/v1/healthcare/predict", json={"records": [HC_LOW]}, headers=H["k-rev"])
    assert r.status_code == 403  # reviewers cannot generate the decisions they review
    assert client.get("/v1/audit/verify", headers=H["k-analyst"]).status_code == 403


def test_risk_tiered_routing_and_human_approval(client):
    r = client.post("/v1/healthcare/predict", json={"records": [HC_HIGH, HC_LOW]}, headers=H["k-analyst"])
    assert r.status_code == 200
    high, low = r.json()["results"]
    assert high["decision"] == "pending_human_review" and high["approval_request_id"]
    assert low["decision"] == "auto_clear" and low["approval_request_id"] is None
    assert high["score"] > low["score"]

    rid = high["approval_request_id"]
    pending = client.get("/v1/approvals", headers=H["k-rev"]).json()
    assert [p["request_id"] for p in pending] == [rid]

    sod = client.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev-self"],
                      json={"decision": "approved", "rationale": "I requested and I approve"})
    assert sod.status_code == 409 and "segregation" in sod.json()["detail"]

    ok = client.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"],
                     json={"decision": "approved", "rationale": "Confirmed polypharmacy and no follow-up booked."})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"

    audit = client.get("/v1/audit/events", headers=H["k-audit"]).json()
    actions = [e["action"] for e in audit]
    for a in ("prediction.made", "approval.requested", "governance.violation", "approval.approved"):
        assert a in actions
    assert client.get("/v1/audit/verify", headers=H["k-audit"]).json()["valid"] is True


def test_limited_tier_flags_without_human_gate(client):
    lot = {"entity_id": "LOT-1", "quantity": 500, "cpk": 0.4, "prior_ncr_90d": 6, "temp_excursion_hours": 40,
           "days_in_transit": 30, "first_article_passed": 0, "part_family": "casting"}
    res = client.post("/v1/manufacturing/predict", json={"records": [lot]}, headers=H["k-analyst"]).json()
    assert res["risk_tier"] == "limited"
    assert res["results"][0]["decision"] == "flag_for_inspection"


@pytest.mark.parametrize("bad", [
    {"sex": "female"},                      # evaluation-only attribute: never accepted as a model input
    {"age": 400},                          # out of range
    {"discharge_disposition": "teleport"},  # outside domain
    {"ssn": "123-45-6789"},                 # undeclared field (data minimisation)
])
def test_input_contract_rejects_and_audits(client, bad):
    r = client.post("/v1/healthcare/predict", json={"records": [HC_LOW | bad]}, headers=H["k-analyst"])
    assert r.status_code == 422 and r.json()["control"] == "input_contract"
    events = client.get("/v1/audit/events", headers=H["k-audit"]).json()
    assert events[0]["action"] == "input.rejected"
    assert "123-45-6789" not in json.dumps(events), "rejected payload values must not be logged"


def test_batch_limits(client):
    assert client.post("/v1/finance/predict", json={"records": []}, headers=H["k-analyst"]).status_code == 422


def test_evidence_and_model_card(client):
    card = client.get("/v1/finance/model-card", headers=H["k-analyst"]).json()
    assert card["risk_tier"] == "high"
    ev = client.get("/v1/evidence/finance", headers=H["k-audit"]).json()
    assert ev["scenario"]["source_table"] == "pg.ops.fin_transactions"
    assert client.get("/metrics").status_code == 401, "operational counters are not public"
    assert "aiqf_http_200" in client.get("/metrics", headers=H["k-audit"]).text


# ------------------------------------------------------------------ resolution pathways
@pytest.fixture
def rclient(platform, tmp_path, monkeypatch):
    keys = KEYS | {"k-owner": ["sqe.novak", "risk_owner"], "k-owner2": ["dq.lead", "risk_owner"],
                   "k-exec": ["cro.adams", "executive"]}
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(write_keyfile(tmp_path / "keys.json", keys)))
    from aiqf.governance.ledger import Ledger

    db = Ledger(platform["ledger"]).snapshot(tmp_path / "gov.db")
    with TestClient(create_app(platform["models"], str(db), platform["reports"])) as c:
        yield c


def test_issue_register_and_roadmap_endpoints(rclient):
    issues = rclient.get("/v1/issues", headers={"X-API-Key": "k-analyst"}).json()
    assert len(issues) >= 10 and issues[0]["severity"] == "critical"
    one = rclient.get(f"/v1/issues/{issues[0]['issue_id']}", headers={"X-API-Key": "k-audit"}).json()
    assert one["pathway_stages"] and one["roadmap"]["items"]
    rm = rclient.get("/v1/roadmap", headers={"X-API-Key": "k-analyst"}).json()
    assert rm["summary"]["active"] == len(issues)
    assert rclient.get("/v1/roadmap/brief", headers={"X-API-Key": "k-analyst"}).text.startswith("# Executive brief")


def test_issue_decisions_enforce_authority_through_the_api(rclient):
    issues = rclient.get("/v1/issues?scenario=finance", headers={"X-API-Key": "k-analyst"}).json()
    integ = next(i for i in issues if i["finding_type"] == "data_integrity")  # critical, at 'control' stage after seeding
    iid, h = integ["issue_id"], lambda k: {"X-API-Key": k}
    body = {"option": "done", "rationale": "Tombstone propagation deployed and tested."}
    assert rclient.post(f"/v1/issues/{iid}/decisions", json=body, headers=h("k-analyst")).status_code == 403
    r = rclient.post(f"/v1/issues/{iid}/decisions", json=body, headers=h("k-owner"))
    assert r.status_code == 200 and r.json()["stage_key"] == "signoff"
    close = {"option": "close", "rationale": "Evidence pack reviewed; control effective."}
    assert rclient.post(f"/v1/issues/{iid}/decisions", json=close, headers=h("k-owner2")).status_code == 403
    assert rclient.post(f"/v1/issues/{iid}/decisions", json={**close, "option": "nope"},
                        headers=h("k-exec")).status_code == 409
    done = rclient.post(f"/v1/issues/{iid}/decisions", json=close, headers=h("k-exec"))
    assert done.status_code == 200 and done.json()["status"] == "resolved"



def test_unauthenticated_malformed_request_cannot_write_to_the_audit_ledger(client):
    """Assurance finding: body validation ran before authentication and logged an audit event for anyone."""
    before = len(client.get("/v1/audit/events", headers=H["k-audit"]).json())
    r = client.post("/v1/healthcare/predict", content=b"{bad", headers={"Content-Type": "application/json"})
    assert r.status_code == 401
    r = client.post("/v1/healthcare/predict", json={"records": [HC_LOW | {"age": 999}]},
                    headers={"X-API-Key": "not-a-key"})
    assert r.status_code == 401
    assert len(client.get("/v1/audit/events", headers=H["k-audit"]).json()) == before


def test_audit_listing_limit_is_bounded(client):
    assert client.get("/v1/audit/events?limit=-1", headers=H["k-audit"]).status_code == 422
    assert client.get("/v1/audit/events?limit=5000", headers=H["k-audit"]).status_code == 422
    assert client.get("/v1/audit/events?limit=1", headers=H["k-audit"]).status_code == 200


def test_approval_events_carry_the_callers_real_role(client):
    r = client.post("/v1/healthcare/predict", json={"records": [HC_HIGH]}, headers=H["k-analyst"]).json()
    rid = r["results"][0]["approval_request_id"]
    client.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"],
                json={"decision": "approved", "rationale": "Reviewed and confirmed by clinician."})
    ev = {e["action"]: e["role"] for e in client.get("/v1/audit/events", headers=H["k-audit"]).json()}
    assert ev["approval.requested"] == "analyst" and ev["approval.approved"] == "reviewer"
