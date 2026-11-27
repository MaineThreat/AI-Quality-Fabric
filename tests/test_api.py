import json

import pytest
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
    monkeypatch.setenv("AIQF_API_KEYS", json.dumps(KEYS))
    app = create_app(platform["models"], str(tmp_path / "api.db"), platform["reports"])
    with TestClient(app) as c:
        yield c


def test_health_and_readiness(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/ready").json()["models"] == ["finance", "healthcare", "manufacturing"]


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
    assert "aiqf_http_200" in client.get("/metrics").text
