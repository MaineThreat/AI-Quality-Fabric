"""Authorization-bypass tests from the security review (docs/assurance/threat-model.md).

The route-inventory test is an invariant: it enumerates every route the application registers, so a new endpoint
added without authentication fails CI instead of shipping.
"""

import json
import re

import pytest
from conftest import write_keyfile
from fastapi.routing import APIRoute
from test_execution_control import HIGH, KEYS, LOW, H, client_for

PUBLIC = {"/health", "/ready", "/review", "/dashboard", "/verification", "/openapi.json", "/docs",
          "/docs/oauth2-redirect", "/redoc"}
REVIEW = {"decision": "approved", "rationale": "Clinician confirmed the risk drivers."}


@pytest.fixture
def sec(env):
    keys = KEYS | {"k-fin-analyst": ["fin.analyst", "analyst"], "k-fin-rev": ["fin.reviewer", "reviewer"],
                   "k-fin-audit": ["fin.auditor", "auditor"], "k-exec": ["cro.adams", "executive"]}
    path = write_keyfile(env["tmp"] / "keys.json", keys)
    entries = json.loads(path.read_text())
    for e in entries:
        if e["actor"].startswith("fin."):
            e["scenarios"] = ["finance"]
    path.write_text(json.dumps(entries))
    ledger = env["tmp"] / "gov.db"
    __import__("shutil").copy(env["platform"]["ledger"], ledger)  # the built estate: issues in every scenario
    with client_for(env, ledger) as c:
        hc = c.post("/v1/healthcare/predict", json={"records": [HIGH]}, headers=H["k-analyst"]).json()
        yield c, hc["results"][0]["approval_request_id"], hc["receipt_id"]


FIN = {"X-API-Key": "k-fin-analyst"}
FIN_REV = {"X-API-Key": "k-fin-rev"}
FIN_AUDIT = {"X-API-Key": "k-fin-audit"}


# ---------------------------------------------------------------- inventory
def test_every_non_public_route_requires_a_credential(sec):
    c, _, _ = sec
    checked = 0
    for r in c.app.routes:
        if not isinstance(r, APIRoute) or r.path in PUBLIC:
            continue
        path = re.sub(r"\{[^}]+\}", "x", r.path)
        for method in r.methods - {"HEAD", "OPTIONS"}:
            resp = c.request(method, path, json={})
            assert resp.status_code == 401, f"{method} {r.path} answered {resp.status_code} without a key"
            resp = c.request(method, path, json={}, headers={"X-API-Key": "not-a-key"})
            assert resp.status_code == 401, f"{method} {r.path} accepted an invalid key"
            checked += 1
    assert checked >= 25


def test_public_routes_disclose_no_governance_data(sec):
    c, _, _ = sec
    assert c.get("/ready").json() == {"status": "ready"}
    assert set(c.get("/health").json()) == {"status", "auth_mode", "receipt_signer"}
    page = c.get("/dashboard").text
    assert '"generated_at"' not in page and "/*__KPIS__*/null" in page, "the served shell embeds no KPI data"


def test_demo_keys_and_query_string_keys_are_rejected_in_keys_mode(sec):
    c, _, _ = sec
    assert c.get("/v1/approvals", headers={"X-API-Key": "demo-reviewer"}).status_code == 401
    assert c.get("/v1/approvals?api_key=k-rev&x-api-key=k-rev").status_code == 401
    assert c.get("/v1/approvals", headers={"X-API-Key": "k" * 5000}).status_code == 401


# ---------------------------------------------------------------- identity injection
def test_identity_and_role_come_only_from_the_credential(sec):
    c, rid, _ = sec
    forged = {"X-API-Key": "k-analyst", "X-Role": "reviewer", "X-Actor": "dr.ortiz", "X-Forwarded-User": "dr.ortiz"}
    r = c.post(f"/v1/approvals/{rid}/decision", headers=forged, json=REVIEW)
    assert r.status_code == 403 and "analyst" in r.json()["detail"]
    ok = c.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"] | {"X-Actor": "someone.else"}, json=REVIEW)
    receipt = c.get(f"/v1/receipts/{ok.json()['receipt_id']}", headers=H["k-audit"]).json()
    assert receipt["operator"]["actor"] == "dr.ortiz", "the receipt binds the authenticated identity, not a header"


def test_body_cannot_smuggle_identity_or_decision_fields(sec):
    c, rid, _ = sec
    r = c.post(f"/v1/approvals/{rid}/decision", headers=H["k-rev"],
               json=REVIEW | {"reviewer": "auditor.kim", "role": "executive", "status": "approved"})
    assert r.status_code in (200, 422)
    if r.status_code == 200:
        assert r.json()["reviewer"] == "dr.ortiz"


# ---------------------------------------------------------------- scope bypass
def test_scoped_credential_cannot_read_other_scenarios(sec):
    c, rid, rcpt = sec
    assert c.get("/v1/healthcare/model-card", headers=FIN).status_code == 403
    assert c.get("/v1/finance/model-card", headers=FIN).status_code == 200
    assert c.get("/v1/approvals?scenario=healthcare", headers=FIN).status_code == 403
    assert all(a["scenario"] == "finance" for a in c.get("/v1/approvals", headers=FIN).json())
    assert all(i["scenario"] == "finance" for i in c.get("/v1/issues", headers=FIN).json())
    hc_issue = next(i for i in c.get("/v1/issues", headers=H["k-audit"]).json() if i["scenario"] == "healthcare")
    assert c.get(f"/v1/issues/{hc_issue['issue_id']}", headers=FIN).status_code == 404
    scoped_rm = c.get("/v1/roadmap", headers=FIN).json()["issues"]
    full_rm = c.get("/v1/roadmap", headers=H["k-audit"]).json()["issues"]
    assert scoped_rm and {i["scenario"] for i in scoped_rm} == {"finance"}
    assert len({i["scenario"] for i in full_rm}) > 1
    assert [s["key"] for s in c.get("/v1/scenarios", headers=FIN).json()] == ["finance"]
    assert list(c.get("/v1/execution/status", headers=FIN).json()["certification"]) == ["finance"]
    # audit-role reads
    assert c.get(f"/v1/receipts/{rcpt}", headers=FIN_AUDIT).status_code == 404
    assert c.get(f"/v1/receipts/{rcpt}/replay", headers=FIN_AUDIT).status_code == 404
    assert all(r["scenario"] == "finance" for r in c.get("/v1/receipts", headers=FIN_AUDIT).json())
    assert c.get("/v1/evidence/healthcare", headers=FIN_AUDIT).status_code == 403
    assert c.get("/v1/audit/events", headers=FIN_AUDIT).status_code == 403
    assert c.get("/v1/audit/events?scenario=healthcare", headers=FIN_AUDIT).status_code == 403
    assert c.get("/v1/receipts/verify", headers=FIN_AUDIT).status_code == 403
    assert c.get("/v1/dashboard/kpis", headers=FIN).status_code == 403
    assert c.get("/v1/dashboard/kpis", headers=H["k-audit"]).status_code == 200


def test_scoped_credential_cannot_act_on_other_scenarios(sec):
    c, rid, rcpt = sec
    r = c.post(f"/v1/approvals/{rid}/decision", headers=FIN_REV, json=REVIEW)
    assert r.status_code == 403 and "not scoped" in r.json()["detail"]
    assert c.get("/v1/approvals?scenario=healthcare", headers=H["k-rev"]).json()[0]["status"] == "pending"
    hc_issue = next(i for i in c.get("/v1/issues", headers=H["k-audit"]).json() if i["scenario"] == "healthcare")
    r = c.post(f"/v1/issues/{hc_issue['issue_id']}/decisions", headers=FIN,
               json={"option": "x", "rationale": "out of scope attempt"})
    assert r.status_code == 403
    r = c.post("/v1/healthcare/predict", json={"records": [LOW]}, headers=FIN)
    assert r.status_code == 403


# ---------------------------------------------------------------- malformed input
@pytest.mark.parametrize("bad", ["..%2F..%2Fetc%2Fpasswd", "' OR 1=1 --", "x" * 3000, "%00", "rcpt-;DROP TABLE receipts"])
def test_malformed_identifiers_never_cause_server_errors(sec, bad):
    c, _, _ = sec
    for method, path, body in [("GET", f"/v1/receipts/{bad}", None), ("GET", f"/v1/receipts/{bad}/replay", None),
                               ("GET", f"/v1/issues/{bad}", None), ("GET", f"/v1/evidence/{bad}", None),
                               ("POST", f"/v1/approvals/{bad}/decision", REVIEW),
                               ("POST", f"/v1/receipts/{bad}/revoke", {"reason": "malformed identifier test"})]:
        r = c.request(method, path, json=body, headers={"X-API-Key": "k-exec" if "revoke" in path else "k-audit"}
                      if method == "GET" or "revoke" in path else H["k-rev"])
        assert r.status_code in (403, 404, 405), f"{method} {path[:60]} -> {r.status_code}"
    assert c.get("/v1/receipts/verify", headers=H["k-audit"]).json()["valid"]


def test_oversized_request_is_rejected_before_parsing(sec):
    c, _, _ = sec
    r = c.post("/v1/healthcare/predict", content=b"{" + b" " * 1_100_000 + b"}",
               headers=H["k-analyst"] | {"Content-Type": "application/json"})
    assert r.status_code == 413


def test_security_headers(sec):
    c, _, _ = sec
    for path in ("/review", "/dashboard", "/verification"):
        h = c.get(path).headers
        assert "frame-ancestors 'none'" in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert c.get("/v1/approvals", headers=H["k-rev"]).headers["cache-control"] == "no-store"


def test_demo_mode_refuses_a_network_bind(monkeypatch):
    from aiqf.cli import main

    monkeypatch.setenv("AIQF_AUTH_MODE", "demo")
    assert main(["serve", "--host", "0.0.0.0"]) == 2
