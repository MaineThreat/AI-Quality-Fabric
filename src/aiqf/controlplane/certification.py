"""Platform certification: a signed, continuously re-evaluated certificate telling regulators that an operation is
open to live regulatory query, selective disclosure and unannounced audits on this platform, and, framework by
framework, how far its compliance has been verified.

Two levels, per framework:

  Live-Audit Ready     the operator has signed a commitment to live query, selective disclosure, decision-pathway
                       trace and unannounced audits; its evidence chain verifies and is current; and a registered
                       regulator holds an active grant that covers every requirement of the framework and permits
                       unannounced audits. Regulators can verify compliance at any time without notice.
  Verified Compliant   additionally, every requirement of the framework is met on the evidence, as established by a
                       party that saw the content (the control plane in control-plane custody; a regulator's signed
                       compliance attestation in operator custody), with no adverse audit finding in the last 90 days.

A certificate is signed by the control plane and lists only the levels that held when it was issued. Its status is
re-evaluated whenever it is read (and whenever a grant is revoked or an audit closes): it is ``active`` while every
certified claim still holds, ``suspended`` while one does not (reinstated automatically when it holds again),
``revoked`` (by the control plane, by the operator, or when the operator withdraws its access commitment),
``superseded`` by a newer certificate, or ``expired``. Every status answer is itself signed.

What the certificate does not say: it is not a legal determination of compliance, and it does not replace a
regulator's own judgment. It states what the platform verified, on what basis, and as of when.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from html import escape

from aiqf.control.signing import canonical, sha256, verify
from aiqf.controlplane import assessment, proofs
from aiqf.controlplane.service import CONTROL_PLANE_ORG, ControlPlane, CPError, Principal, _now, _t

PROGRAM = os.getenv("AIQF_CP_PROGRAM", "QAAPI Certified")
LEVELS = {"compliant": "Verified Compliant", "audit_ready": "Live-Audit Ready"}
RANK = {None: 0, "audit_ready": 1, "compliant": 2}
MEANING = {
    "audit_ready": "Regulators named in the certificate can query, trace and audit this framework's evidence live, "
                   "with selective disclosure and without notice; the operator has committed to this in writing.",
    "compliant": "As Live-Audit Ready, and every requirement of the framework is met on the evidence, as verified by "
                 "a party that saw the content, with no adverse audit finding in the last 90 days.",
}
COMMITMENT_FORMAT = "aiqf-cp-access-commitment/1"
ATTESTATION_FORMAT = "aiqf-regulator-compliance-attestation/1"
CERTIFICATE_FORMAT = "aiqf-cp-certificate/1"
STATUS_FORMAT = "aiqf-cp-certificate-status/1"
LIVE_EVIDENCE_DAYS = 7
LOOKBACK_DAYS = 90
VALIDITY_DAYS = 365
WHOLE_OPERATION_FINDINGS = {"PROOF", "INTEGRITY", "NONDISCLOSURE"}
COMMITMENT_KEYS = {"format", "commitment_id", "operator_org", "operation_id", "live_query", "selective_disclosure",
                   "decision_pathway_trace", "unannounced_audits", "evidence_latency_hours", "made_at"}
STATUSES = ("met", "partial", "not_met", "not_disclosed", "pending_disclosure")


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds")


def _event(cp: ControlPlane, cid: str, status: str, reasons: list[str], by: str) -> None:
    with cp._tx():
        cp.db.execute("INSERT INTO certificate_events (certificate_id, at, status, reasons, by) VALUES (?,?,?,?,?)",
                      (cid, _now(), status, json.dumps(reasons), by))


def _last_event(cp: ControlPlane, cid: str):
    return cp._one("SELECT * FROM certificate_events WHERE certificate_id=? ORDER BY seq DESC LIMIT 1", cid)


# ---------------------------------------------------------------------------------------------- access commitment
def register_commitment(cp: ControlPlane, p: Principal, statement: dict, signature: str, kid: str) -> dict:
    """The operator's signed, standing commitment: live query, selective disclosure, decision-pathway trace and
    unannounced audits for one operation, and evidence submitted within ``evidence_latency_hours`` of the event."""
    cp._need(p, "certification.manage")
    if statement.get("format") != COMMITMENT_FORMAT or set(statement) != COMMITMENT_KEYS:
        raise CPError(400, f"a commitment is an {COMMITMENT_FORMAT} document with exactly {sorted(COMMITMENT_KEYS)}")
    if statement["operator_org"] != p.org_id:
        raise CPError(403, "an operator commits only for itself")
    if cp.operation(statement["operation_id"])["org_id"] != p.org_id:
        raise CPError(404, f"no operation {statement['operation_id']} of yours")
    for k in ("live_query", "selective_disclosure", "decision_pathway_trace", "unannounced_audits"):
        if statement[k] is not True:
            raise CPError(400, f"certification needs {k} = true")
    lat = statement["evidence_latency_hours"]
    if not isinstance(lat, int) or isinstance(lat, bool) or not 1 <= lat <= 168:
        raise CPError(400, "evidence_latency_hours must be an integer from 1 to 168")
    h = sha256(canonical(statement))
    if not verify(cp._key_ok(p.org_id, kid, _now()), bytes.fromhex(h), signature):
        raise CPError(400, "operator signature over the commitment is invalid")
    with cp._tx():
        if cp.db.execute("SELECT 1 FROM access_commitments WHERE commitment_id=?",
                         (statement["commitment_id"],)).fetchone():
            raise CPError(409, f"commitment {statement['commitment_id']} already exists")
        cp.db.execute("INSERT INTO access_commitments VALUES (?,?,?,?,?,?,?,?)",
                      (statement["commitment_id"], p.org_id, statement["operation_id"], canonical(statement).decode(),
                       h, signature, kid, _now()))
    cp._log(p, "certification.commitment", "released", operator_org=p.org_id,
            detail={"operation_id": statement["operation_id"], "commitment_id": statement["commitment_id"],
                    "statement_hash": h})
    return active_commitment(cp, statement["operation_id"])


def active_commitment(cp: ControlPlane, operation_id: str) -> dict | None:
    r = cp._one("SELECT c.* FROM access_commitments c LEFT JOIN commitment_withdrawals w USING (commitment_id) "
                "WHERE c.operation_id=? AND w.commitment_id IS NULL ORDER BY c.registered_at DESC LIMIT 1",
                operation_id)
    if r is None:
        return None
    return {"commitment_id": r["commitment_id"], "statement": json.loads(r["statement"]),
            "statement_hash": r["statement_hash"], "operator_signature": r["signature"],
            "operator_key_id": r["key_id"], "registered_at": r["registered_at"]}


def withdraw_commitment(cp: ControlPlane, p: Principal, operation_id: str, reason: str) -> dict:
    """Withdrawing the commitment ends certification: every certificate of the operation is revoked."""
    cp._need(p, "certification.manage")
    if cp.operation(operation_id)["org_id"] != p.org_id:
        raise CPError(404, f"no operation {operation_id} of yours")
    ids = [r["commitment_id"] for r in cp._all(
        "SELECT c.commitment_id FROM access_commitments c LEFT JOIN commitment_withdrawals w USING (commitment_id) "
        "WHERE c.operation_id=? AND w.commitment_id IS NULL", operation_id)]
    if not ids:
        raise CPError(409, "no active commitment to withdraw")
    with cp._tx():
        cp.db.executemany("INSERT INTO commitment_withdrawals VALUES (?,?,?)", [(i, _now(), reason) for i in ids])
    revoked = []
    for r in cp._all("SELECT certificate_id FROM certificates WHERE operation_id=?", operation_id):
        last = _last_event(cp, r["certificate_id"])
        if last is not None and last["status"] not in ("revoked", "superseded"):
            _event(cp, r["certificate_id"], "revoked", [f"access commitment withdrawn: {reason}"], p.actor)
            revoked.append(r["certificate_id"])
    cp._log(p, "certification.commitment_withdrawn", "released", operator_org=p.org_id,
            detail={"operation_id": operation_id, "commitments": ids, "certificates_revoked": revoked,
                    "reason": reason})
    return {"withdrawn": ids, "certificates_revoked": revoked}


# ---------------------------------------------------------------------------------------------- regulator attestation
def file_attestation(cp: ControlPlane, p: Principal, attestation: dict) -> dict:
    """A regulator files its own signed, client-side compliance assessment of an operation it holds a grant for.
    In operator custody this is how content-dependent requirements become verified for certification: the control
    plane never sees the content, the regulator did. Bound to the evidence head it assessed."""
    st = attestation.get("statement") or {}
    need = {"format", "attestation_id", "regulator_org", "operation_id", "grant_id", "assessed_at", "evidence_seq",
            "evidence_head", "verified_records", "disclosure_problems", "not_disclosed_by_operator", "requirements"}
    if st.get("format") != ATTESTATION_FORMAT or set(st) != need:
        raise CPError(400, f"an attestation is a signed {ATTESTATION_FORMAT} statement with exactly {sorted(need)}")
    g = cp._use_grant(p, st["grant_id"], "certification.attestation", "compliance.read")
    if st["regulator_org"] != p.org_id or st["operation_id"] != g["operation_id"]:
        raise CPError(400, "attestation must name your organisation and the grant's operation")
    if not proofs.verify_signed(attestation, cp._key_ok(p.org_id, attestation.get("key_id", ""), _now())):
        raise CPError(400, "regulator signature over the attestation is invalid")
    try:
        age = datetime.now(UTC) - _t(st["assessed_at"])
    except (TypeError, ValueError):
        raise CPError(400, "assessed_at must be an ISO-8601 time") from None
    if not timedelta(minutes=-5) <= age <= timedelta(days=1):
        raise CPError(400, "file an attestation within a day of the assessment")
    row = cp._one("SELECT envelope_hash FROM records WHERE operation_id=? AND seq=?", st["operation_id"],
                  st["evidence_seq"])
    if row is None or row["envelope_hash"] != st["evidence_head"]:
        raise CPError(400, "evidence_head is not the operation's sealed record at evidence_seq")
    op = cp.operation(st["operation_id"])
    known = {r.id: r.framework for r in cp.map.requirements}
    structural = _cp_statuses(cp, op)
    for r in st["requirements"]:
        if known.get(r.get("id")) != r.get("framework") or r.get("status") not in STATUSES:
            raise CPError(400, f"unknown requirement or status in attestation: {r}")
        if r["status"] == "met" and structural.get(r["id"]) in ("not_met", "partial"):
            raise CPError(400, f"{r['id']} attested met, but the sealed evidence structure shows "
                               f"{structural[r['id']]}")
    with cp._tx():
        if cp.db.execute("SELECT 1 FROM compliance_attestations WHERE attestation_id=?",
                         (st["attestation_id"],)).fetchone():
            raise CPError(409, f"attestation {st['attestation_id']} already filed")
        cp.db.execute("INSERT INTO compliance_attestations VALUES (?,?,?,?,?,?)",
                      (st["attestation_id"], p.org_id, st["operation_id"], st["grant_id"], _now(),
                       json.dumps(attestation)))
    summary: dict[str, int] = {}
    for r in st["requirements"]:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    receipt = cp._log(p, "certification.attestation", "released", operator_org=g["operator_org"], detail={
        "grant_id": st["grant_id"], "attestation_id": st["attestation_id"], "summary": summary,
        "statement_hash": attestation["statement_hash"]})
    recheck(cp, st["operation_id"])
    return {"attestation_id": st["attestation_id"], "summary": summary, "access_receipt": receipt}


def _latest_attestation(cp: ControlPlane, operation_id: str, since: datetime) -> dict | None:
    r = cp._one("SELECT attestation FROM compliance_attestations WHERE operation_id=? AND filed_at>=? "
                "ORDER BY filed_at DESC LIMIT 1", operation_id, _iso(since))
    return json.loads(r["attestation"]) if r else None


# ---------------------------------------------------------------------------------------------- evaluation
def _cp_statuses(cp: ControlPlane, op: dict, integrity: dict | None = None) -> dict[str, str]:
    """The control plane's own assessment: full content in control-plane custody, structure only in operator
    custody (content rules there are pending_disclosure)."""
    integrity = integrity or cp.verify_operation(op["operation_id"])
    res = assessment.assess(cp.map, cp.assessment_records(op["operation_id"]), op["frameworks"],
                            checks={"chain_integrity": integrity["valid"],
                                    "anchored": integrity["valid"] and integrity["records"] > 0})
    return {r["id"]: r["status"] for r in res["requirements"]}


def _audit_findings(cp: ControlPlane, operation_id: str, since: datetime) -> tuple[list[dict], list[str]]:
    findings, withheld = [], []
    for r in cp._all("SELECT audit_id, report FROM audits WHERE operation_id=? AND opened_at>=?", operation_id,
                     _iso(since)):
        st = json.loads(r["report"])["statement"]
        found = list(st["findings"])
        f = cp._one("SELECT filing FROM audit_filings WHERE audit_id=?", r["audit_id"])
        if f:
            filing = json.loads(f["filing"])
            found += filing["findings"]["statement"].get("findings", [])
            held = filing["closure"]["statement"]["withheld_by_operator"]
            withheld += held
            found += [{"record_id": x, "rule": "NONDISCLOSURE"} for x in held]
        findings += [{"audit_id": r["audit_id"], "record_id": x.get("record_id"), "rule": x["rule"]} for x in found]
    return findings, withheld


def _active_grants(cp: ControlPlane, operation_id: str, now: datetime) -> list[dict]:
    out = []
    for r in cp._all("SELECT grant_id FROM grants WHERE operation_id=? ORDER BY registered_at", operation_id):
        g = cp.grant(r["grant_id"])
        t = g["terms"]
        if not g["revoked_at"] and t["random_audit"] and _t(t["valid_from"]) <= now <= _t(t["valid_until"]):
            out.append(g)
    return out


def evaluate(cp: ControlPlane, operation_id: str, now: datetime | None = None) -> dict:
    """Evaluate every certification criterion and each framework's level. Read-only."""
    now = now or datetime.now(UTC)
    op = cp.operation(operation_id)
    integrity = cp.verify_operation(operation_id)
    commitment = active_commitment(cp, operation_id)
    criteria: list[dict] = []

    def crit(cid: str, title: str, passed: bool, detail: str) -> None:
        criteria.append({"id": cid, "title": title, "passed": bool(passed), "detail": detail})

    crit("access_commitment", "Operator-signed commitment to live query, selective disclosure, decision-pathway "
                              "trace and unannounced audits", commitment is not None,
         f"commitment {commitment['commitment_id']}" if commitment else "no active commitment")
    keys = cp._all("SELECT key_id FROM participant_keys WHERE org_id=? AND compromised_after IS NULL", op["org_id"])
    crit("operator_key", "Operator holds an uncompromised registered signing key", bool(keys),
         f"{len(keys)} active key(s)")
    crit("evidence_integrity", "Every sealed record verifies: chain, operator signatures, control-plane "
                               "countersignatures", integrity["valid"] and integrity["records"] > 0,
         f"{integrity['records']} records" + ("" if integrity["valid"] else f"; broken at {integrity.get('broken_at')}"))
    last = cp._one("SELECT max(occurred_at) AS m FROM records WHERE operation_id=?", operation_id)["m"]
    age = (now - _t(last)).total_seconds() / 86400 if last else None
    crit("live_evidence", f"Evidence recorded within the last {LIVE_EVIDENCE_DAYS} days",
         age is not None and age <= LIVE_EVIDENCE_DAYS,
         f"latest record {last} ({age:.1f} days ago)" if last else "no evidence")
    if commitment:
        hours = commitment["statement"]["evidence_latency_hours"]
        since_c, late = _t(commitment["registered_at"]), []
        for r in cp._all("SELECT record_id, occurred_at, ingest FROM records WHERE operation_id=?", operation_id):
            ingested = _t(json.loads(r["ingest"])["statement"]["ingested_at"])
            if ingested >= since_c and ingested - _t(r["occurred_at"]) > timedelta(hours=hours):
                late.append(r["record_id"])
        crit("evidence_latency", f"Since the commitment, evidence sealed within the committed {hours} h of the event",
             not late, f"{len(late)} late record(s)" + (f": {', '.join(late[:5])}" if late else ""))
    else:
        crit("evidence_latency", "Evidence sealed within the committed time of the event", False, "no commitment")
    grants = _active_grants(cp, operation_id, now)
    crit("regulator_access", "A registered regulator holds an active grant permitting live query and unannounced "
                             "audits", bool(grants),
         ", ".join(f"{g['regulator_org']} ({g['grant_id']})" for g in grants) or "no such grant")
    since = now - timedelta(days=LOOKBACK_DAYS)
    findings, withheld = _audit_findings(cp, operation_id, since)
    crit("audit_cooperation", f"No sampled record withheld from a regulator's audit in the last {LOOKBACK_DAYS} days",
         not withheld, f"withheld: {', '.join(withheld)}" if withheld else "none withheld")
    baseline = all(c["passed"] for c in criteria)

    statuses = _cp_statuses(cp, op, integrity)
    reqs: dict[str, list] = {}
    for r in cp.map.requirements:
        if r.framework in op["frameworks"]:
            reqs.setdefault(r.framework, []).append(r)
    rule_fws: dict[str, set[str]] = {}
    for fw, rs in reqs.items():
        for r in rs:
            for rule in r.rules:
                rule_fws.setdefault(rule, set()).add(fw)
    att = _latest_attestation(cp, operation_id, since) if op["custody"] == "operator" else None
    frameworks = []
    for fw in op["frameworks"]:
        rs = reqs.get(fw, [])
        auditable = [{"regulator_org": g["regulator_org"], "grant_id": g["grant_id"]} for g in grants
                     if all(x["status"] == "covered" for x in
                            assessment.coverage(cp.map, g["terms"]["scope"], [fw])["requirements"])]
        reasons, basis = [], None
        if op["custody"] == "control_plane":
            bad = [r.id for r in rs if statuses.get(r.id) != "met"]
            basis = "control-plane assessment of the full evidence"
        else:
            bad = [r.id for r in rs if statuses.get(r.id) in ("not_met", "partial")]
            if att is None:
                reasons.append(f"content is held by the operator and no regulator has filed a compliance attestation "
                               f"in the last {LOOKBACK_DAYS} days")
            else:
                ast = att["statement"]
                attested = {x["id"]: x["status"] for x in ast["requirements"]}
                bad += [r.id for r in rs if attested.get(r.id) != "met" and r.id not in bad]
                basis = f"compliance attestation {ast['attestation_id']} by {ast['regulator_org']} " \
                        f"({ast['verified_records']} verified disclosures, assessed {ast['assessed_at'][:10]})"
                if ast["disclosure_problems"] or ast["not_disclosed_by_operator"]:
                    reasons.append("the attesting regulator recorded disclosure problems or withheld records")
        if bad:
            reasons.append(f"not met or not verified: {', '.join(bad)}")
        hits = sorted({f"{x['rule']} ({x['audit_id']})" for x in findings
                       if x["rule"] in WHOLE_OPERATION_FINDINGS or fw in rule_fws.get(x["rule"], ())})
        if hits:
            reasons.append(f"audit findings in the last {LOOKBACK_DAYS} days: {', '.join(hits)}")
        if not auditable:
            level = None
            reasons.insert(0, "no active unannounced-audit grant covers every requirement of this framework")
        else:
            level = "audit_ready" if reasons else "compliant"
        frameworks.append({"framework": fw, "title": cp.map.frameworks[fw]["title"],
                           "jurisdiction": cp.map.frameworks[fw]["jurisdiction"], "level": level,
                           "level_title": LEVELS.get(level), "requirements": len(rs), "auditable_by": auditable,
                           "basis": basis if level == "compliant" else None,
                           "reasons": [] if level == "compliant" else reasons})
    return {"operation_id": operation_id, "operator_org": op["org_id"], "custody": op["custody"],
            "industries": op["industries"], "evaluated_at": _iso(now), "criteria": criteria,
            "baseline_passed": baseline, "frameworks": frameworks,
            "certifiable": baseline and any(f["level"] for f in frameworks),
            "evidence": {"seq": integrity["records"], "head": integrity.get("head")},
            "commitment": commitment}


def evaluation(cp: ControlPlane, p: Principal, operation_id: str) -> dict:
    """Preview for the operator (and for a regulator holding a grant on the operation)."""
    op = cp.operation(operation_id)
    if p.kind == "operator" and op["org_id"] != p.org_id:
        raise CPError(403, "operators see their own operations only")
    if p.kind == "regulator" and not any(g["regulator_org"] == p.org_id for g in _active_grants(
            cp, operation_id, datetime.now(UTC))):
        raise CPError(403, "you hold no active grant on this operation")
    return evaluate(cp, operation_id)


# ---------------------------------------------------------------------------------------------- certificates
def issue(cp: ControlPlane, p: Principal, operation_id: str) -> dict:
    """Evaluate and, if certifiable, issue a signed certificate listing only the levels that hold now. A new
    certificate supersedes the operation's previous one."""
    cp._need(p, "certification.manage")
    op = cp.operation(operation_id)
    if op["org_id"] != p.org_id:
        raise CPError(404, f"no operation {operation_id} of yours")
    ev = evaluate(cp, operation_id)
    if not ev["certifiable"]:
        failed = [f"{c['id']}: {c['detail']}" for c in ev["criteria"] if not c["passed"]] or \
                 ["no framework is covered by an active unannounced-audit grant"]
        cp._log(p, "certification.issue", "refused", operator_org=p.org_id,
                detail={"operation_id": operation_id, "reason": "; ".join(failed)})
        raise CPError(422, "not certifiable: " + "; ".join(failed))
    now = datetime.now(UTC)
    part = cp._one("SELECT name FROM participants WHERE org_id=?", op["org_id"])
    cid = f"qac-{uuid.uuid4().hex[:16]}"
    certified = [f for f in ev["frameworks"] if f["level"]]
    statement = {
        "format": CERTIFICATE_FORMAT, "certificate_id": cid, "program": PROGRAM,
        "operator_org": op["org_id"], "operator_name": part["name"], "operation_id": operation_id,
        "operation_name": op["name"], "industries": op["industries"], "jurisdictions": op["jurisdictions"],
        "custody": op["custody"],
        "frameworks": [{k: f[k] for k in ("framework", "title", "jurisdiction", "level", "level_title",
                                          "requirements", "auditable_by", "basis")} for f in certified],
        "not_certified": [{"framework": f["framework"], "title": f["title"], "reasons": f["reasons"]}
                          for f in ev["frameworks"] if not f["level"]],
        "levels": {k: {"title": LEVELS[k], "meaning": MEANING[k]} for k in LEVELS},
        "criteria": [{k: c[k] for k in ("id", "title", "passed")} for c in ev["criteria"]],
        "commitment": {"commitment_id": ev["commitment"]["commitment_id"],
                       "statement_hash": ev["commitment"]["statement_hash"],
                       "evidence_latency_hours": ev["commitment"]["statement"]["evidence_latency_hours"]},
        "evidence": ev["evidence"], "issued_at": _iso(now),
        "valid_until": _iso(now + timedelta(days=VALIDITY_DAYS)),
        "status_endpoint": f"/v1/public/certificates/{cid}",
        "notice": "Status is re-evaluated continuously; rely on a fresh signed status, not on this document alone. "
                  "Not a legal determination of compliance.",
    }
    cert = proofs.signed(statement, cp.signer)
    previous = [r["certificate_id"] for r in cp._all("SELECT certificate_id FROM certificates WHERE operation_id=?",
                                                     operation_id)]
    with cp._tx():
        cp.db.execute("INSERT INTO certificates VALUES (?,?,?,?,?)",
                      (cid, operation_id, op["org_id"], statement["issued_at"], json.dumps(cert)))
    for old in previous:
        last = _last_event(cp, old)
        if last is not None and last["status"] not in ("revoked", "superseded"):
            _event(cp, old, "superseded", [f"superseded by {cid}"], p.actor)
    _event(cp, cid, "active", [], p.actor)
    cp._log(p, "certification.issued", "released", operator_org=p.org_id, detail={
        "operation_id": operation_id, "certificate_id": cid, "certificate_hash": cert["statement_hash"],
        "levels": {f["framework"]: f["level"] for f in certified}})
    return {"certificate": cert, "status": status(cp, cid)}


def _cert(cp: ControlPlane, cid: str) -> dict:
    r = cp._one("SELECT certificate FROM certificates WHERE certificate_id=?", cid)
    if r is None:
        raise CPError(404, f"no certificate {cid}")
    return json.loads(r["certificate"])


def status(cp: ControlPlane, cid: str, now: datetime | None = None) -> dict:
    """Re-evaluate the certificate's claims now and return a signed status. Transitions are recorded."""
    now = now or datetime.now(UTC)
    cert = _cert(cp, cid)
    st = cert["statement"]
    last = _last_event(cp, cid)
    current: dict[str, str | None] = {}
    if last["status"] in ("revoked", "superseded"):
        state, reasons = last["status"], json.loads(last["reasons"])
    elif now > _t(st["valid_until"]):
        state, reasons = "expired", [f"validity ended {st['valid_until']}"]
    else:
        ev = evaluate(cp, st["operation_id"], now)
        reasons = [f"{c['id']}: {c['detail']}" for c in ev["criteria"] if not c["passed"]]
        current = {f["framework"]: f["level"] for f in ev["frameworks"]}
        for f in st["frameworks"]:
            if RANK[current.get(f["framework"])] < RANK[f["level"]]:
                now_f = next(x for x in ev["frameworks"] if x["framework"] == f["framework"])
                reasons.append(f"{f['framework']}: certified {LEVELS[f['level']]}, now "
                               f"{LEVELS.get(now_f['level'], 'not auditable')} ({'; '.join(now_f['reasons'])})")
        state = "suspended" if reasons else "active"
    if state != last["status"]:
        _event(cp, cid, state, reasons, "control-plane")
    history = [{"at": r["at"], "status": r["status"], "reasons": json.loads(r["reasons"])}
               for r in cp._all("SELECT * FROM certificate_events WHERE certificate_id=? ORDER BY seq", cid)]
    return proofs.signed({"format": STATUS_FORMAT, "certificate_id": cid,
                          "certificate_hash": cert["statement_hash"], "status": state, "checked_at": _iso(now),
                          "reasons": reasons, "current_levels": current, "history": history}, cp.signer)


def recheck(cp: ControlPlane, operation_id: str) -> None:
    """Called when something that certification depends on changes (grant revoked, audit closed, attestation)."""
    for r in cp._all("SELECT certificate_id FROM certificates WHERE operation_id=?", operation_id):
        last = _last_event(cp, r["certificate_id"])
        if last is not None and last["status"] in ("active", "suspended"):
            status(cp, r["certificate_id"])


def revoke(cp: ControlPlane, p: Principal, cid: str, reason: str) -> dict:
    """The control plane (participants.manage) or the certified operator itself may revoke a certificate."""
    st = _cert(cp, cid)["statement"]
    if not (p.can("participants.manage") or (p.can("certification.manage") and p.org_id == st["operator_org"])):
        raise CPError(403, "only the control plane or the certified operator may revoke a certificate")
    if _last_event(cp, cid)["status"] in ("revoked", "superseded"):
        raise CPError(409, "certificate is no longer current")
    _event(cp, cid, "revoked", [reason], p.actor)
    cp._log(p, "certification.revoked", "released", operator_org=st["operator_org"],
            detail={"certificate_id": cid, "reason": reason})
    return status(cp, cid)


def certificates(cp: ControlPlane, p: Principal, *, current_only: bool = True) -> list[dict]:
    """The certification register, with a freshly evaluated status for each current certificate."""
    cp._need(p, "registry.read")
    out = []
    for r in cp._all("SELECT certificate_id FROM certificates ORDER BY issued_at DESC"):
        cert = _cert(cp, r["certificate_id"])
        s = status(cp, r["certificate_id"])["statement"]
        if current_only and s["status"] == "superseded":
            continue
        st = cert["statement"]
        out.append({k: st[k] for k in ("certificate_id", "program", "operator_org", "operator_name", "operation_id",
                                       "operation_name", "industries", "custody", "issued_at", "valid_until")} |
                   {"frameworks": [{k: f[k] for k in ("framework", "title", "level", "level_title", "auditable_by")}
                                   for f in st["frameworks"]],
                    "status": s["status"], "reasons": s["reasons"], "checked_at": s["checked_at"],
                    "certificate_hash": cert["statement_hash"]})
    return out


def public(cp: ControlPlane, cid: str) -> dict:
    """What anyone may fetch: the signed certificate and a fresh signed status. Verify both with the control
    plane's public key (GET /v1/public/keys, or scripts/verify_certificate.py)."""
    return {"certificate": _cert(cp, cid), "status": status(cp, cid)}


def public_keys(cp: ControlPlane) -> list[dict]:
    return [{"key_id": r["key_id"], "public_pem": r["public_pem"], "activated_at": r["activated_at"],
             "compromised_after": r["compromised_after"]}
            for r in cp._all("SELECT * FROM participant_keys WHERE org_id=? ORDER BY activated_at", CONTROL_PLANE_ORG)]


def badge_svg(cp: ControlPlane, cid: str) -> str:
    """A small status badge for an operator's website or filings; it links nothing and proves nothing by itself -
    the signed status behind it does."""
    doc = public(cp, cid)
    st, s = doc["certificate"]["statement"], doc["status"]["statement"]["status"]
    levels = [f["level"] for f in st["frameworks"]]
    compliant = levels.count("compliant")
    right = f"{len(levels)} live-audit ready · {compliant} verified compliant" if s == "active" else s.upper()
    colour = {"active": "#006c10", "suspended": "#8a5a00"}.get(s, "#c62f30")
    left = PROGRAM
    lw, rw = 8 + 7 * len(left), 8 + 7 * len(right)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw}" height="22" role="img" '
            f'aria-label="{escape(left)}: {escape(right)}"><title>{escape(left)}: {escape(right)} '
            f'({escape(cid)}, checked {escape(doc["status"]["statement"]["checked_at"])})</title>'
            f'<rect width="{lw}" height="22" fill="#2b2b2b"/><rect x="{lw}" width="{rw}" height="22" fill="{colour}"/>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="6" y="15">{escape(left)}</text><text x="{lw + 6}" y="15">{escape(right)}</text></g></svg>')
