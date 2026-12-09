"""A demonstration estate for the control plane: two operators, two regulators, signed grants and 90 days of evidence.

As in the rest of the platform, the synthetic evidence carries planted defects so the controls have something to
find, and tests assert that they find them:

  * lakeside-bank / lsb-fraud-interdiction: two decisions routed to human review have no recorded human decision
    (PW-3, EU AI Act Art. 14), and one serious incident reached the authority after 21 days (PW-4, Art. 73);
  * northwind-logistics / nw-agv-fleet: clean.

All organisations are fictional.
"""

from __future__ import annotations

import json
import os
import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aiqf.control.signing import Signer
from aiqf.controlplane.connector import OperatorConnector
from aiqf.controlplane.service import ControlPlane, CPError

PLANTED = {"lsb-fraud-interdiction": {"PW-3": 2, "PW-4": 1}, "nw-agv-fleet": {}}


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        return self._b


class DirectTransport:
    """In-process transport for the connector (no HTTP), covering the routes the connector uses."""

    def __init__(self, cp: ControlPlane):
        self.cp = cp

    def _run(self, fn):
        try:
            return _Resp(200, fn())
        except CPError as e:
            return _Resp(e.status, {"detail": e.detail})

    def get(self, path, headers=None):
        p = self.cp.authenticate(headers["X-API-Key"])
        if path.startswith("/v1/registry/operations/") and p.can("registry.read"):
            return self._run(lambda: self.cp.operation(path.rsplit("/", 1)[1]))
        return _Resp(404, {"detail": path})

    def post(self, path, json=None, headers=None):
        p = self.cp.authenticate(headers["X-API-Key"])
        if path == "/v1/operations":
            b = dict(json)
            return self._run(lambda: self.cp.register_operation(p, b.pop("operation_id"), b.pop("name"), **b))
        if path.startswith("/v1/operations/") and path.endswith("/records"):
            return self._run(lambda: self.cp.submit(p, path.split("/")[3], json))
        if path == "/v1/grants":
            return self._run(lambda: self.cp.create_grant(p, json["terms"], json["operator_signature"],
                                                          json["operator_key_id"]))
        return _Resp(404, {"detail": path})


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="seconds")


def seed(cp: ControlPlane, *, days: int = 90, decisions: int = 80, seed_value: int = 7,
         receipts_db: str | None = None) -> dict:
    """Populate ``cp``. Returns the credentials (plaintext, shown once) and the operators' signers."""
    rnd = random.Random(seed_value)
    now = datetime.now(UTC).replace(microsecond=0)
    start = now - timedelta(days=days)
    orgs = {
        "lakeside-bank": ("operator", "Lakeside Demo Bank", "EU"),
        "northwind-logistics": ("operator", "Northwind Demo Logistics", "EU"),
        "fin-supervisor": ("regulator", "Demo Financial Supervisory Authority", "EU"),
        "market-surveillance": ("regulator", "Demo Market Surveillance Authority", "EU"),
    }
    signers, creds = {}, {}
    for org, (kind, name, jur) in orgs.items():
        signers[org] = Signer.generate()
        cp.register_participant(None, org, kind, name, signers[org].public_pem().decode(), jur)
        role = "operator_admin" if kind == "operator" else "regulator"
        actor = {"lakeside-bank": "compliance.officer", "northwind-logistics": "safety.lead",
                 "fin-supervisor": "examiner.rivera", "market-surveillance": "inspector.chen"}[org]
        creds[org] = {"api_key": cp.issue_credential(None, org, role, actor)[0], "role": role, "actor": actor}
    admin_key, _ = cp.issue_credential(None, "control-plane", "cp_admin", "cp.admin")
    creds["control-plane"] = {"api_key": admin_key, "role": "cp_admin", "actor": "cp.admin"}

    def connector(org):
        return OperatorConnector(DirectTransport(cp), creds[org]["api_key"], org, signers[org], cp.signer.public)

    # ------------------------------------------------------------ Lakeside: autonomous fraud interdiction
    bank = connector("lakeside-bank")
    op = "lsb-fraud-interdiction"
    bank.register_operation(op, "Autonomous card-fraud interdiction", sector="financial services",
                            autonomy_level="autonomous with human review above threshold",
                            jurisdictions=["EU"], frameworks=["eu_ai_act", "sr_11_7", "nist_ai_rmf"],
                            description="Scores card transactions and blocks or releases them; high-risk scores go "
                                        "to an analyst before the customer is affected.")
    t = start
    pol_hash = f"{rnd.getrandbits(256):064x}"
    pol = bank.submit(op, "policy_version", {"policy_sha256": pol_hash,
                                             "locked_by": "model.risk.committee", "locked_at": _iso(t),
                                             "policy_files": ["policies.toml", "pathways.toml"]},
                      occurred_at=_iso(t))["statement"]["record_id"]
    cert = bank.submit(op, "model_certificate", {
        "certificate_id": "cert-fin-0007", "model_version": "finance-gbm-2026.09", "artifact_sha256":
        f"{rnd.getrandbits(256):064x}", "gate_passed": True, "fairness_passed": True, "valid_from": _iso(t),
        "valid_until": _iso(t + timedelta(days=120))}, occurred_at=_iso(t))["statement"]["record_id"]
    scores = [round(rnd.random(), 4) for _ in range(decisions)]
    missing_review = set(rnd.sample([i for i, s in enumerate(scores) if s >= 0.75], PLANTED[op]["PW-3"]))
    for i, score in enumerate(scores):
        t = start + timedelta(days=1 + i * (days - 2) / decisions, minutes=rnd.randint(0, 600))
        review = score >= 0.75
        rec = bank.submit(op, "decision_receipt", {
            "receipt_id": f"rcpt-{uuid.UUID(int=rnd.getrandbits(128)).hex[:16]}", "action": "predict",
            "outcome": "released", "subject": f"txn-{rnd.randint(10**8, 10**9)}", "score": score,
            "decision": "pending_human_review" if review else "auto_clear", "human_review_required": review,
            "model_version": "finance-gbm-2026.09", "certificate_id": "cert-fin-0007",
            "policy_sha256": pol_hash, "actor": "scoring-service",
            "input_sha256": f"{rnd.getrandbits(256):064x}",
            "gate_checks": ["certification", "authority", "policy_lock", "admissibility"]},
            refs=[pol, cert], occurred_at=_iso(t))["statement"]["record_id"]
        if review and i not in missing_review:  # planted: two human decisions never recorded
            bank.submit(op, "human_oversight", {
                "approval_id": f"apr-{rnd.getrandbits(32):08x}", "reviewer": rnd.choice(["analyst.okafor", "analyst.lind"]),
                "decision": rnd.choice(["approved", "rejected"]),
                "rationale": "Customer contacted; travel pattern confirmed against prior card activity.",
                "decided_at": _iso(t + timedelta(minutes=rnd.randint(4, 90)))},
                refs=[rec], occurred_at=_iso(t + timedelta(minutes=95)))
        if i % 20 == 19:
            bank.submit(op, "monitoring_report", {"metric": "psi_max_feature", "value": round(rnd.uniform(0.02, 0.2), 3),
                                                  "threshold": 0.25, "status": "pass", "period": _iso(t)[:7]},
                        occurred_at=_iso(t))
    for k, late in ((1, 21), (2, 6)):
        det = start + timedelta(days=20 * k)
        bank.submit(op, "incident_report", {
            "incident_id": f"inc-lsb-{k:03d}", "severity": "serious", "detected_at": _iso(det),
            "reported_at": _iso(det + timedelta(days=late)), "notified_authority": "fin-supervisor",
            "description": "Model released a batch of fraudulent transactions after an upstream feed outage."},
            occurred_at=_iso(det + timedelta(days=late)))
    bank.submit(op, "operational_log", {"event": "feed_outage", "component": "card-auth-feed",
                                        "detail": "upstream authorisation feed unavailable 41 min"},
                occurred_at=_iso(start + timedelta(days=20)))

    # ------------------------------------------------------------ Northwind: autonomous warehouse vehicles
    nw = connector("northwind-logistics")
    op2 = "nw-agv-fleet"
    nw.register_operation(op2, "Autonomous guided vehicle fleet - dispatch and collision avoidance",
                          sector="logistics", autonomy_level="fully autonomous; remote human stop",
                          jurisdictions=["EU"], frameworks=["eu_ai_act", "iso_iec_42001"],
                          description="Route planning and right-of-way decisions for 140 warehouse AGVs.")
    t2 = start
    pol2 = nw.submit(op2, "policy_version", {"policy_sha256": f"{rnd.getrandbits(256):064x}", "locked_by": "safety.board",
                                             "locked_at": _iso(t2)}, occurred_at=_iso(t2))["statement"]["record_id"]
    cert2 = nw.submit(op2, "model_certificate", {"certificate_id": "cert-agv-0031", "model_version": "agv-planner-5.2",
                                                 "gate_passed": True, "valid_from": _iso(t2),
                                                 "valid_until": _iso(t2 + timedelta(days=365))},
                      occurred_at=_iso(t2))["statement"]["record_id"]
    for i in range(decisions // 2):
        t2 = start + timedelta(days=1 + i * (days - 2) / (decisions // 2))
        stop = rnd.random() < 0.15
        rec = nw.submit(op2, "decision_receipt", {
            "receipt_id": f"agv-{i:05d}", "action": "right_of_way", "outcome": "released",
            "subject": f"agv-{rnd.randint(1, 140):03d}", "decision": "halt_and_escalate" if stop else "proceed",
            "human_review_required": stop, "model_version": "agv-planner-5.2", "certificate_id": "cert-agv-0031",
            "actor": "fleet-controller"}, refs=[pol2, cert2], occurred_at=_iso(t2))["statement"]["record_id"]
        if stop:
            nw.submit(op2, "human_oversight", {"approval_id": f"stop-{i:05d}", "reviewer": "floor.supervisor",
                                               "decision": "approved", "decided_at": _iso(t2 + timedelta(minutes=3))},
                      refs=[rec], occurred_at=_iso(t2 + timedelta(minutes=3)))
        if i % 10 == 9:
            nw.submit(op2, "monitoring_report", {"metric": "near_miss_rate_per_1000h", "value": 0.4, "threshold": 1.0,
                                                 "status": "pass", "period": _iso(t2)[:7]}, occurred_at=_iso(t2))
            nw.submit(op2, "operational_log", {"event": "fleet_health", "component": "planner", "detail": "nominal"},
                      occurred_at=_iso(t2))
    nw.submit(op2, "incident_report", {"incident_id": "inc-nw-001", "severity": "minor",
                                       "detected_at": _iso(start + timedelta(days=30)),
                                       "reported_at": _iso(start + timedelta(days=31)),
                                       "description": "AGV stopped on obstacle misclassification; no contact."},
              occurred_at=_iso(start + timedelta(days=31)))

    # ------------------------------------------------------------ grants (operator-signed)
    window = {"data_from": _iso(start - timedelta(days=1)), "data_to": _iso(now + timedelta(days=365)),
              "valid_from": _iso(now - timedelta(minutes=5)), "valid_until": _iso(now + timedelta(days=365))}
    g1 = bank.grant(grant_id="grant-lsb-fsa-2026", regulator_org="fin-supervisor", operation_id=op,
                    purpose="Ongoing supervision of automated fraud interdiction (model risk, human oversight)",
                    legal_basis="Supervisory information request; EU AI Act Art. 21 / Art. 74 cooperation",
                    scope={"decision_receipt": ["receipt_id", "action", "outcome", "score", "decision",
                                                "human_review_required", "model_version", "certificate_id",
                                                "gate_checks"],
                           "human_oversight": ["approval_id", "decision", "decided_at"],
                           "model_certificate": ["*"], "policy_version": ["policy_sha256", "locked_by", "locked_at"],
                           "monitoring_report": ["*"], "incident_report": ["*"], "operational_log": ["*"]},
                    random_audit=True, **window)
    g2 = nw.grant(grant_id="grant-nw-msa-2026", regulator_org="market-surveillance", operation_id=op2,
                  purpose="Market surveillance of a high-risk autonomous system",
                  legal_basis="EU AI Act Art. 74 market surveillance access to logs",
                  scope={"decision_receipt": ["receipt_id", "action", "outcome", "decision", "human_review_required",
                                              "model_version", "certificate_id"],
                         "human_oversight": ["approval_id", "decision", "decided_at"], "model_certificate": ["*"],
                         "policy_version": ["*"], "incident_report": ["*"], "monitoring_report": ["*"],
                         "operational_log": ["*"]},
                  random_audit=True, **window)
    out = {"credentials": creds, "grants": [g1["grant_id"], g2["grant_id"]], "operations": [op, op2],
           "planted": PLANTED}
    if receipts_db and Path(receipts_db).exists():
        out["platform_sync"] = sync_platform_receipts(cp, creds, signers, receipts_db)
    out["signers"] = signers
    return out


def sync_platform_receipts(cp: ControlPlane, creds: dict, signers: dict, receipts_db: str) -> dict:
    """Bridge the governed API's real T=0 receipts into the control plane as a third operation of the bank."""
    from aiqf.control.receipts import ReceiptStore

    store = ReceiptStore(receipts_db, Signer.generate(), readonly=True)
    c = OperatorConnector(DirectTransport(cp), creds["lakeside-bank"]["api_key"], "lakeside-bank",
                          signers["lakeside-bank"], cp.signer.public)
    c.register_operation("lsb-platform-gate", "AIQF governed model API (T=0 receipts)", sector="multi",
                         frameworks=["eu_ai_act", "iso_iec_42001"])
    return {k: v for k, v in c.sync_receipts(store, "lsb-platform-gate").items() if k == "pushed"}


def write_credentials(result: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({k: v for k, v in result.items() if k != "signers"}, indent=2))
    os.chmod(path, 0o600)
    keys = path.parent / "operator_keys"
    keys.mkdir(exist_ok=True)
    for org, s in result["signers"].items():
        s.save(keys / f"{org}_ed25519.pem")
    return path
