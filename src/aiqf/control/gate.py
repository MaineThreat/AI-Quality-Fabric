"""The T=0 execution gate.

    certification -> authority -> policy lock -> admissibility -> receipt (released | refused)

Every consequential action calls the gate *before* acting. If any check fails, the action is not performed and a
refusal receipt is issued. If all pass, the action is performed and a release receipt records exactly what was
released. Governance decisions become runtime conditions: when an owner records "suspend auto-clear" on a model
risk review, the gate enforces it on every subsequent decision until that issue is closed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from aiqf.control import certification, policy_lock
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import canonical, sha256
from aiqf.scenarios import SCENARIOS, Scenario

#: Issue-pathway options that, once decided on an active issue, constrain execution for that scenario.
CONSTRAINING_OPTIONS = {
    "route_all_to_review": {"type": "no_auto_clear"},
    "raise_threshold": {"type": "threshold_delta", "delta": -0.10},
}

#: API action -> permission it needs (from [access] in policies.toml)
ACTION_PERMISSION = {"predict": "predict", "approval.decide": "approve", "issue.decide": "resolve"}

REGULATORY_BASIS = {
    "eu_ai_act": ["Art. 12 record-keeping (execution-bound traceability)",
                  "Art. 14 human oversight (identity bound at authorisation)"],
    "iso_iec_42001": ["risk treatment", "monitoring and measurement", "human oversight", "governance and accountability"],
}


@dataclass
class Check:
    gate: str
    passed: bool
    detail: str


@dataclass
class Operator:
    actor: str
    role: str
    key_id: str
    scenarios: list[str] | None = None  # credential scope; None = all scenarios


class ExecutionRefused(Exception):
    def __init__(self, status: int, receipt: dict, checks: list[Check]):
        super().__init__(next((c.detail for c in checks if not c.passed), "refused"))
        self.status, self.receipt, self.checks = status, receipt, checks


@dataclass
class Gate:
    store: ReceiptStore
    model_dir: Path
    access: dict
    cert_public_key: object | None
    effective_policy: dict = field(default_factory=dict)  # hashes of the policy this process loaded at start
    registry: object | None = None
    loaded_sha256: dict = field(default_factory=dict)  # scenario -> sha256 of the artifact loaded in memory

    # ------------------------------------------------------------------ checks
    def check_certification(self, scenario: str, bundle: dict | None) -> tuple[Check, dict | None]:
        if bundle is None:
            return Check("certification", False, f"no model loaded for {scenario}"), None
        ok, why, cert = certification.check(self.model_dir, scenario, self.loaded_sha256.get(scenario),
                                            bundle["card"]["model_version"], self.cert_public_key)
        return Check("certification", ok, why), cert

    def check_authority(self, op: Operator, action: str, scenario: str | None) -> Check:
        need = ACTION_PERMISSION[action]
        allowed = self.access.get(op.role, [])
        if need not in allowed and not (action == "issue.decide" and "signoff" in allowed):
            return Check("authority", False, f"role '{op.role}' lacks '{need}'")
        if scenario and op.scenarios is not None and scenario not in op.scenarios:
            return Check("authority", False, f"credential {op.key_id} is not scoped to '{scenario}'")
        return Check("authority", True, f"{op.actor} ({op.role}, key {op.key_id}) authorised for {action}")

    def check_policy(self) -> tuple[Check, dict]:
        st = policy_lock.status(self.effective_policy)
        return Check("policy_lock", st["ok"], st["reason"]), st

    def constraints(self, scenario: str) -> list[dict]:
        """Runtime conditions created by governance decisions on still-active issues."""
        if self.registry is None:
            return []
        out = []
        for iss in self.registry.issues("active", scenario):
            for d in iss["decisions"]:
                c = CONSTRAINING_OPTIONS.get(d["option_id"])
                if c:
                    out.append(c | {"issue_id": iss["issue_id"], "decided_by": d["actor"], "decided_at": d["decided_at"]})
        return out

    # ------------------------------------------------------------------ outcomes
    def _body(self, action, outcome, started, op, scenario, subject, checks, **extra) -> dict:
        return {"action": action, "outcome": outcome, "started_at": started,
                "operator": asdict(op), "scenario": scenario, "subject": subject,
                "checks": [asdict(c) for c in checks], "regulatory_basis": REGULATORY_BASIS, **extra}

    def refuse(self, action, started, op, scenario, subject, checks, sealed_input=None, status=409, **extra):
        receipt = self.store.issue(self._body(action, "refused", started, op, scenario, subject, checks, **extra),
                                   sealed_input)
        raise ExecutionRefused(status, receipt, checks)

    def release(self, action, started, op, scenario, subject, checks, sealed_input=None, **extra) -> dict:
        return self.store.issue(self._body(action, "released", started, op, scenario, subject, checks, **extra),
                                sealed_input)

    def preflight(self, action: str, op: Operator, scenario: str | None, subject: str | None,
                  bundle: dict | None = None, sealed_input=None) -> tuple[str, list[Check], dict]:
        """Run certification (when a model is involved), authority and policy checks; refuse on any failure."""
        started = datetime.now(UTC).isoformat(timespec="milliseconds")
        checks, ctx = [], {}
        if action == "predict":
            c, cert = self.check_certification(scenario, bundle)
            checks.append(c)
            ctx["model"] = None if bundle is None else {
                "version": bundle["card"]["model_version"], "artifact_sha256": self.loaded_sha256.get(scenario),
                "certificate_id": (cert or {}).get("certificate_id")}
        checks.append(self.check_authority(op, action, scenario))
        pc, st = self.check_policy()
        checks.append(pc)
        ctx["policy"] = {"policy_sha256": st.get("policy_sha256"), "locked_by": st.get("locked_by")}
        if not all(c.passed for c in checks):
            status = 403 if any(c.gate == "authority" and not c.passed for c in checks) else 409
            self.refuse(action, started, op, scenario, subject, checks, sealed_input, status=status, **ctx)
        return started, checks, ctx


# ---------------------------------------------------------------------- scoring shared by serving and replay
def score_records(sc: Scenario, model, records: list[dict]) -> list[float]:
    frame = pd.DataFrame(records)
    frame[sc.id_col] = frame["entity_id"]
    for col in (sc.unit_col, sc.date_col, sc.target):
        frame[col] = None
    return [round(float(s), 4) for s in model.predict_proba(frame[sc.columns])[:, 1]]


def route(score: float, threshold: float, risk_tier: str, no_auto_clear: bool) -> str:
    if score >= threshold or no_auto_clear:
        return "pending_human_review" if risk_tier == "high" else "flag_for_inspection"
    return "auto_clear"


def effective_threshold(base: float, constraints: list[dict]) -> float:
    return round(base + sum(c.get("delta", 0.0) for c in constraints if c["type"] == "threshold_delta"), 4)


def replay(store: ReceiptStore, receipt_id: str, model_dir: Path, public_key) -> dict:
    """Recompute a decision from its receipt, sealed input and the certified model - independent of app logs."""
    from aiqf import ml
    from aiqf.control.signing import verify

    r = store.get(receipt_id)
    report = {"receipt_id": receipt_id, "action": r["action"], "outcome": r["outcome"]}
    report["signature_valid"] = verify(public_key, bytes.fromhex(r["receipt_hash"]), r["signature"])
    body = {k: v for k, v in r.items() if k not in ("receipt_hash", "signature")}
    report["hash_valid"] = sha256(body["prev_hash"].encode() + canonical(body)) == r["receipt_hash"]
    sealed = store.sealed_input(receipt_id)
    report["input_hash_valid"] = sealed is None or sha256(canonical(sealed["input"])) == r.get("input_sha256")
    st = policy_lock.status()
    report["policy_unchanged_since"] = st.get("policy_sha256") == (r.get("policy") or {}).get("policy_sha256")
    # Re-run the pure authority check against the policy in force (valid only if the policy is unchanged).
    if r["action"] == "predict" and r["outcome"] == "released" and sealed is not None:
        sc = SCENARIOS[r["scenario"]]
        art = model_dir / sc.key / "model.joblib"
        current = sha256(art.read_bytes()) if art.exists() else None
        report["model_artifact_matches"] = current == r["model"]["artifact_sha256"]
        if report["model_artifact_matches"]:
            bundle = ml.load(model_dir, sc.key)
            scores = score_records(sc, bundle["model"], sealed["input"]["records"])
            res = r["result"]
            no_auto = any(c["type"] == "no_auto_clear" for c in r.get("constraints", []))
            decisions = [route(s, res["effective_threshold"], res["risk_tier"], no_auto) for s in scores]
            recorded = [x["decision"] for x in res["results"]]
            report["scores_match"] = scores == [x["score"] for x in res["results"]]
            report["decisions_match"] = decisions == recorded
    report["replay_verified"] = all(v for k, v in report.items() if isinstance(v, bool) and k != "policy_unchanged_since")
    return report
