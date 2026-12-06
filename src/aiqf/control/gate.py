"""The T=0 execution gate.

    certification -> authority -> policy lock -> admissibility -> receipt (released | refused)

Every consequential action calls the gate *before* acting. If any check fails, the action is not performed and a
refusal receipt is issued. If all pass, the action is performed and a release receipt records exactly what was
released. Governance decisions become runtime conditions: when an owner records "suspend auto-clear" on a model
risk review, the gate enforces it on every subsequent decision until that issue is closed.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from aiqf.control import certification, policy_lock
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import canonical, sha256
from aiqf.governance.ledger import GovernanceError
from aiqf.scenarios import SCENARIOS, Scenario

#: Issue-pathway options that, once decided on an active issue, constrain execution for that scenario.
CONSTRAINING_OPTIONS = {
    "route_all_to_review": {"type": "no_auto_clear"},
    "raise_threshold": {"type": "threshold_delta", "delta": -0.10},
}

#: API action -> permission it needs (from [access] in policies.toml)
ACTION_PERMISSION = {"predict": "predict", "approval.decide": "approve", "issue.decide": "resolve",
                     "receipt.revoke": "signoff"}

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
    def __init__(self, status: int, receipt: dict | None, checks: list[Check]):
        super().__init__(next((c.detail for c in checks if not c.passed), "refused"))
        self.status, self.receipt, self.checks = status, receipt, checks


class _Refusal(Exception):
    """Internal: abort the unit of work (rolling back any partial action) and issue a refusal receipt."""

    def __init__(self, status: int, checks: list[Check]):
        self.status, self.checks = status, checks


@dataclass
class Unit:
    """One execution, handed to the caller between validation and commit."""

    started: str
    checks: list[Check]
    ctx: dict
    constraints: list[dict]
    receipt_id: str = field(default_factory=lambda: f"rcpt-{uuid.uuid4().hex[:16]}")  # known before commit
    replayed: bool = False
    receipt: dict | None = None
    result: dict | None = None


@dataclass
class Gate:
    store: ReceiptStore
    model_dir: Path
    access: dict
    cert_public_key: object | None
    effective_policy: dict = field(default_factory=dict)  # hashes of the policy this process loaded at start
    registry: object | None = None
    loaded_sha256: dict = field(default_factory=dict)  # scenario -> sha256 of the artifact loaded in memory
    ledger: object | None = None  # governance Ledger; the receipt store is ATTACHed to it as "rc"
    credential_active: Callable[[str], bool] | None = None  # live credential validity (revocation / expiry)
    before_commit: Callable[[Unit], None] | None = None  # fault-injection seam for tests

    def __post_init__(self):
        if self.ledger is not None:
            self.ledger.attach(self.store.path, "rc")

    # ------------------------------------------------------------------ checks
    def revoked_certificates(self) -> dict:
        """Monotonic revocation state: the trust-directory list UNION every `certificate.revoked` event on the
        hash-chained ledger. Deleting or rolling back either source alone cannot reinstate a certificate."""
        revs = dict(certification.revocations())
        if self.ledger is not None:
            for r in self.ledger.db.execute("SELECT subject_id, actor, event_time, payload FROM audit_events "
                                            "WHERE action='certificate.revoked'"):
                revs.setdefault(r["subject_id"], {"revoked_at": r["event_time"], "by": r["actor"],
                                                  "reason": json.loads(r["payload"]).get("reason", "see ledger")})
        return revs

    def check_certification(self, scenario: str, bundle: dict | None) -> tuple[Check, dict | None]:
        if bundle is None:
            return Check("certification", False, f"no model loaded for {scenario}"), None
        ok, why, cert = certification.check(self.model_dir, scenario, self.loaded_sha256.get(scenario),
                                            bundle["card"]["model_version"], self.cert_public_key,
                                            revoked=self.revoked_certificates())
        if ok and bundle.get("model") is None:
            ok, why = False, f"model was not loaded: {bundle.get('load_refusal', 'unverified at start-up')}"
        return Check("certification", ok, why), cert

    def check_authority(self, op: Operator, action: str, scenario: str | None) -> Check:
        need = ACTION_PERMISSION[action]
        allowed = self.access.get(op.role, [])
        if need not in allowed and not (action == "issue.decide" and "signoff" in allowed):
            return Check("authority", False, f"role '{op.role}' lacks '{need}'")
        if scenario and op.scenarios is not None and scenario not in op.scenarios:
            return Check("authority", False, f"credential {op.key_id} is not scoped to '{scenario}'")
        if self.credential_active is not None and not self.credential_active(op.key_id):
            return Check("authority", False, f"credential {op.key_id} is revoked or expired")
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

    def _validate(self, action, op, scenario, bundle) -> tuple[list[Check], dict, dict]:
        checks, ctx, snap = [], {}, {}
        if action == "predict":
            c, cert = self.check_certification(scenario, bundle)
            checks.append(c)
            snap["certificate_id"] = (cert or {}).get("certificate_id")
            ctx["model"] = None if bundle is None else {
                "version": bundle["card"]["model_version"], "artifact_sha256": self.loaded_sha256.get(scenario),
                "certificate_id": snap["certificate_id"]}
        checks.append(self.check_authority(op, action, scenario))
        pc, st = self.check_policy()
        checks.append(pc)
        snap["policy_sha256"] = st.get("policy_sha256")
        ctx["policy"] = {"policy_sha256": st.get("policy_sha256"), "locked_by": st.get("locked_by")}
        return checks, ctx, snap

    def _fence(self, action, op, scenario, bundle, snap) -> list[Check]:
        """Commit-time re-validation: the state that was validated must still be the state in force."""
        fence = []
        pc, st = self.check_policy()
        same = pc.passed and st.get("policy_sha256") == snap["policy_sha256"]
        fence.append(Check("fence.policy_lock", same, "policy unchanged since validation" if same else
                           f"policy changed between validation and execution ({pc.detail})"))
        if action == "predict":
            c, cert = self.check_certification(scenario, bundle)
            same = c.passed and (cert or {}).get("certificate_id") == snap["certificate_id"]
            fence.append(Check("fence.certification", same, "certificate unchanged since validation" if same else
                               f"certification changed between validation and execution ({c.detail})"))
        a = self.check_authority(op, action, scenario)
        fence.append(Check("fence.authority", a.passed, "credential still valid" if a.passed else
                           f"authority changed between validation and execution ({a.detail})"))
        return fence

    def _body(self, action, outcome, started, op, scenario, subject, checks, **extra) -> dict:
        return {"action": action, "outcome": outcome, "started_at": started,
                "operator": asdict(op), "scenario": scenario, "subject": subject,
                "checks": [asdict(c) for c in checks], "regulatory_basis": REGULATORY_BASIS, **extra}

    # ------------------------------------------------------------------ the atomic unit
    @contextmanager
    def execute(self, action: str, op: Operator, scenario: str | None, subject: str | None, *,
                bundle: dict | None = None, sealed_input=None, idempotency_key: str | None = None) -> Iterator[Unit]:
        """Validate, act and record as ONE transaction (no time-of-check/time-of-use gap).

        Inside a single SQLite transaction spanning governance.db and the ATTACHed receipt store:
          1. validate certification, authority, policy and read runtime constraints (consistent snapshot);
          2. yield to the caller, who performs the action (its writes join the same transaction);
          3. FENCE: re-validate policy, certificate and credential; any change since step 1 aborts;
          4. append the signed release receipt; COMMIT - action and receipt become durable together.
        Any refusal or failure rolls the whole unit back; a refusal receipt is then written on its own, so a
        refused action leaves exactly one artifact: the receipt explaining why. If even that cannot be written
        (evidence store down), the request fails closed with no receipt and no action."""
        if self.ledger is None:
            raise RuntimeError("Gate.execute requires the governance ledger")
        started = datetime.now(UTC).isoformat(timespec="milliseconds")
        ctx: dict = {}
        input_hash = sha256(canonical(sealed_input)) if sealed_input is not None else ""
        try:
            with self.ledger.transaction() as db:
                if idempotency_key:
                    prior = ReceiptStore.idempotent_lookup(db, "rc", op.key_id, idempotency_key)
                    if prior is not None:
                        if prior["input_sha256"] != input_hash:
                            raise _Refusal(409, [Check("replay_protection", False,
                                                       "idempotency key reused with a different request")])
                        unit = Unit(started, [], ctx, [], replayed=True, receipt=self.store.get(prior["receipt_id"]))
                        yield unit  # caller must answer from the original receipt and perform NOTHING
                        return
                checks, ctx, snap = self._validate(action, op, scenario, bundle)
                if not all(c.passed for c in checks):
                    raise _Refusal(403 if any(c.gate == "authority" and not c.passed for c in checks) else 409, checks)
                constraints = self.constraints(scenario) if scenario and action == "predict" else []
                unit = Unit(started, checks, ctx, constraints)
                try:
                    yield unit
                except GovernanceError as e:
                    raise _Refusal(409, [*checks, Check("admissibility", False, str(e))]) from None
                except PermissionError as e:
                    raise _Refusal(403, [*checks, Check("authority", False, str(e))]) from None
                if self.before_commit is not None:
                    self.before_commit(unit)
                fence = self._fence(action, op, scenario, bundle, snap)
                if not all(c.passed for c in fence):
                    raise _Refusal(409, [*unit.checks, *fence])
                extra = dict(ctx, receipt_id=unit.receipt_id)
                if constraints:
                    extra["constraints"] = constraints
                unit.receipt = self.store.append(
                    db, "rc", self._body(action, "released", started, op, scenario, subject,
                                         [*unit.checks, *fence], result=unit.result, **extra),
                    sealed_input, (op.key_id, idempotency_key) if idempotency_key else None)
        except _Refusal as r:
            receipt = self._refusal_receipt(action, started, op, scenario, subject, r.checks, sealed_input, ctx)
            raise ExecutionRefused(r.status, receipt, r.checks) from None
        except sqlite3.Error as e:
            checks = [Check("evidence_store", False, f"governance/evidence store unavailable: {type(e).__name__}")]
            receipt = self._refusal_receipt(action, started, op, scenario, subject, checks, sealed_input, ctx)
            raise ExecutionRefused(503, receipt, checks) from None

    def _refusal_receipt(self, action, started, op, scenario, subject, checks, sealed_input, ctx) -> dict | None:
        try:
            return self.store.issue(self._body(action, "refused", started, op, scenario, subject, checks, **ctx),
                                    sealed_input)
        except sqlite3.Error:
            return None  # fail closed: nothing was released; there is no evidence store to write to

    def refuse_now(self, action, op, scenario, subject, checks, **extra) -> dict | None:
        """Refusal outside a unit (e.g. inadmissible input rejected before any unit starts)."""
        started = datetime.now(UTC).isoformat(timespec="milliseconds")
        return self._refusal_receipt(action, started, op, scenario, subject, checks, None, extra)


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


def replay(store: ReceiptStore, receipt_id: str, model_dir: Path, trust) -> dict:
    """Recompute a decision from its receipt, sealed input and the certified model - independent of app logs."""
    from aiqf import ml
    from aiqf.control.keyring import Keyring
    from aiqf.control.signing import verify

    ring = trust if isinstance(trust, Keyring) else Keyring.single(trust)
    r = store.get(receipt_id)
    report = {"receipt_id": receipt_id, "action": r["action"], "outcome": r["outcome"]}
    k = ring.keys.get(r.get("signer_key_id"))
    report["signature_valid"] = k is not None and verify(k.public, bytes.fromhex(r["receipt_hash"]), r["signature"])
    report["signing_key_valid"], report["signing_key_status"] = ring.check(r.get("signer_key_id"), r.get("ended_at"))
    revoked_by = store.revocations().get(receipt_id)
    report["revoked"] = revoked_by is not None
    if revoked_by:
        report["revoked_by_receipt"] = revoked_by
    body = {k: v for k, v in r.items() if k not in ("receipt_hash", "signature")}
    report["hash_valid"] = sha256(body["prev_hash"].encode() + canonical(body)) == r["receipt_hash"]
    sealed = store.sealed_input(receipt_id)
    report["input_hash_valid"] = sealed is None or sha256(canonical(sealed["input"])) == r.get("input_sha256")
    st = policy_lock.status()
    recorded_policy = (r.get("policy") or {}).get("policy_sha256")
    # Only meaningful when the decision recorded the policy it was judged under (a refusal before validation did not)
    report["policy_unchanged_since"] = None if recorded_policy is None else st.get("policy_sha256") == recorded_policy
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
    report["replay_verified"] = all(v for k, v in report.items()
                                    if isinstance(v, bool) and k not in ("policy_unchanged_since", "revoked"))
    return report
