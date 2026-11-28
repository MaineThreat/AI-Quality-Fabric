"""Governed model-serving API.

Consequential actions (predictions, approval decisions, issue decisions) pass the T=0 execution gate
(src/aiqf/control): certification, authority, policy lock and admissibility are proven before anything is
released, and every outcome - released or refused - gets a signed, chained, replayable decision receipt.

Controls enforced on every request:
  * authentication by API key -> (actor, role); authorisation from ``[access]`` in policies.toml
  * input contract per scenario (pydantic, ranges from the scenario registry); rejections are audited
  * risk-tiered routing: high-risk scores open a human approval request instead of acting
  * segregation of duties on approvals, mandatory rationale
  * every action is written to the hash-chained audit ledger
"""


import io
import json
import os
import time
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import joblib
import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, create_model

from aiqf import resolution
from aiqf.control import certification, policy_lock
from aiqf.control import trust as trust_paths
from aiqf.control.gate import Check, ExecutionRefused, Gate, Operator, effective_threshold, replay, route, score_records
from aiqf.control.keyring import EPOCH, Keyring
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import FileSigner, Signer, load_public, sha256
from aiqf.governance.evidence import build_evidence_pack
from aiqf.governance.ledger import GovernanceError, Ledger
from aiqf.scenarios import ROOT, SCENARIOS, Scenario, policies, scenario_policy
from aiqf.security import ConfigurationError, KeyStore

STATIC = Path(__file__).parent / "static"



class Principal(BaseModel):
    actor: str
    role: str
    key_id: str = ""
    scenarios: list[str] | None = None

    def operator(self) -> Operator:
        return Operator(self.actor, self.role, self.key_id, self.scenarios)


def record_model(sc: Scenario) -> type[BaseModel]:
    fields = {}
    for f in sc.features:
        typ = int if f.kind == "binary" else float
        fields[f.name] = (typ, Field(..., ge=f.lo, le=f.hi))
    fields[sc.category] = (Literal[sc.categories], ...)  # type: ignore[valid-type]
    fields["entity_id"] = (str, Field(..., min_length=1, max_length=64))
    return create_model(f"{sc.key.title()}Record", __config__=ConfigDict(extra="forbid"), **fields)


class IssueDecision(BaseModel):
    option: str = Field(..., min_length=1, max_length=64)
    rationale: str = Field(..., min_length=10, max_length=2000)


class Revocation(BaseModel):
    reason: str = Field(..., min_length=10, max_length=2000)


class Decision(BaseModel):
    decision: Literal["approved", "rejected"]
    rationale: str = Field(..., min_length=10, max_length=2000)


def create_app(model_dir: Path | None = None, ledger_path: str | None = None,
               reports_dir: Path | None = None) -> FastAPI:
    model_dir = Path(model_dir or os.getenv("AIQF_MODEL_DIR", ROOT / "artifacts" / "models"))
    reports_dir = Path(reports_dir or os.getenv("AIQF_REPORTS_DIR", ROOT / "reports"))
    data_dir = Path(os.getenv("AIQF_DATA_DIR", reports_dir.parent / "data"))
    # Shared with the pipeline so the API serves the same approval queue and issue register.
    ledger_path = ledger_path or os.getenv("AIQF_LEDGER", str(ROOT / "artifacts" / "governance.db"))
    access = policies()["access"]
    keystore = KeyStore.from_environment(set(access))  # fails closed: no keys file -> the service does not start
    metrics: Counter = Counter()

    # Execution control plane: receipt signer (runtime key), certification verifier (public key only), policy lock.
    receipt_key = Path(os.getenv("AIQF_RECEIPT_KEY", ROOT / "secrets" / "receipts" / "receipts_ed25519.pem"))
    if receipt_key.exists():
        signer = FileSigner(receipt_key)  # hot-reloads after `aiqf receipts rotate-key`
    elif keystore.mode == "demo":
        signer = Signer.generate()  # demo only: ephemeral, reported on /health
    else:
        raise ConfigurationError(f"No receipt signing key at {receipt_key}: run `aiqf init-secrets` "
                                 "(decisions cannot be released without signed receipts)")
    # Trust anchors live in their own read-only domain, never inside the model tree they protect.
    cert_pub_path = trust_paths.cert_public_key_path()
    cert_public = load_public(cert_pub_path) if cert_pub_path.exists() else None
    keyring_path = trust_paths.keyring_path()

    def trust() -> Keyring:
        """The public keyring receipts are verified against (re-read: rotation/revocation apply at once)."""
        return Keyring.load(keyring_path) if keyring_path.exists() else Keyring.single(signer.public)

    if keyring_path.exists() and signer.key_id not in trust().active():
        raise ConfigurationError(f"receipt key {signer.key_id} is not an active key in {keyring_path}: "
                                 "the service would sign receipts no verifier trusts")
    receipts_db = os.getenv("AIQF_RECEIPTS_DB", str(model_dir.parent / "receipts.db"))
    # Fail closed on permissions that would let another local principal swap a model or a trust anchor, read the
    # signing key, or read the evidence stores (threat model T1-T3).
    trust_paths.require_safe(
        model_dir=model_dir, receipt_key=receipt_key if receipt_key.exists() else None,
        api_keys=Path(os.environ["AIQF_API_KEYS_FILE"]) if os.getenv("AIQF_API_KEYS_FILE") else None,
        state_files=tuple(Path(p) for p in (ledger_path, receipts_db) if p != ":memory:"),
        trust_files=(cert_pub_path, keyring_path, trust_paths.revocations_path()))
    effective_policy = policy_lock.current_hashes()  # the policy this process loaded at start

    def load_verified(k: str) -> tuple[dict | None, str | None]:
        """Verify-then-load: a model file is unpickled only if its bytes match a valid, trusted, unrevoked
        certificate - and the bytes unpickled are exactly the bytes that were hashed (no re-read)."""
        art, card_path = model_dir / k / "model.joblib", model_dir / k / "model_card.json"
        if not art.exists() or not card_path.exists():
            return None, None
        raw = art.read_bytes()
        digest = sha256(raw)
        card = json.loads(card_path.read_text())
        ok, why, _ = certification.check(model_dir, k, digest, card.get("model_version"), cert_public)
        if not ok:
            return {"card": card, "model": None, "load_refusal": why}, digest
        bundle = joblib.load(io.BytesIO(raw))
        if bundle["card"].get("model_version") != card.get("model_version"):
            return {"card": card, "model": None, "load_refusal": "artifact and model card disagree"}, digest
        return bundle, digest

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.ledger = Ledger(ledger_path)
        app.state.registry = resolution.Registry(app.state.ledger)
        models, loaded = {}, {}
        for k in SCENARIOS:
            bundle, digest = load_verified(k)
            if bundle is not None:
                models[k], loaded[k] = bundle, digest
        app.state.models = models
        app.state.gate = Gate(ReceiptStore(receipts_db, signer), model_dir, access, cert_public, effective_policy,
                              app.state.registry, loaded, ledger=app.state.ledger, credential_active=keystore.active)
        yield

    app = FastAPI(title="AI Quality Fabric - Governed Model API", version="0.1.0", lifespan=lifespan,
                  description="Risk-tiered scoring with input contracts, human approval and audit evidence.")

    def principal(x_api_key: str = Header(default="")) -> Principal:
        entry = keystore.resolve(x_api_key)
        if entry is None:
            metrics["auth_failures"] += 1
            raise HTTPException(401, "missing, invalid or expired X-API-Key")
        return Principal(actor=entry.actor, role=entry.role, key_id=entry.key_id,
                         scenarios=list(entry.scenarios) if entry.scenarios is not None else None)

    def require(action: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if action not in access.get(p.role, []):
                metrics["authz_denials"] += 1
                raise HTTPException(403, f"role '{p.role}' is not permitted to '{action}'")
            return p
        return dep

    # Credential scope applies to READS as well as writes: a scenario-scoped credential sees only its scenarios.
    def in_scope(p: Principal, scenario: str | None) -> bool:
        return p.scenarios is None or (scenario is not None and scenario in p.scenarios)

    def need_scope(p: Principal, scenario: str | None) -> None:
        if not in_scope(p, scenario):
            metrics["authz_denials"] += 1
            raise HTTPException(403, f"credential {p.key_id} is not scoped to '{scenario}'")

    def need_unscoped(p: Principal, what: str) -> None:
        if p.scenarios is not None:
            metrics["authz_denials"] += 1
            raise HTTPException(403, f"{what} is organisation-wide and requires an unscoped credential")

    class _ScopedRegistry:
        """Registry view limited to a principal's scenarios (used to build scoped roadmaps)."""

        def __init__(self, reg, p: Principal):
            self._reg, self._p = reg, p

        def issues(self, status=None, scenario=None):
            return [i for i in self._reg.issues(status, scenario) if in_scope(self._p, i["scenario"])]

        def __getattr__(self, name):
            return getattr(self._reg, name)

    @app.exception_handler(RequestValidationError)
    async def contract_violation(request: Request, exc: RequestValidationError):
        # FastAPI validates the body before resolving dependencies, so authenticate here first: an unauthenticated
        # caller gets 401 and must never be able to write to the audit ledger.
        who = keystore.resolve(request.headers.get("x-api-key", ""))
        if who is None:
            metrics["auth_failures"] += 1
            return JSONResponse(status_code=401, content={"detail": "missing, invalid or expired X-API-Key"})
        scenario = request.url.path.split("/")[2] if request.url.path.startswith("/v1/") else None
        scenario = scenario if scenario in SCENARIOS else None
        metrics["input_rejected"] += 1
        errors = [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()][:20]
        request.app.state.ledger.record(who.actor, who.role, "input.rejected", scenario, None, {"errors": errors})
        # Inadmissible input is a refused execution: it gets a signed receipt too (raw input hashed, never sealed).
        raw = await request.body()
        op = Operator(who.actor, who.role, who.key_id, list(who.scenarios) if who.scenarios else None)
        receipt = request.app.state.gate.refuse_now(
            "predict" if request.url.path.endswith("/predict") else "request", op, scenario, request.url.path,
            [Check("admissibility", False, f"input contract violated: {len(errors)} error(s)")],
            raw_input_sha256=sha256(raw))
        return JSONResponse(status_code=422, content={"detail": errors, "control": "input_contract",
                                                      "receipt_id": (receipt or {}).get("receipt_id")})

    @app.exception_handler(ExecutionRefused)
    async def refused(request: Request, exc: ExecutionRefused):
        metrics["execution_refused"] += 1
        return JSONResponse(status_code=exc.status, content={
            "detail": str(exc), "control": "execution_gate", "receipt_id": (exc.receipt or {}).get("receipt_id"),
            "checks": [c.__dict__ for c in exc.checks]})

    max_body = int(os.getenv("AIQF_MAX_BODY_BYTES", 1_000_000))

    @app.middleware("http")
    async def count(request: Request, call_next):
        t0 = time.perf_counter()
        try:
            declared = int(request.headers.get("content-length") or 0)
        except ValueError:
            declared = max_body + 1
        if declared > max_body:  # reject before the body is read (chunked bodies are bounded by the contracts)
            metrics["http_413"] += 1
            return JSONResponse(status_code=413, content={"detail": f"request body exceeds {max_body} bytes"})
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Cache-Control", "no-store")
        if resp.headers.get("content-type", "").startswith("text/html"):
            resp.headers.setdefault("Content-Security-Policy",
                                    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' "
                                    "'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                                    "base-uri 'none'; form-action 'self'")
        metrics[f"http_{resp.status_code}"] += 1
        metrics["latency_ms_total"] += (time.perf_counter() - t0) * 1000
        return resp

    def replayed_response(receipt: dict) -> dict:
        """Idempotent retry: answer from the original signed receipt; nothing is executed a second time."""
        metrics["idempotent_replays"] += 1
        return (receipt.get("result") or {}) | {"receipt_id": receipt["receipt_id"], "idempotent_replay": True,
                                                "original_outcome": receipt["outcome"]}

    def governance_violation(request: Request, p: Principal, subject: str, exc: ExecutionRefused) -> None:
        """Recorded AFTER the unit rolled back, so the violation itself survives in the audit ledger."""
        failed = [c for c in exc.checks if not c.passed]
        kind = "authz_denials" if exc.status == 403 else "governance_violations"
        metrics[kind] += 1
        if any(c.gate == "admissibility" for c in failed):
            request.app.state.ledger.record(p.actor, p.role, "governance.violation", None, subject,
                                            {"reason": failed[-1].detail,
                                             "receipt_id": (exc.receipt or {}).get("receipt_id")})

    # ------------------------------------------------------------------ platform
    @app.get("/health")
    def health():
        return {"status": "ok", "auth_mode": keystore.mode,
                "receipt_signer": "ephemeral (demo)" if not receipt_key.exists() else signer.key_id}

    def execution_status(request: Request) -> dict:
        gate: Gate = request.app.state.gate
        certs = {}
        for k in SCENARIOS:
            c, cert = gate.check_certification(k, request.app.state.models.get(k))
            certs[k] = {"passed": c.passed, "detail": c.detail, "certificate_id": (cert or {}).get("certificate_id")}
        pc, st = gate.check_policy()
        return {"certification": certs, "policy_lock": {"passed": pc.passed, "detail": pc.detail,
                                                         "locked_by": st.get("locked_by"), "locked_at": st.get("locked_at")},
                "runtime_constraints": {k: gate.constraints(k) for k in SCENARIOS}}

    @app.get("/ready")
    def ready(request: Request):
        loaded = sorted(request.app.state.models)
        if len(loaded) < len(SCENARIOS):
            raise HTTPException(503, {"status": "not_ready", "reason": "models not loaded"})
        st = execution_status(request)
        blocked = [k for k, v in st["certification"].items() if not v["passed"]]
        if blocked or not st["policy_lock"]["passed"]:
            # unauthenticated probe: say THAT it is not executable; the reasons are on /v1/execution/status
            raise HTTPException(503, {"status": "not_ready", "not_executable": blocked,
                                      "policy_lock_ok": st["policy_lock"]["passed"]})
        return {"status": "ready"}

    @app.get("/v1/execution/status", tags=["execution control"])
    def exec_status(request: Request, p: Principal = Depends(require("read"))):
        st = execution_status(request)
        st["certification"] = {k: v for k, v in st["certification"].items() if in_scope(p, k)}
        st["runtime_constraints"] = {k: v for k, v in st["runtime_constraints"].items() if in_scope(p, k)}
        return json.loads(json.dumps(st, default=str))

    @app.get("/metrics", response_class=PlainTextResponse)
    def prom(_: Principal = Depends(require("audit"))):  # operational counters are not public
        return "".join(f"aiqf_{k} {v:.3f}\n" if isinstance(v, float) else f"aiqf_{k} {v}\n"
                       for k, v in sorted(metrics.items()))

    @app.get("/v1/scenarios")
    def scenarios(request: Request, p: Principal = Depends(require("read"))):  # thresholds are not public
        return [{"key": s.key, "title": s.title, "use_case": s.use_case, **scenario_policy(s.key),
                 "model_version": (request.app.state.models.get(s.key) or {}).get("card", {}).get("model_version")}
                for s in SCENARIOS.values() if in_scope(p, s.key)]

    # ------------------------------------------------------------------ scoring (one route per scenario)
    def add_scoring_routes(sc: Scenario):
        Rec = record_model(sc)
        Batch = create_model(f"{sc.key.title()}Batch", records=(list[Rec], Field(..., min_length=1, max_length=100)))

        @app.post(f"/v1/{sc.key}/predict", tags=[sc.key], summary=f"Score {sc.title} records")
        def predict(body: Batch, request: Request, p: Principal = Depends(require("predict")),  # type: ignore
                    idem: str | None = Header(default=None, alias="Idempotency-Key", max_length=128)):
            gate: Gate = request.app.state.gate
            bundle = request.app.state.models.get(sc.key)
            rows = [r.model_dump() for r in body.records]
            sealed = {"records": rows}
            op = p.operator()
            # T=0: certification, authority and policy are validated, the batch is scored and its side effects
            # written, the state is re-validated (fence) and the receipt appended - all in ONE transaction.
            with gate.execute("predict", op, sc.key, f"batch:{len(rows)}", bundle=bundle, sealed_input=sealed,
                              idempotency_key=idem) as u:
                if u.replayed:
                    return replayed_response(u.receipt)
                card = bundle["card"]
                threshold = effective_threshold(card["review_threshold"], u.constraints)
                no_auto = any(c["type"] == "no_auto_clear" for c in u.constraints)
                u.checks.append(Check("admissibility", True, "input contract satisfied; "
                                      f"{len(u.constraints)} runtime constraint(s) applied"))
                scores = score_records(sc, bundle["model"], rows)
                results = [{"entity_id": r["entity_id"], "score": s,
                            "decision": route(s, threshold, card["risk_tier"], no_auto)}
                           for r, s in zip(rows, scores, strict=True)]
                led: Ledger = request.app.state.ledger
                for res in results:  # joins the unit's transaction: durable only together with the receipt
                    rid = None
                    if res["decision"] == "pending_human_review":
                        rid = led.request_approval(sc.key, res["entity_id"], card["model_version"], res["score"],
                                                   p.actor, p.role)
                    led.record(p.actor, p.role, "prediction.made", sc.key, res["entity_id"],
                               {"score": res["score"], "decision": res["decision"],
                                "model_version": card["model_version"], "approval_request": rid,
                                "receipt_id": u.receipt_id})
                    res["approval_request_id"] = rid
                u.result = {"model_version": card["model_version"], "risk_tier": card["risk_tier"],
                            "base_threshold": card["review_threshold"], "review_threshold": threshold,
                            "effective_threshold": threshold, "constraints": u.constraints, "results": results}
            metrics[f"predictions_{sc.key}"] += len(results)
            return u.result | {"receipt_id": u.receipt["receipt_id"]}

        @app.get(f"/v1/{sc.key}/model-card", tags=[sc.key])
        def model_card(request: Request, p: Principal = Depends(require("read"))):
            need_scope(p, sc.key)
            bundle = request.app.state.models.get(sc.key)
            if bundle is None:
                raise HTTPException(404, "no model")
            return bundle["card"]

    for sc in SCENARIOS.values():
        add_scoring_routes(sc)

    # ------------------------------------------------------------------ human oversight
    @app.get("/v1/approvals", tags=["governance"])
    def list_approvals(request: Request, status: str | None = "pending", scenario: str | None = None,
                       p: Principal = Depends(require("read"))):
        if scenario:
            need_scope(p, scenario)
        return [a for a in request.app.state.ledger.approvals(status=status or None, scenario=scenario)
                if in_scope(p, a["scenario"])]

    @app.post("/v1/approvals/{request_id}/decision", tags=["governance"])
    def decide(request_id: str, body: Decision, request: Request, p: Principal = Depends(require("approve")),
               idem: str | None = Header(default=None, alias="Idempotency-Key", max_length=128)):
        gate: Gate = request.app.state.gate
        try:
            scenario = request.app.state.ledger.approval(request_id)["scenario"]
        except KeyError:
            raise HTTPException(404, "unknown approval request") from None
        op = p.operator()
        sealed = {"request_id": request_id, "decision": body.decision, "rationale": body.rationale}
        try:
            with gate.execute("approval.decide", op, scenario, request_id, sealed_input=sealed,
                              idempotency_key=idem) as u:
                if u.replayed:
                    return replayed_response(u.receipt)
                # admissibility (state, segregation of duties) is evaluated inside the same unit as the decision
                out = request.app.state.ledger.decide(request_id, p.actor, body.decision, body.rationale, role=p.role)
                u.checks.append(Check("admissibility", True, "pending, rationale given, requester != reviewer"))
                u.result = out
        except ExecutionRefused as e:
            governance_violation(request, p, request_id, e)
            raise
        return u.result | {"receipt_id": u.receipt["receipt_id"]}

    # ------------------------------------------------------------------ resolution pathways & roadmap
    @app.get("/v1/issues", tags=["resolution"])
    def list_issues(request: Request, status: str | None = "active", scenario: str | None = None,
                    p: Principal = Depends(require("read"))):
        reg: resolution.Registry = request.app.state.registry
        if scenario:
            need_scope(p, scenario)
        items = [i for i in reg.issues(status=status or None, scenario=scenario) if in_scope(p, i["scenario"])]
        return json.loads(json.dumps(items, default=str))

    @app.get("/v1/issues/{issue_id}", tags=["resolution"])
    def get_issue(issue_id: str, request: Request, p: Principal = Depends(require("read"))):
        reg: resolution.Registry = request.app.state.registry
        try:
            iss = reg.issue(issue_id)
        except KeyError:
            raise HTTPException(404, "unknown issue") from None
        if not in_scope(p, iss["scenario"]):
            raise HTTPException(404, "unknown issue")  # do not confirm that an out-of-scope id exists
        iss["pathway_stages"] = resolution.pathway(iss["pathway"])["stages"]
        iss["roadmap"] = resolution.issue_roadmap(iss, resolution.datetime.now(resolution.UTC).date())
        return json.loads(json.dumps(iss, default=str))

    @app.post("/v1/issues/{issue_id}/decisions", tags=["resolution"])
    def decide_issue(issue_id: str, body: IssueDecision, request: Request, p: Principal = Depends(principal),
                     idem: str | None = Header(default=None, alias="Idempotency-Key", max_length=128)):
        reg: resolution.Registry = request.app.state.registry
        gate: Gate = request.app.state.gate
        try:
            scenario = reg.issue(issue_id)["scenario"]
        except KeyError:
            raise HTTPException(404, "unknown issue") from None
        op = p.operator()
        sealed = {"issue_id": issue_id, "option": body.option, "rationale": body.rationale}
        try:
            with gate.execute("issue.decide", op, scenario, issue_id, sealed_input=sealed, idempotency_key=idem) as u:
                if u.replayed:
                    return replayed_response(u.receipt)
                iss = reg.decide(issue_id, p.actor, p.role, access.get(p.role, []), body.option, body.rationale)
                u.checks.append(Check("admissibility", True, "valid option at current stage, rationale given"))
                u.result = json.loads(json.dumps(iss, default=str))
        except ExecutionRefused as e:
            governance_violation(request, p, issue_id, e)
            raise
        return u.result | {"receipt_id": u.receipt["receipt_id"]}

    @app.get("/v1/roadmap", tags=["resolution"])
    def roadmap(request: Request, p: Principal = Depends(require("read"))):
        reg = _ScopedRegistry(request.app.state.registry, p)
        return json.loads(json.dumps(resolution.build_roadmap(reg), default=str))

    @app.get("/v1/roadmap/brief", tags=["resolution"], response_class=PlainTextResponse)
    def brief(request: Request, p: Principal = Depends(require("read"))):
        return resolution.executive_brief(resolution.build_roadmap(_ScopedRegistry(request.app.state.registry, p)))

    # ------------------------------------------------------------------ decision receipts
    @app.get("/v1/receipts", tags=["execution control"])
    def list_receipts(request: Request, outcome: str | None = None, limit: int = Query(50, ge=1, le=500),
                      p: Principal = Depends(require("audit"))):
        if p.scenarios is None:
            return request.app.state.gate.store.list(limit, outcome)
        return [r for r in request.app.state.gate.store.list(5000, outcome) if in_scope(p, r.get("scenario"))][:limit]

    @app.get("/v1/receipts/verify", tags=["execution control"])
    def verify_receipts(request: Request, p: Principal = Depends(require("audit"))):
        need_unscoped(p, "chain verification")
        store = request.app.state.gate.store
        return store.verify_chain(trust()) | {"signer_key_id": store.signer.key_id}

    @app.get("/v1/receipts/keyring", tags=["execution control"])
    def receipt_keyring(_: Principal = Depends(require("read"))):
        if keyring_path.exists():
            return json.loads(keyring_path.read_text())
        return {"format": "aiqf-receipt-keyring/1", "keys": [
            {"key_id": signer.key_id, "public_pem": signer.public_pem().decode(), "activated_at": EPOCH,
             "retired_at": None, "compromised_after": None, "reason": "no keyring file: single active key"}]}

    @app.post("/v1/receipts/{receipt_id}/revoke", tags=["execution control"])
    def revoke_receipt(receipt_id: str, body: Revocation, request: Request, p: Principal = Depends(principal)):
        """Withdraw a decision's evidential standing. Nothing is edited: a signed receipt.revoke receipt is appended
        to the chain, through the same atomic gate (authority = signoff, policy lock, fence)."""
        gate: Gate = request.app.state.gate
        try:
            target = gate.store.get(receipt_id)
        except KeyError:
            raise HTTPException(404, "unknown receipt") from None
        sealed = {"receipt_id": receipt_id, "reason": body.reason}
        with gate.execute("receipt.revoke", p.operator(), target.get("scenario"), receipt_id,
                          sealed_input=sealed) as u:
            db = gate.ledger.db
            if target["action"] == "receipt.revoke":
                raise GovernanceError("a revocation cannot itself be revoked; issue a new decision instead")
            if db.execute("SELECT 1 FROM rc.receipts WHERE action='receipt.revoke' AND outcome='released' "
                          "AND subject=?", (receipt_id,)).fetchone():
                raise GovernanceError(f"receipt {receipt_id} is already revoked")
            u.checks.append(Check("admissibility", True, "target exists, is not a revocation, not yet revoked"))
            u.result = {"revoked_receipt_id": receipt_id, "revoked_receipt_hash": target["receipt_hash"],
                        "reason": body.reason}
        return u.result | {"receipt_id": u.receipt["receipt_id"]}

    @app.get("/v1/receipts/public-key", tags=["execution control"], response_class=PlainTextResponse)
    def receipt_public_key(request: Request, _: Principal = Depends(require("read"))):
        return request.app.state.gate.store.signer.public_pem().decode()

    @app.get("/v1/receipts/{receipt_id}", tags=["execution control"])
    def get_receipt(receipt_id: str, request: Request, p: Principal = Depends(require("audit"))):
        try:
            r = request.app.state.gate.store.get(receipt_id)
        except KeyError:
            raise HTTPException(404, "unknown receipt") from None
        if not in_scope(p, r.get("scenario")):
            raise HTTPException(404, "unknown receipt")
        return r

    @app.get("/v1/receipts/{receipt_id}/replay", tags=["execution control"])
    def replay_receipt(receipt_id: str, request: Request, p: Principal = Depends(require("audit"))):
        store = request.app.state.gate.store
        try:
            if not in_scope(p, store.get(receipt_id).get("scenario")):
                raise KeyError(receipt_id)
            return replay(store, receipt_id, model_dir, trust())
        except KeyError:
            raise HTTPException(404, "unknown receipt") from None

    # ------------------------------------------------------------------ audit & evidence
    @app.get("/v1/audit/verify", tags=["audit"])
    def verify(request: Request, p: Principal = Depends(require("audit"))):
        need_unscoped(p, "audit chain verification")
        return request.app.state.ledger.verify()

    @app.get("/v1/audit/events", tags=["audit"])
    def events(request: Request, scenario: str | None = None, limit: int = Query(100, ge=1, le=1000),
               p: Principal = Depends(require("audit"))):
        if p.scenarios is not None and scenario is None:
            raise HTTPException(403, "a scoped credential must name one of its scenarios")
        if scenario:
            need_scope(p, scenario)
        return json.loads(request.app.state.ledger.events(scenario, min(limit, 1000)).to_json(orient="records"))

    @app.get("/v1/evidence/{scenario}", tags=["audit"])
    def evidence(scenario: str, request: Request, p: Principal = Depends(require("audit"))):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        need_scope(p, scenario)
        q = data_dir / "lake" / "quality_results"
        quality = pd.read_parquet(q) if q.exists() else None
        return build_evidence_pack(scenario, request.app.state.ledger, model_dir, quality)

    # ------------------------------------------------------------------ UIs
    @app.get("/review", response_class=HTMLResponse, include_in_schema=False)
    def review_console():
        return (STATIC / "review.html").read_text()

    @app.get("/verification", response_class=HTMLResponse, include_in_schema=False)
    def verification_console():
        return (STATIC / "verification.html").read_text()  # shell only; data needs an auditor credential

    @app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
    def dashboard():
        # The page shell only: no data is embedded. It asks for a key and calls /v1/dashboard/kpis.
        return (STATIC / "dashboard.html").read_text()

    @app.get("/v1/dashboard/kpis", tags=["reporting"])
    def dashboard_kpis(p: Principal = Depends(require("read"))):
        need_unscoped(p, "the executive dashboard")
        path = reports_dir / "executive_kpis.json"
        if not path.exists():
            raise HTTPException(404, "dashboard not built - run `aiqf build`")
        return json.loads(path.read_text())

    return app

