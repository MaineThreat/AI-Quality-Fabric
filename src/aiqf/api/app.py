"""Governed model-serving API.

Controls enforced on every request:
  * authentication by API key -> (actor, role); authorisation from ``[access]`` in policies.toml
  * input contract per scenario (pydantic, ranges from the scenario registry); rejections are audited
  * risk-tiered routing: high-risk scores open a human approval request instead of acting
  * segregation of duties on approvals, mandatory rationale
  * every action is written to the hash-chained audit ledger
"""


import json
import os
import time
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, create_model

from aiqf import ml, resolution
from aiqf.governance.evidence import build_evidence_pack
from aiqf.governance.ledger import GovernanceError, Ledger
from aiqf.scenarios import ROOT, SCENARIOS, Scenario, policies, scenario_policy
from aiqf.security import KeyStore

STATIC = Path(__file__).parent / "static"



class Principal(BaseModel):
    actor: str
    role: str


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

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.ledger = Ledger(ledger_path)
        app.state.registry = resolution.Registry(app.state.ledger)
        app.state.models = {k: b for k in SCENARIOS if (b := ml.load(model_dir, k)) is not None}
        yield

    app = FastAPI(title="AI Quality Fabric - Governed Model API", version="0.1.0", lifespan=lifespan,
                  description="Risk-tiered scoring with input contracts, human approval and audit evidence.")

    def principal(x_api_key: str = Header(default="")) -> Principal:
        entry = keystore.resolve(x_api_key)
        if entry is None:
            metrics["auth_failures"] += 1
            raise HTTPException(401, "missing, invalid or expired X-API-Key")
        return Principal(actor=entry.actor, role=entry.role)

    def require(action: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if action not in access.get(p.role, []):
                metrics["authz_denials"] += 1
                raise HTTPException(403, f"role '{p.role}' is not permitted to '{action}'")
            return p
        return dep

    @app.exception_handler(RequestValidationError)
    async def contract_violation(request: Request, exc: RequestValidationError):
        # FastAPI validates the body before resolving dependencies, so authenticate here first: an unauthenticated
        # caller gets 401 and must never be able to write to the audit ledger.
        who = keystore.resolve(request.headers.get("x-api-key", ""))
        if who is None:
            metrics["auth_failures"] += 1
            return JSONResponse(status_code=401, content={"detail": "missing, invalid or expired X-API-Key"})
        scenario = request.url.path.split("/")[2] if request.url.path.startswith("/v1/") else None
        metrics["input_rejected"] += 1
        errors = [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()][:20]
        request.app.state.ledger.record(who.actor, who.role, "input.rejected",
                                        scenario if scenario in SCENARIOS else None, None, {"errors": errors})
        return JSONResponse(status_code=422, content={"detail": errors, "control": "input_contract"})

    @app.middleware("http")
    async def count(request: Request, call_next):
        t0 = time.perf_counter()
        resp = await call_next(request)
        metrics[f"http_{resp.status_code}"] += 1
        metrics["latency_ms_total"] += (time.perf_counter() - t0) * 1000
        return resp

    # ------------------------------------------------------------------ platform
    @app.get("/health")
    def health():
        return {"status": "ok", "auth_mode": keystore.mode}

    @app.get("/ready")
    def ready(request: Request):
        loaded = sorted(request.app.state.models)
        if len(loaded) < len(SCENARIOS):
            raise HTTPException(503, {"loaded": loaded, "hint": "run `aiqf build` to train and gate models"})
        return {"status": "ready", "models": loaded}

    @app.get("/metrics", response_class=PlainTextResponse)
    def prom(_: Principal = Depends(require("audit"))):  # operational counters are not public
        return "".join(f"aiqf_{k} {v:.3f}\n" if isinstance(v, float) else f"aiqf_{k} {v}\n"
                       for k, v in sorted(metrics.items()))

    @app.get("/v1/scenarios")
    def scenarios(request: Request):
        return [{"key": s.key, "title": s.title, "use_case": s.use_case, **scenario_policy(s.key),
                 "model_version": (request.app.state.models.get(s.key) or {}).get("card", {}).get("model_version")}
                for s in SCENARIOS.values()]

    # ------------------------------------------------------------------ scoring (one route per scenario)
    def add_scoring_routes(sc: Scenario):
        Rec = record_model(sc)
        Batch = create_model(f"{sc.key.title()}Batch", records=(list[Rec], Field(..., min_length=1, max_length=100)))

        @app.post(f"/v1/{sc.key}/predict", tags=[sc.key], summary=f"Score {sc.title} records")
        def predict(body: Batch, request: Request, p: Principal = Depends(require("predict"))):  # type: ignore
            bundle = request.app.state.models.get(sc.key)
            if bundle is None:
                raise HTTPException(503, f"no released model for {sc.key}")
            card = bundle["card"]
            if not card["release_gate"]["passed"]:
                raise HTTPException(503, "model failed its release gate and may not serve")
            led: Ledger = request.app.state.ledger
            rows = [r.model_dump() for r in body.records]
            frame = pd.DataFrame(rows)
            frame[sc.id_col] = frame["entity_id"]
            for col in (sc.unit_col, sc.date_col, sc.target):
                frame[col] = None
            scores = bundle["model"].predict_proba(frame[sc.columns])[:, 1]
            out = []
            for row, s in zip(rows, scores, strict=True):
                s = round(float(s), 4)
                if s < card["review_threshold"]:
                    decision, rid = "auto_clear", None
                elif card["risk_tier"] == "high":
                    decision = "pending_human_review"
                    rid = led.request_approval(sc.key, row["entity_id"], card["model_version"], s, p.actor, p.role)
                else:
                    decision, rid = "flag_for_inspection", None
                led.record(p.actor, p.role, "prediction.made", sc.key, row["entity_id"],
                           {"score": s, "decision": decision, "model_version": card["model_version"],
                            "approval_request": rid})
                metrics[f"predictions_{sc.key}"] += 1
                out.append({"entity_id": row["entity_id"], "score": s, "decision": decision,
                            "approval_request_id": rid})
            return {"model_version": card["model_version"], "risk_tier": card["risk_tier"],
                    "review_threshold": card["review_threshold"], "results": out}

        @app.get(f"/v1/{sc.key}/model-card", tags=[sc.key])
        def model_card(request: Request, _: Principal = Depends(require("read"))):
            bundle = request.app.state.models.get(sc.key)
            if bundle is None:
                raise HTTPException(404, "no model")
            return bundle["card"]

    for sc in SCENARIOS.values():
        add_scoring_routes(sc)

    # ------------------------------------------------------------------ human oversight
    @app.get("/v1/approvals", tags=["governance"])
    def list_approvals(request: Request, status: str | None = "pending", scenario: str | None = None,
                       _: Principal = Depends(require("read"))):
        return request.app.state.ledger.approvals(status=status or None, scenario=scenario)

    @app.post("/v1/approvals/{request_id}/decision", tags=["governance"])
    def decide(request_id: str, body: Decision, request: Request, p: Principal = Depends(require("approve"))):
        try:
            return request.app.state.ledger.decide(request_id, p.actor, body.decision, body.rationale, role=p.role)
        except KeyError:
            raise HTTPException(404, "unknown approval request") from None
        except GovernanceError as e:
            metrics["governance_violations"] += 1
            request.app.state.ledger.record(p.actor, p.role, "governance.violation", None, request_id,
                                            {"reason": str(e)})
            raise HTTPException(409, str(e)) from None

    # ------------------------------------------------------------------ resolution pathways & roadmap
    @app.get("/v1/issues", tags=["resolution"])
    def list_issues(request: Request, status: str | None = "active", scenario: str | None = None,
                    _: Principal = Depends(require("read"))):
        reg: resolution.Registry = request.app.state.registry
        return json.loads(json.dumps(reg.issues(status=status or None, scenario=scenario), default=str))

    @app.get("/v1/issues/{issue_id}", tags=["resolution"])
    def get_issue(issue_id: str, request: Request, _: Principal = Depends(require("read"))):
        reg: resolution.Registry = request.app.state.registry
        try:
            iss = reg.issue(issue_id)
        except KeyError:
            raise HTTPException(404, "unknown issue") from None
        iss["pathway_stages"] = resolution.pathway(iss["pathway"])["stages"]
        iss["roadmap"] = resolution.issue_roadmap(iss, resolution.datetime.now(resolution.UTC).date())
        return json.loads(json.dumps(iss, default=str))

    @app.post("/v1/issues/{issue_id}/decisions", tags=["resolution"])
    def decide_issue(issue_id: str, body: IssueDecision, request: Request, p: Principal = Depends(principal)):
        reg: resolution.Registry = request.app.state.registry
        try:
            iss = reg.decide(issue_id, p.actor, p.role, access.get(p.role, []), body.option, body.rationale)
        except KeyError:
            raise HTTPException(404, "unknown issue") from None
        except PermissionError as e:
            metrics["authz_denials"] += 1
            raise HTTPException(403, str(e)) from None
        except GovernanceError as e:
            metrics["governance_violations"] += 1
            request.app.state.ledger.record(p.actor, p.role, "governance.violation", None, issue_id, {"reason": str(e)})
            raise HTTPException(409, str(e)) from None
        return json.loads(json.dumps(iss, default=str))

    @app.get("/v1/roadmap", tags=["resolution"])
    def roadmap(request: Request, _: Principal = Depends(require("read"))):
        return json.loads(json.dumps(resolution.build_roadmap(request.app.state.registry), default=str))

    @app.get("/v1/roadmap/brief", tags=["resolution"], response_class=PlainTextResponse)
    def brief(request: Request, _: Principal = Depends(require("read"))):
        return resolution.executive_brief(resolution.build_roadmap(request.app.state.registry))

    # ------------------------------------------------------------------ audit & evidence
    @app.get("/v1/audit/verify", tags=["audit"])
    def verify(request: Request, _: Principal = Depends(require("audit"))):
        return request.app.state.ledger.verify()

    @app.get("/v1/audit/events", tags=["audit"])
    def events(request: Request, scenario: str | None = None, limit: int = Query(100, ge=1, le=1000),
               _: Principal = Depends(require("audit"))):
        return json.loads(request.app.state.ledger.events(scenario, min(limit, 1000)).to_json(orient="records"))

    @app.get("/v1/evidence/{scenario}", tags=["audit"])
    def evidence(scenario: str, request: Request, _: Principal = Depends(require("audit"))):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        q = data_dir / "lake" / "quality_results"
        quality = pd.read_parquet(q) if q.exists() else None
        return build_evidence_pack(scenario, request.app.state.ledger, model_dir, quality)

    # ------------------------------------------------------------------ UIs
    @app.get("/review", response_class=HTMLResponse, include_in_schema=False)
    def review_console():
        return (STATIC / "review.html").read_text()

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        path = reports_dir / "executive_dashboard.html"
        if not path.exists():
            raise HTTPException(404, "dashboard not built - run `aiqf build`")
        return FileResponse(path)

    return app

