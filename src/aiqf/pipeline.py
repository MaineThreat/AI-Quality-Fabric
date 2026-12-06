"""End-to-end pipeline. Each step is a plain function so Airflow (airflow/dags) and the
CLI call exactly the same code."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from aiqf import datagen, ml, quality, reporting, resolution
from aiqf.backend import Backend, LocalBackend
from aiqf.governance.evidence import write_evidence
from aiqf.governance.ledger import Ledger
from aiqf.scenarios import SCENARIOS

REVIEWERS = {"healthcare": ["dr.ortiz", "rn.chen"], "finance": ["analyst.okafor", "analyst.silva"],
             "manufacturing": ["sqe.patel", "sqe.novak"]}


def step_generate(data_dir: Path, n: int = 3000) -> dict[str, pd.DataFrame]:
    return datagen.generate_all(data_dir, n=n)


def step_train(frames: dict[str, pd.DataFrame], model_dir: Path, ledger: Ledger, data_dir: Path) -> dict[str, dict]:
    cards = {}
    for key, df in frames.items():
        card = ml.train(df, SCENARIOS[key], model_dir, datagen.load_attributes(data_dir, SCENARIOS[key]))
        gate = card["release_gate"]
        ledger.record("ci-pipeline", "service", "model.released" if gate["passed"] else "model.blocked", key,
                      card["model_version"], {"gate": gate, "metrics": card["holdout_metrics"],
                                              "training_data_sha256": card["lineage"]["training_data_sha256"]})
        cards[key] = card
    return cards


def certification_signer():
    """Build-time certification key (separate from the runtime receipt key). Created on first use for local dev."""
    import os

    from aiqf.control.signing import Signer
    from aiqf.scenarios import ROOT

    path = os.getenv("AIQF_CERT_SIGNING_KEY", str(ROOT / "secrets" / "signing" / "certification_ed25519.pem"))
    return Signer.load(path, create=True)


def step_certify(cards: dict[str, dict], model_dir: Path, ledger: Ledger) -> dict[str, dict | None]:
    """Issue a signed certificate for every model that passed its release gate; failed models get none."""
    from aiqf.control import certification

    signer = certification_signer()
    out = {}
    for key, card in cards.items():
        doc = certification.issue(model_dir, key, card, signer)
        out[key] = doc
        ledger.record("certification-authority", "service", "model.certified" if doc else "model.not_certified", key,
                      card["model_version"], {"certificate_id": doc["certificate"]["certificate_id"]} if doc else
                      {"reason": "release gate failed"})
    return out


def step_score(frames: dict[str, pd.DataFrame], model_dir: Path, data_dir: Path) -> None:
    preds, evals, fair = [], [], []
    for key, df in frames.items():
        bundle = ml.load(model_dir, key)
        attrs = datagen.load_attributes(data_dir, SCENARIOS[key])
        p, e, f = ml.score_and_monitor(df, SCENARIOS[key], bundle, attributes=attrs)
        preds.append(p)
        evals.append(e)
        holdout = pd.DataFrame(bundle["card"].get("fairness_holdout") or [])
        if len(holdout):
            holdout["model_version"] = bundle["card"]["model_version"]
        fair += [holdout, f]
    datagen.write_parquet(pd.concat(preds, ignore_index=True), data_dir / "lake" / "model_predictions")
    datagen.write_parquet(pd.concat(evals, ignore_index=True), data_dir / "lake" / "model_evaluations")
    datagen.write_parquet(pd.concat([f for f in fair if len(f)], ignore_index=True), data_dir / "lake" / "fairness_metrics")


def step_quality(backend: Backend, data_dir: Path | None, ledger: Ledger) -> tuple[pd.DataFrame, dict]:
    run_id = f"dq-{datetime.now(UTC).replace(tzinfo=None):%Y%m%dT%H%M%S}"
    results, details = quality.run_checks(backend, run_id)
    frame = quality.results_frame(results)
    if data_dir is not None:
        datagen.write_parquet(frame, data_dir / "lake" / "quality_results")
    for key in SCENARIOS:
        f = frame[frame.scenario == key]
        ledger.record("quality-engine", "service", "quality.run", key, run_id,
                      {"checks": len(f), "failed": int((f.status == "fail").sum()),
                       "failed_checks": f[f.status == "fail"]["check_name"].tolist()})
    return frame, details


def seed_oversight(data_dir: Path, ledger: Ledger, per_scenario: int = 12, seed: int = 5) -> None:
    """Route the latest high-risk predictions into the human review queue and simulate
    reviewer decisions for part of it, so the dashboard has an oversight history."""
    rng = np.random.default_rng(seed)
    preds = pd.read_parquet(data_dir / "lake" / "model_predictions")
    for key in SCENARIOS:
        # Only high-tier decisions are routed to a human approver (as in the API); limited-tier flags are not.
        routed = preds[(preds.scenario == key) & (preds.decision == "human_review")]
        p = routed.sort_values("predicted_at").tail(per_scenario)
        for i, row in enumerate(p.itertuples()):
            rid = ledger.request_approval(key, row.entity_id, row.model_version, float(row.score), "scoring-service",
                                          "service")
            if i < per_scenario * 2 // 3:
                decision = "approved" if rng.random() < 0.75 else "rejected"
                why = {"approved": "Reviewed source record; risk drivers confirmed, intervention warranted.",
                       "rejected": "Score driven by a known data artefact; no intervention needed."}[decision]
                ledger.decide(rid, REVIEWERS[key][i % 2], decision, why)


def seed_resolution(registry: resolution.Registry, dq: pd.DataFrame, details: dict, cards: dict) -> None:
    """Open issues for every finding, backdated 12 days, and replay a realistic decision history:
    some issues progressed along their pathway, one closed, one where the owner overrode the
    recommendation, and the rest still awaiting containment (so SLA breaches show up)."""
    now = datetime.now(UTC)
    findings = resolution.extract_findings(dq, details, cards)
    issues = {i["fingerprint"]: i for i in registry.intake(findings, at=now - timedelta(days=12))}
    full = ["read", "resolve", "signoff"]

    def step(fp: str, actor: str, role: str, option: str, why: str, days_ago: int) -> None:
        if fp in issues:
            registry.decide(issues[fp]["issue_id"], actor, role, full, option, why, at=now - timedelta(days=days_ago))

    def fp_of(scenario: str, ftype: str) -> str:
        return next((f.fingerprint for f in findings if f.scenario == scenario and f.finding_type == ftype), "")

    sup = fp_of("manufacturing", "recurring_defect")
    step(sup, "sqe.novak", "risk_owner", "full_containment", "Quarantined 14 open lots; 100% inspection started.", 10)
    step(sup, "sqe.novak", "risk_owner", "confirmed", "Supplier 8D D4: worn fixture on line 3 confirmed by gauge R&R.", 3)
    step("healthcare:model_deterioration:healthcare-model", "model.owner.hc", "risk_owner", "route_all_to_review",
         "Auto-clear suspended; all discharges routed to clinician review.", 11)
    fac = fp_of("healthcare", "recurring_defect")
    step(fac, "quality.lead.fac7", "risk_owner", "tightened",
         "Full call-back not staffable this month; tightened threshold agreed with CNO.", 9)
    integ = fp_of("finance", "data_integrity")
    step(integ, "data.owner.fin", "risk_owner", "block", "Downstream fraud MI blocked for affected records.", 11)
    step(integ, "data.owner.fin", "risk_owner", "purged_legitimately", "Retention log confirms GDPR erasure on 3 IDs.", 8)
    ing = fp_of("finance", "ingestion_anomaly")
    step(ing, "platform.eng", "risk_owner", "replay", "Batch 120 replayed by scheduler.", 10)
    step(ing, "platform.eng", "risk_owner", "done", "Deduplicated; load key enforced.", 6)
    step(ing, "data.owner.fin", "risk_owner", "close", "Verified counts reconcile.", 5)


def export_audit(ledger: Ledger, data_dir: Path) -> None:
    ev = ledger.events(limit=100_000)
    ev["event_time"] = pd.to_datetime(ev["event_time"]).dt.tz_localize(None)
    datagen.write_parquet(ev, data_dir / "lake" / "audit_events")


def build_all(data_dir: Path, model_dir: Path, reports_dir: Path, ledger_path: Path, n: int = 3000) -> dict:
    """Full local demo: data -> models (gated) -> scoring -> quality -> oversight -> evidence -> dashboard."""
    for p in (data_dir, model_dir, reports_dir):
        p.mkdir(parents=True, exist_ok=True)
    if ledger_path.exists():
        ledger_path.unlink()
    ledger = Ledger(ledger_path)
    frames = step_generate(data_dir, n)
    cards = step_train(frames, model_dir, ledger, data_dir)
    step_certify(cards, model_dir, ledger)
    step_score(frames, model_dir, data_dir)
    backend = LocalBackend(data_dir)
    dq, details = step_quality(backend, data_dir, ledger)
    seed_oversight(data_dir, ledger)
    registry = resolution.Registry(ledger)
    seed_resolution(registry, dq, details, cards)
    roadmap = resolution.build_roadmap(registry)
    datagen.write_parquet(resolution.roadmap_frame(roadmap), data_dir / "lake" / "resolution_roadmap")
    resolution.write_outputs(roadmap, reports_dir)
    export_audit(ledger, data_dir)
    backend.refresh()
    write_evidence(reports_dir / "evidence", ledger, model_dir, dq)
    kpis = reporting.compute_kpis(backend, ledger, cards, details, roadmap)
    (reports_dir / "kpis.json").write_text(json.dumps(kpis, indent=2, default=str))
    reporting.write_dashboard(kpis, reports_dir / "executive_dashboard.html")
    summary_audit = ledger.verify()
    ledger.close()  # single self-contained file (WAL folded in) for the image, CI artifacts and evidence
    return {"gates": {k: c["release_gate"]["passed"] for k, c in cards.items()},
            "dq_failed": int((dq.status == "fail").sum()), "dq_checks": len(dq),
            "resolution": roadmap["summary"], "audit": summary_audit}
