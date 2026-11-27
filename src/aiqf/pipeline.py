"""End-to-end pipeline. Each step is a plain function so Airflow (airflow/dags) and the
CLI call exactly the same code."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd

from aiqf import datagen, ml, quality, reporting
from aiqf.backend import Backend, LocalBackend
from aiqf.governance.evidence import write_evidence
from aiqf.governance.ledger import Ledger
from aiqf.scenarios import SCENARIOS

REVIEWERS = {"healthcare": ["dr.ortiz", "rn.chen"], "finance": ["analyst.okafor", "analyst.silva"],
             "manufacturing": ["sqe.patel", "sqe.novak"]}


def step_generate(data_dir: Path, n: int = 3000) -> dict[str, pd.DataFrame]:
    return datagen.generate_all(data_dir, n=n)


def step_train(frames: dict[str, pd.DataFrame], model_dir: Path, ledger: Ledger) -> dict[str, dict]:
    cards = {}
    for key, df in frames.items():
        card = ml.train(df, SCENARIOS[key], model_dir)
        gate = card["release_gate"]
        ledger.record("ci-pipeline", "service", "model.released" if gate["passed"] else "model.blocked", key,
                      card["model_version"], {"gate": gate, "metrics": card["holdout_metrics"],
                                              "training_data_sha256": card["lineage"]["training_data_sha256"]})
        cards[key] = card
    return cards


def step_score(frames: dict[str, pd.DataFrame], model_dir: Path, data_dir: Path) -> None:
    preds, evals = [], []
    for key, df in frames.items():
        p, e = ml.score_and_monitor(df, SCENARIOS[key], ml.load(model_dir, key))
        preds.append(p)
        evals.append(e)
    datagen.write_parquet(pd.concat(preds, ignore_index=True), data_dir / "lake" / "model_predictions")
    datagen.write_parquet(pd.concat(evals, ignore_index=True), data_dir / "lake" / "model_evaluations")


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
        p = preds[(preds.scenario == key) & (preds.decision != "auto_clear")].sort_values("predicted_at").tail(per_scenario)
        for i, row in enumerate(p.itertuples()):
            rid = ledger.request_approval(key, row.entity_id, row.model_version, float(row.score), "scoring-service")
            if i < per_scenario * 2 // 3:
                decision = "approved" if rng.random() < 0.75 else "rejected"
                why = {"approved": "Reviewed source record; risk drivers confirmed, intervention warranted.",
                       "rejected": "Score driven by a known data artefact; no intervention needed."}[decision]
                ledger.decide(rid, REVIEWERS[key][i % 2], decision, why)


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
    cards = step_train(frames, model_dir, ledger)
    step_score(frames, model_dir, data_dir)
    backend = LocalBackend(data_dir)
    dq, details = step_quality(backend, data_dir, ledger)
    seed_oversight(data_dir, ledger)
    export_audit(ledger, data_dir)
    backend.refresh()
    write_evidence(reports_dir / "evidence", ledger, model_dir, dq)
    kpis = reporting.compute_kpis(backend, ledger, cards, details)
    (reports_dir / "kpis.json").write_text(json.dumps(kpis, indent=2, default=str))
    reporting.write_dashboard(kpis, reports_dir / "executive_dashboard.html")
    return {"gates": {k: c["release_gate"]["passed"] for k, c in cards.items()},
            "dq_failed": int((dq.status == "fail").sum()), "dq_checks": len(dq), "audit": ledger.verify()}
