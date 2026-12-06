"""Executive performance & risk reporting.

KPIs are computed with SQL against the same catalogs Superset would use (so the numbers
in the static dashboard and in a BI tool reconcile), then rendered into a self-contained
HTML page (no external assets - it can be attached to a board pack or opened offline).
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from aiqf.backend import Backend
from aiqf.governance.ledger import Ledger
from aiqf.quality import TEST_HEALTH_SQL
from aiqf.scenarios import SCENARIOS


def outcome_sql(key: str, since: str) -> str:
    """FEDERATED business outcome: model decisions (lake) joined to ground truth (pg), production window only
    (strictly after the last holdout day, matching ml.score_and_monitor)."""
    sc = SCENARIOS[key]
    return f"""
SELECT '{key}' AS scenario,
       COUNT(*) AS scored,
       SUM(CASE WHEN p.decision <> 'auto_clear' THEN 1 ELSE 0 END) AS routed,
       SUM(r.{sc.target}) AS events,
       SUM(CASE WHEN p.decision <> 'auto_clear' AND r.{sc.target} = 1 THEN 1 ELSE 0 END) AS events_caught,
       ROUND(AVG(p.latency_ms), 1) AS avg_latency_ms
FROM lake.quality.model_predictions p
JOIN (SELECT DISTINCT {sc.id_col}, {sc.target}, {sc.date_col} FROM pg.ops.{sc.table}) r
  ON p.entity_id = r.{sc.id_col}
WHERE p.scenario = '{key}' AND r.{sc.date_col} > DATE '{since}'"""


DQ_SUMMARY_SQL = """
SELECT scenario, dimension, COUNT(*) AS checks,
       SUM(CASE WHEN status = 'pass' THEN 1 ELSE 0 END) AS passed,
       SUM(CASE WHEN status = 'investigate' THEN 1 ELSE 0 END) AS investigate
FROM lake.quality.quality_results
WHERE run_id = (SELECT MAX(run_id) FROM lake.quality.quality_results)
GROUP BY scenario, dimension
ORDER BY scenario, dimension"""

EVAL_SQL = """
SELECT scenario, CAST(window_start AS VARCHAR) AS window_start, rows, auc, auc_se, baseline_auc, brier,
       psi_drift_feature, drift_feature
FROM lake.quality.model_evaluations
ORDER BY scenario, window_start"""

FAIRNESS_SQL = """
SELECT scenario, attribute, group_value, reference_group, n, selection_ratio, tpr_gap, fpr_gap, fpr_gap_lo, fpr_gap_hi,
       status, reasons
FROM lake.quality.fairness_metrics
WHERE eval_window = 'production' AND status <> 'reference'
ORDER BY scenario, attribute, group_value"""

CI_TREND_SQL = """
SELECT run_id, MIN(executed_at) AS executed_at, COUNT(*) AS tests,
       SUM(CASE WHEN status = 'passed' THEN 1 ELSE 0 END) AS passed
FROM lake.quality.test_results
GROUP BY run_id
ORDER BY run_id"""


def _records(df: pd.DataFrame) -> list[dict]:
    return json.loads(df.to_json(orient="records", date_format="iso"))


def compute_kpis(backend: Backend, ledger: Ledger, cards: dict[str, dict], details: dict,
                 roadmap: dict | None = None) -> dict:
    scen = {}
    for key, sc in SCENARIOS.items():
        card = cards[key]
        since = card["holdout_window"][1]
        out = backend.query(outcome_sql(key, since)).iloc[0]
        approvals = ledger.approvals(scenario=key)
        decided = [a for a in approvals if a["status"] != "pending"]
        d = details.get(key, {})
        scen[key] = {
            "title": sc.title,
            "use_case": sc.use_case,
            "unit_label": sc.unit_label,
            "risk_tier": card["risk_tier"],
            "model_version": card["model_version"],
            "gate_passed": card["release_gate"]["passed"],
            "holdout_auc": card["holdout_metrics"]["auc"],
            "production_since": since,
            "scored": int(out["scored"]),
            "routed": int(out["routed"]),
            "events": int(out["events"]),
            "events_caught": int(out["events_caught"]),
            "avg_latency_ms": float(out["avg_latency_ms"]),
            "pending_reviews": sum(a["status"] == "pending" for a in approvals),
            "decided_reviews": len(decided),
            "overrides": sum(a["status"] == "rejected" for a in decided),
            "recurring": _records(d.get("recurring_defects", pd.DataFrame())),
            "volume_anomalies": _records(d.get("volume_anomalies", pd.DataFrame())),
            "performance_alerts": _records(d.get("performance_alerts", pd.DataFrame())),
            "shift_alerts": _records(d.get("distribution_shift", pd.DataFrame())),
        }
    return {
        "generated_at": datetime.now(UTC).replace(tzinfo=None).replace(microsecond=0).isoformat() + "Z",
        "backend": backend.name,
        "scenarios": scen,
        "dq": _records(backend.query(DQ_SUMMARY_SQL)),
        "evals": _records(backend.query(EVAL_SQL)),
        "ci": _records(backend.query(CI_TREND_SQL)),
        "flaky": _records(backend.query(TEST_HEALTH_SQL)),
        "fairness": _records(backend.query(FAIRNESS_SQL)),
        "audit": ledger.verify(),
        "resolution": json.loads(json.dumps(roadmap, default=str)) if roadmap else None,
    }


# --------------------------------------------------------------------------- HTML
def write_dashboard(kpis: dict, path: Path) -> Path:
    template = (Path(__file__).parent / "api" / "static" / "dashboard.html").read_text()
    payload = json.dumps(kpis, default=str).replace("</", "<\\/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(template.replace("/*__KPIS__*/null", payload))
    (path.parent / "executive_kpis.json").write_text(json.dumps(kpis, default=str))  # served to authenticated callers
    return path


def esc(s) -> str:
    return html.escape(str(s))
