"""Quality intelligence layer.

Each check is a SQL statement generated from the scenario contract and the policy file,
executed through a :class:`~aiqf.backend.Backend` (Trino in production, DuckDB in CI).
The SQL deliberately exercises the skills the platform is meant to evidence:
aggregations, CTEs, window functions, anti-joins and a *federated* join between the
PostgreSQL catalog and the object-storage catalog.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime

import pandas as pd

from aiqf.backend import Backend
from aiqf.scenarios import SCENARIOS, Scenario, policies


@dataclass
class CheckResult:
    run_id: str
    scenario: str
    dimension: str  # completeness | validity | uniqueness | consistency | anomaly | recurring_defect | model
    check_name: str
    rows_checked: int
    failed_rows: int
    threshold: float
    status: str  # pass | fail
    detail: str
    executed_at: datetime

    @property
    def rate(self) -> float:
        return self.failed_rows / self.rows_checked if self.rows_checked else 0.0


# --------------------------------------------------------------------------- SQL builders
def profile_sql(sc: Scenario) -> str:
    """Completeness, validity and uniqueness in a single scan (one row, many measures)."""
    t = f"pg.ops.{sc.table}"
    measures = ["COUNT(*) AS total_rows", f"COUNT(*) - COUNT(DISTINCT {sc.id_col}) AS dup_{sc.id_col}"]
    for f in sc.features:
        measures.append(f"COUNT(*) - COUNT({f.name}) AS null_{f.name}")
        measures.append(f"SUM(CASE WHEN {f.name} < {f.lo} OR {f.name} > {f.hi} THEN 1 ELSE 0 END) AS invalid_{f.name}")
    allowed = ", ".join(f"'{c}'" for c in sc.categories)
    measures.append(f"SUM(CASE WHEN {sc.category} NOT IN ({allowed}) THEN 1 ELSE 0 END) AS invalid_{sc.category}")
    return f"SELECT {', '.join(measures)} FROM {t}"


def orphan_units_sql(sc: Scenario) -> str:
    """Referential consistency: every record must belong to a governed master-data unit."""
    return f"""
SELECT COUNT(*) AS total_rows,
       SUM(CASE WHEN o.unit_id IS NULL THEN 1 ELSE 0 END) AS orphan_rows
FROM pg.ops.{sc.table} r
LEFT JOIN pg.ops.org_units o ON r.{sc.unit_col} = o.unit_id AND o.scenario = '{sc.key}'"""


def orphan_predictions_sql(sc: Scenario) -> str:
    """FEDERATED: predictions in object storage (lake) anti-joined to records in PostgreSQL (pg)."""
    return f"""
SELECT COUNT(*) AS total_rows,
       SUM(CASE WHEN r.{sc.id_col} IS NULL THEN 1 ELSE 0 END) AS orphan_rows
FROM lake.quality.model_predictions p
LEFT JOIN (SELECT DISTINCT {sc.id_col} FROM pg.ops.{sc.table}) r ON p.entity_id = r.{sc.id_col}
WHERE p.scenario = '{sc.key}'"""


def orphan_sample_sql(sc: Scenario, limit: int = 20) -> str:
    """FEDERATED: the orphaned prediction IDs themselves, as evidence for the resolution pathway."""
    return f"""
SELECT p.entity_id, p.prediction_id, p.model_version
FROM lake.quality.model_predictions p
WHERE p.scenario = '{sc.key}'
  AND NOT EXISTS (SELECT 1 FROM pg.ops.{sc.table} r WHERE r.{sc.id_col} = p.entity_id)
ORDER BY p.entity_id
LIMIT {limit}"""


def volume_anomaly_sql(sc: Scenario, z: float) -> str:
    """Daily ingestion volume vs. trailing 28-day mean/stddev (window functions)."""
    return f"""
WITH daily AS (
  SELECT {sc.date_col} AS day, COUNT(*) AS n
  FROM pg.ops.{sc.table}
  GROUP BY {sc.date_col}
), scored AS (
  SELECT day, n,
         AVG(n)         OVER (ORDER BY day ROWS BETWEEN 28 PRECEDING AND 1 PRECEDING) AS mu,
         STDDEV_SAMP(n) OVER (ORDER BY day ROWS BETWEEN 28 PRECEDING AND 1 PRECEDING) AS sd,
         COUNT(*)       OVER (ORDER BY day ROWS BETWEEN 28 PRECEDING AND 1 PRECEDING) AS history
  FROM daily
)
SELECT day, n, ROUND(mu, 2) AS expected, ROUND((n - mu) / sd, 2) AS z_score
FROM scored
WHERE history >= 14 AND sd > 0 AND ABS((n - mu) / sd) > {z}
ORDER BY day"""


def recurring_defects_sql(sc: Scenario) -> str:
    """Units whose rolling 4-week defect/incident rate is >= 2x the enterprise baseline."""
    return f"""
WITH weekly AS (
  SELECT {sc.unit_col} AS unit_id,
         date_trunc('week', {sc.date_col}) AS week,
         COUNT(*) AS n,
         SUM({sc.target}) AS events
  FROM pg.ops.{sc.table}
  GROUP BY 1, 2
), rolling AS (
  SELECT unit_id, week,
         SUM(events) OVER (PARTITION BY unit_id ORDER BY week ROWS BETWEEN 3 PRECEDING AND CURRENT ROW) AS events_4w,
         SUM(n)      OVER (PARTITION BY unit_id ORDER BY week ROWS BETWEEN 3 PRECEDING AND CURRENT ROW) AS n_4w,
         ROW_NUMBER() OVER (PARTITION BY unit_id ORDER BY week DESC) AS recency
  FROM weekly
), baseline AS (
  SELECT CAST(SUM({sc.target}) AS DOUBLE) / COUNT(*) AS rate FROM pg.ops.{sc.table}
)
SELECT r.unit_id, o.unit_name, o.region, o.accountable_owner, r.events_4w, r.n_4w,
       ROUND(CAST(r.events_4w AS DOUBLE) / r.n_4w, 3) AS rate_4w,
       ROUND(b.rate, 3) AS baseline_rate
FROM rolling r
CROSS JOIN baseline b
LEFT JOIN pg.ops.org_units o ON o.unit_id = r.unit_id AND o.scenario = '{sc.key}'
WHERE r.recency = 1 AND r.events_4w >= 3 AND CAST(r.events_4w AS DOUBLE) / r.n_4w >= 2 * b.rate
ORDER BY rate_4w DESC"""


def model_deterioration_sql(sc: Scenario, min_auc: float, max_psi: float) -> str:
    """Monitoring windows that breach the gate or lose > 0.05 AUC vs. the first window (LAG/FIRST_VALUE)."""
    return f"""
WITH w AS (
  SELECT window_start, model_version, auc, brier, psi_drift_feature, positive_rate, mean_score,
         FIRST_VALUE(auc) OVER (PARTITION BY model_version ORDER BY window_start) AS baseline_auc,
         LAG(auc)         OVER (PARTITION BY model_version ORDER BY window_start) AS prev_auc
  FROM lake.quality.model_evaluations
  WHERE scenario = '{sc.key}'
)
SELECT window_start, model_version, ROUND(auc, 3) AS auc, ROUND(baseline_auc, 3) AS baseline_auc,
       ROUND(psi_drift_feature, 3) AS psi, ROUND(brier, 3) AS brier,
       CASE WHEN auc < {min_auc} THEN 'auc_below_gate'
            WHEN baseline_auc - auc > 0.05 THEN 'auc_degraded'
            ELSE 'drift' END AS reason
FROM w
WHERE auc < {min_auc} OR baseline_auc - auc > 0.05 OR psi_drift_feature > {max_psi}
ORDER BY window_start"""


TEST_HEALTH_SQL = """
WITH recent AS (
  SELECT run_id, suite, test_name, status,
         DENSE_RANK() OVER (ORDER BY run_id DESC) AS run_rank
  FROM lake.quality.test_results
)
SELECT suite, test_name,
       COUNT(*) AS executions,
       SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failures,
       ROUND(CAST(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS DOUBLE) / COUNT(*), 3) AS failure_rate
FROM recent
WHERE run_rank <= 30
GROUP BY suite, test_name
HAVING SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) > 0
ORDER BY failure_rate DESC"""


# --------------------------------------------------------------------------- runner
def run_checks(backend: Backend, run_id: str, scenarios: list[str] | None = None,
               include_predictions: bool = True) -> tuple[list[CheckResult], dict[str, dict[str, pd.DataFrame]]]:
    """Execute every check; returns pass/fail results plus the detail frames for reporting."""
    dq = policies()["data_quality"]
    gate = policies()["model_gate"]
    now = datetime.now(UTC).replace(tzinfo=None).replace(microsecond=0)
    results: list[CheckResult] = []
    details: dict[str, dict[str, pd.DataFrame]] = {}

    def add(sc, dim, name, checked, failed, thr, detail=""):
        rate = failed / checked if checked else 0.0
        results.append(CheckResult(run_id, sc.key, dim, name, int(checked), int(failed), thr,
                                   "pass" if rate <= thr else "fail", detail, now))

    for key in scenarios or list(SCENARIOS):
        sc = SCENARIOS[key]
        prof = backend.query(profile_sql(sc)).iloc[0]
        total = int(prof["total_rows"])
        add(sc, "uniqueness", f"unique_{sc.id_col}", total, prof[f"dup_{sc.id_col}"], dq["max_duplicate_rate"])
        for f in sc.features:
            add(sc, "completeness", f"not_null_{f.name}", total, prof[f"null_{f.name}"], dq["max_null_rate"])
            add(sc, "validity", f"range_{f.name}[{f.lo},{f.hi}]", total, prof[f"invalid_{f.name}"] or 0,
                dq["max_invalid_rate"])
        add(sc, "validity", f"domain_{sc.category}", total, prof[f"invalid_{sc.category}"] or 0, dq["max_invalid_rate"])

        o = backend.query(orphan_units_sql(sc)).iloc[0]
        add(sc, "consistency", "unit_in_master_data", o["total_rows"], o["orphan_rows"] or 0, dq["max_orphan_rate"])

        d: dict[str, pd.DataFrame] = {}
        d["volume_anomalies"] = backend.query(volume_anomaly_sql(sc, dq["anomaly_z"]))
        add(sc, "anomaly", "daily_volume_zscore", 1, int(len(d["volume_anomalies"]) > 0), 0.0,
            f"{len(d['volume_anomalies'])} anomalous day(s)")
        d["recurring_defects"] = backend.query(recurring_defects_sql(sc))
        add(sc, "recurring_defect", f"{sc.unit_col}_rolling_rate_2x_baseline", 1,
            int(len(d["recurring_defects"]) > 0), 0.0,
            ", ".join(d["recurring_defects"]["unit_id"].astype(str)) or "none")

        if include_predictions:
            p = backend.query(orphan_predictions_sql(sc)).iloc[0]
            add(sc, "consistency", "prediction_entity_exists [federated pg x lake]", p["total_rows"],
                p["orphan_rows"] or 0, dq["max_orphan_rate"])
            d["orphan_predictions"] = backend.query(orphan_sample_sql(sc)) if (p["orphan_rows"] or 0) else pd.DataFrame()
            d["model_alerts"] = backend.query(model_deterioration_sql(sc, gate["min_auc"], gate["max_feature_psi"]))
            add(sc, "model", "monitoring_windows_within_gate", 1, int(len(d["model_alerts"]) > 0), 0.0,
                f"{len(d['model_alerts'])} window(s) breached")
        details[key] = d
    return results, details


def results_frame(results: list[CheckResult]) -> pd.DataFrame:
    df = pd.DataFrame([asdict(r) | {"failure_rate": r.rate} for r in results])
    return df
