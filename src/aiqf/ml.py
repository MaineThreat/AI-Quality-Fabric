"""Model training, release gate, scoring and monitoring.

Models are intentionally simple and explainable (scaled logistic regression) - in a
regulated setting a reviewer must be able to read the coefficients. The interesting
engineering is around the model: validated inputs, a policy-driven release gate,
a model card with data lineage, and weekly monitoring windows written to the lake.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from aiqf import fairness
from aiqf.scenarios import Scenario, policies, scenario_policy


# --------------------------------------------------------------------------- data contract
def validate_for_training(df: pd.DataFrame, sc: Scenario) -> tuple[pd.DataFrame, dict]:
    """Only validated data reaches the model: dedupe keys and drop out-of-contract rows."""
    before = len(df)
    df = df.drop_duplicates(subset=[sc.id_col])
    dups = before - len(df)
    mask = pd.Series(True, index=df.index)
    for f in sc.features:
        col = df[f.name]
        mask &= col.isna() | col.between(f.lo, f.hi)  # nulls are imputed; invalid values are not
    mask &= df[sc.category].isin(sc.categories)
    invalid = int((~mask).sum())
    return df[mask].copy(), {"input_rows": before, "duplicates_removed": dups, "invalid_removed": invalid}


def psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
    """Population Stability Index on quantile bins of the expected distribution."""
    expected = expected[~np.isnan(expected)]
    actual = actual[~np.isnan(actual)]
    if len(expected) == 0 or len(actual) == 0:
        return 0.0
    edges = np.unique(np.quantile(expected, np.linspace(0, 1, bins + 1)))
    if len(edges) < 3:
        return 0.0
    edges[0], edges[-1] = -np.inf, np.inf
    e = np.histogram(expected, edges)[0] / len(expected)
    a = np.histogram(actual, edges)[0] / len(actual)
    e, a = np.clip(e, 1e-4, None), np.clip(a, 1e-4, None)
    return float(np.sum((a - e) * np.log(a / e)))


def auc_standard_error(auc: float, n_pos: int, n_neg: int) -> float:
    """Hanley & McNeil (1982) standard error of the AUC. Weekly windows are small, so a point estimate
    below a threshold is not by itself evidence of degradation; the monitoring rules use this interval."""
    if n_pos < 1 or n_neg < 1 or np.isnan(auc):
        return float("nan")
    q1, q2 = auc / (2 - auc), 2 * auc**2 / (1 + auc)
    var = (auc * (1 - auc) + (n_pos - 1) * (q1 - auc**2) + (n_neg - 1) * (q2 - auc**2)) / (n_pos * n_neg)
    return float(np.sqrt(max(var, 0.0)))


def build_pipeline(sc: Scenario) -> Pipeline:
    pre = ColumnTransformer([
        ("num", Pipeline([("impute", SimpleImputer(strategy="median")), ("scale", StandardScaler())]),
         sc.feature_names),
        ("cat", OneHotEncoder(handle_unknown="ignore"), [sc.category]),
    ])
    return Pipeline([("pre", pre), ("clf", LogisticRegression(max_iter=1000, class_weight="balanced"))])


@dataclass
class GateResult:
    passed: bool
    checks: dict[str, dict]


def evaluate_gate(metrics: dict, psis: dict[str, float], n_eval: int) -> GateResult:
    g = policies()["model_gate"]
    checks = {
        "auc": {"value": metrics["auc"], "rule": f">= {g['min_auc']}", "passed": metrics["auc"] >= g["min_auc"]},
        "brier": {"value": metrics["brier"], "rule": f"<= {g['max_brier']}",
                  "passed": metrics["brier"] <= g["max_brier"]},
        "max_feature_psi": {"value": max(psis.values()), "rule": f"<= {g['max_feature_psi']}",
                            "passed": max(psis.values()) <= g["max_feature_psi"]},
        "eval_rows": {"value": n_eval, "rule": f">= {g['min_eval_rows']}", "passed": n_eval >= g["min_eval_rows"]},
    }
    return GateResult(all(c["passed"] for c in checks.values()), checks)


def _metrics(y: np.ndarray, p: np.ndarray, threshold: float) -> dict:
    pred = (p >= threshold).astype(int)
    return {
        "auc": round(float(roc_auc_score(y, p)), 4) if len(np.unique(y)) > 1 else float("nan"),
        "brier": round(float(brier_score_loss(y, p)), 4),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "positive_rate": round(float(y.mean()), 4),
    }


def train(df: pd.DataFrame, sc: Scenario, out_dir: Path, attributes: pd.DataFrame | None = None) -> dict:
    """Time-based split: first 60% of days train, next 20% holdout (gate), last 20% is 'production'."""
    clean, lineage = validate_for_training(df, sc)
    days = pd.to_datetime(clean[sc.date_col])
    t_train = days.quantile(0.6)
    t_hold = days.quantile(0.8)
    tr = clean[days <= t_train]
    ho = clean[(days > t_train) & (days <= t_hold)]

    model = build_pipeline(sc).fit(tr[sc.columns], tr[sc.target])
    # class_weight=balanced shifts probabilities; calibrate threshold-free metrics on raw output
    p_ho = model.predict_proba(ho[sc.columns])[:, 1]
    thr = scenario_policy(sc.key)["review_threshold"]
    metrics = _metrics(ho[sc.target].to_numpy(), p_ho, thr)
    # Brier on balanced-weight probabilities is pessimistic; report it against prevalence-corrected scores.
    metrics["brier"] = round(float(brier_score_loss(ho[sc.target], _prevalence_correct(p_ho, tr[sc.target].mean()))), 4)
    psis = {f: round(psi(tr[f].to_numpy(float), ho[f].to_numpy(float)), 4) for f in sc.feature_names}
    gate = evaluate_gate(metrics, psis, len(ho))
    fairness_holdout = None
    if attributes is not None and sc.eval_attributes:
        # Attributes are joined for evaluation only; the model never sees them.
        ho_attr = ho.merge(attributes, on=sc.id_col, how="left", validate="many_to_one")
        fm = fairness.evaluate(ho_attr, sc, p_ho, thr, "holdout")
        gate.checks["fairness"] = fairness.gate(fm)
        gate.passed = gate.passed and gate.checks["fairness"]["passed"]
        fairness_holdout = json.loads(fm.to_json(orient="records"))

    data_hash = hashlib.sha256(pd.util.hash_pandas_object(tr[sc.columns], index=False).values.tobytes()).hexdigest()
    version = f"{sc.key}-v{datetime.now(UTC).replace(tzinfo=None):%Y%m%d}-{data_hash[:8]}"
    coefs = model.named_steps["clf"].coef_[0]
    names = model.named_steps["pre"].get_feature_names_out()
    card = {
        "model_version": version,
        "scenario": sc.key,
        "title": sc.title,
        "intended_use": sc.use_case,
        "out_of_scope": "Fully automated adverse decisions; use outside the stated population or time period.",
        "algorithm": "LogisticRegression(class_weight=balanced) with median imputation + scaling",
        "risk_tier": scenario_policy(sc.key)["risk_tier"],
        "review_threshold": thr,
        "trained_at": datetime.now(UTC).replace(tzinfo=None).replace(microsecond=0).isoformat() + "Z",
        "training_window": [str(days.min().date()), str(t_train.date())],
        "holdout_window": [str((t_train + timedelta(days=1)).date()), str(t_hold.date())],
        "train_rows": len(tr),
        "holdout_rows": len(ho),
        "train_prevalence": round(float(tr[sc.target].mean()), 4),
        "lineage": {"source": f"pg.ops.{sc.table}", "training_data_sha256": data_hash, **lineage},
        "holdout_metrics": metrics,
        "feature_psi_train_vs_holdout": psis,
        "explainability": {"top_coefficients": dict(sorted(
            ((n, round(float(c), 4)) for n, c in zip(names, coefs, strict=True)),
            key=lambda kv: -abs(kv[1]))[:8])},
        "release_gate": asdict(gate),
        "fairness_holdout": fairness_holdout,
        "regulatory_refs": scenario_policy(sc.key)["regulatory_refs"],
    }
    target = out_dir / sc.key
    target.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "card": card}, target / "model.joblib")
    (target / "model_card.json").write_text(json.dumps(card, indent=2, default=_json_default))
    return card


def _json_default(o):
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    raise TypeError(type(o))


def _prevalence_correct(p: np.ndarray, prevalence: float) -> np.ndarray:
    """Undo the 50/50 reweighting of class_weight='balanced' so scores read as probabilities."""
    odds = p / np.clip(1 - p, 1e-9, None) * (prevalence / (1 - prevalence))
    return odds / (1 + odds)


def load(model_dir: Path, scenario: str) -> dict | None:
    path = model_dir / scenario / "model.joblib"
    return joblib.load(path) if path.exists() else None


def score_and_monitor(df: pd.DataFrame, sc: Scenario, bundle: dict, seed: int = 3,
                      attributes: pd.DataFrame | None = None) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Batch-score every validated record (predictions) and compute weekly monitoring windows."""
    model, card = bundle["model"], bundle["card"]
    clean, _ = validate_for_training(df, sc)
    rng = np.random.default_rng(seed)
    p = model.predict_proba(clean[sc.columns])[:, 1]
    thr = card["review_threshold"]
    high = card["risk_tier"] == "high"
    decision = np.where(p >= thr, "human_review" if high else "flag_for_inspection", "auto_clear")
    preds = pd.DataFrame({
        "prediction_id": [f"{sc.key[:2]}-p-{i:07d}" for i in range(len(clean))],
        "scenario": sc.key,
        "entity_id": clean[sc.id_col].to_numpy(),
        "model_version": card["model_version"],
        "predicted_at": pd.to_datetime(clean[sc.date_col]).to_numpy(),
        "score": p.round(4),
        "decision": decision,
        "latency_ms": rng.gamma(2.0, 9.0, len(clean)).round(1),
    })
    if sc.key == "finance":  # records purged upstream after scoring -> orphaned predictions
        orphan = preds.tail(3).copy()
        orphan["prediction_id"] = orphan["prediction_id"] + "-x"
        orphan["entity_id"] = ["FI-PURGED-1", "FI-PURGED-2", "FI-PURGED-3"]
        preds = pd.concat([preds, orphan], ignore_index=True)

    # weekly monitoring windows from the end of the training window onwards
    train_end = pd.Timestamp(card["training_window"][1])
    days = pd.to_datetime(clean[sc.date_col])
    ref = clean.loc[days <= train_end, sc.drift_feature].to_numpy(float)
    rows = []
    week = days.dt.to_period("W").dt.start_time
    for w, idx in clean[days > train_end].groupby(week[days > train_end]).groups.items():
        y = clean.loc[idx, sc.target].to_numpy()
        pw = p[clean.index.get_indexer(idx)]
        if len(y) < 80 or len(np.unique(y)) < 2:
            continue
        m = _metrics(y, pw, thr)
        n_events = int(y.sum())
        rows.append({
            "scenario": sc.key, "model_version": card["model_version"], "window_start": w.date(),
            "rows": len(y), "n_events": n_events, "auc": m["auc"],
            "baseline_auc": card["holdout_metrics"]["auc"],  # holdout: far larger sample than one weekly window
            "auc_se": round(auc_standard_error(m["auc"], n_events, len(y) - n_events), 4),
            "brier": round(float(brier_score_loss(
                y, _prevalence_correct(pw, card["train_prevalence"]))), 4),
            "precision": m["precision"], "recall": m["recall"], "positive_rate": m["positive_rate"],
            "mean_score": round(float(pw.mean()), 4),
            "psi_drift_feature": round(psi(ref, clean.loc[idx, sc.drift_feature].to_numpy(float)), 4),
            "drift_feature": sc.drift_feature,
        })
    # Production-window fairness (after the holdout used by the release gate).
    fair = pd.DataFrame()
    if attributes is not None and sc.eval_attributes:
        prod_mask = (days > pd.Timestamp(card["holdout_window"][1])).to_numpy()
        prod = clean[prod_mask].merge(attributes, on=sc.id_col, how="left", validate="many_to_one")
        fair = fairness.evaluate(prod, sc, p[prod_mask], thr, "production")
        fair["model_version"] = card["model_version"]
    return preds, pd.DataFrame(rows), fair
