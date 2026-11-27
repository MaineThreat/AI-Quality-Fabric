"""Group fairness evaluation for the scenario models.

What is measured (per evaluation attribute, each group vs. the largest group as reference):
  * selection rate   - share of cases routed to review / flagged          -> ratio (disparate impact, 4/5ths rule)
  * true positive rate  (TPR) - adverse events the model catches          -> gap (equal opportunity)
  * false positive rate (FPR) - non-events the model flags                -> gap (part of equalised odds)

How a verdict is reached - conservatively, so noise is not reported as bias:
  * groups below a minimum size are reported as ``insufficient_data``, never silently passed or failed;
  * TPR needs a minimum number of events and FPR a minimum number of non-events in both groups;
  * a metric FAILS only if the point estimate breaches the tolerance AND the bootstrap confidence
    interval of the gap excludes zero (ratio: excludes 1);
  * intervals are Bonferroni-corrected over all comparisons in an evaluation - with ~15 comparisons
    per scenario, uncorrected 95% intervals would flag chance differences as bias.

Scope and limits (also in docs/governance/fairness-evaluation.md):
  * the attributes are SYNTHETIC and neutrally labelled; this demonstrates the method, not the fairness
    of any real system;
  * the metrics cannot all be satisfied at once when base rates differ - which ones matter is a policy
    decision per use case, recorded in config/policies.toml;
  * attributes are evaluation-only: they are never model inputs and the API contract rejects them.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from aiqf.scenarios import Scenario, policies


@dataclass
class GroupStats:
    n: int
    events: int
    selection_rate: float
    tpr: float
    fpr: float


def _stats(y: np.ndarray, flag: np.ndarray) -> GroupStats:
    pos, neg = y == 1, y == 0
    return GroupStats(
        n=len(y),
        events=int(pos.sum()),
        selection_rate=float(flag.mean()) if len(y) else float("nan"),
        tpr=float(flag[pos].mean()) if pos.any() else float("nan"),
        fpr=float(flag[neg].mean()) if neg.any() else float("nan"),
    )


def _boot(y_g, f_g, y_r, f_r, metric: str, reps: int, rng: np.random.Generator) -> np.ndarray:
    """Vectorised bootstrap distribution of (group - reference) for tpr/fpr, or group/reference for selection."""
    ig = rng.integers(0, len(y_g), (reps, len(y_g)))
    ir = rng.integers(0, len(y_r), (reps, len(y_r)))
    yg, fg, yr, fr = y_g[ig], f_g[ig], y_r[ir], f_r[ir]
    with np.errstate(divide="ignore", invalid="ignore"):
        if metric == "selection_ratio":
            vals = fg.mean(1) / fr.mean(1)
        elif metric == "tpr":
            vals = (fg * yg).sum(1) / yg.sum(1) - (fr * yr).sum(1) / yr.sum(1)
        else:  # fpr
            vals = (fg * (1 - yg)).sum(1) / (1 - yg).sum(1) - (fr * (1 - yr)).sum(1) / (1 - yr).sum(1)
    return vals[np.isfinite(vals)]


def evaluate(df: pd.DataFrame, sc: Scenario, scores: np.ndarray, threshold: float, window: str,
             seed: int = 17) -> pd.DataFrame:
    """Per-group metrics and verdicts. ``df`` must contain the target and the evaluation attributes.

    Confidence intervals are Bonferroni-corrected across every comparison made in this evaluation
    (attributes x groups x metrics), so the family-wise false-alarm rate stays at ``familywise_alpha``."""
    cfg = policies()["fairness"]
    rng = np.random.default_rng(seed)
    y = df[sc.target].to_numpy().astype(int)
    flag = (scores >= threshold).astype(int)
    tol = {
        "selection_ratio": (lambda v: v < cfg["min_selection_ratio"] or v > 1 / cfg["min_selection_ratio"],
                            lambda lo, hi: hi < 1 or lo > 1),
        "tpr": (lambda v: abs(v) > cfg["max_tpr_gap"], lambda lo, hi: hi < 0 or lo > 0),
        "fpr": (lambda v: abs(v) > cfg["max_fpr_gap"], lambda lo, hi: hi < 0 or lo > 0),
    }

    # Pass 1: plan the comparisons (needed for the multiple-comparison correction).
    plan, rows = [], []
    for attr in sc.eval_attributes:
        present = df[attr].notna().to_numpy()
        if not present.all():  # records without an attribute row are excluded - never a pseudo-group "nan"
            rows.append({"scenario": sc.key, "eval_window": window, "attribute": attr, "group_value": "(missing)",
                         "reference_group": "", "n": int((~present).sum()), "events": int(y[~present].sum()),
                         "selection_rate": np.nan, "tpr": np.nan, "fpr": np.nan, "status": "excluded_missing",
                         "reasons": ["attribute missing: excluded from the comparison"]})
        groups = np.where(present, df[attr].astype(str).to_numpy(), "")
        ref = pd.Series(groups[present]).value_counts().idxmax()
        rmask = groups == ref
        r = _stats(y[rmask], flag[rmask])
        for g in sorted(set(groups[present])):
            m = groups == g
            s = _stats(y[m], flag[m])
            row = {"scenario": sc.key, "eval_window": window, "attribute": attr, "group_value": g,
                   "reference_group": ref, "n": s.n, "events": s.events, "selection_rate": round(s.selection_rate, 4),
                   "tpr": round(s.tpr, 4), "fpr": round(s.fpr, 4), "status": "pass", "reasons": []}
            rows.append(row)
            if g == ref:
                row["status"] = "reference"
                continue
            if s.n < cfg["min_group_size"]:
                row["status"] = "insufficient_data"
                row["reasons"].append(f"n={s.n} < {cfg['min_group_size']}")
                continue
            plan.append((row, m, rmask, "selection_ratio",
                         s.selection_rate / r.selection_rate if r.selection_rate else np.nan))
            if min(s.events, r.events) >= cfg["min_group_events"]:
                plan.append((row, m, rmask, "tpr", s.tpr - r.tpr))
            else:
                row["reasons"].append(f"TPR not assessed: fewer than {cfg['min_group_events']} events")
            if min(s.n - s.events, r.n - r.events) >= cfg["min_group_negatives"]:
                plan.append((row, m, rmask, "fpr", s.fpr - r.fpr))
            else:
                row["reasons"].append(f"FPR not assessed: fewer than {cfg['min_group_negatives']} non-events")

    # Pass 2: corrected bootstrap intervals and verdicts.
    alpha = cfg["familywise_alpha"] / max(len(plan), 1)
    level = 100 * (1 - alpha)
    for row, m, rmask, metric, value in plan:
        dist = _boot(y[m], flag[m], y[rmask], flag[rmask], metric, cfg["bootstrap_reps"], rng)
        lo, hi = ((float(np.quantile(dist, alpha / 2)), float(np.quantile(dist, 1 - alpha / 2)))
                  if len(dist) >= cfg["bootstrap_reps"] // 2 else (float("nan"), float("nan")))
        key = "selection_ratio" if metric == "selection_ratio" else f"{metric}_gap"
        row |= {key: round(float(value), 4), f"{key}_lo": round(lo, 4), f"{key}_hi": round(hi, 4)}
        breaches, excludes_null = tol[metric]
        if breaches(value) and excludes_null(lo, hi):
            row["status"] = "fail"
            row["reasons"].append(f"{key} {value:+.3f} ({level:.1f}% CI {lo:+.3f}..{hi:+.3f}) outside tolerance")
    out = pd.DataFrame(rows)
    out["reasons"] = out["reasons"].map("; ".join)
    out["comparisons"] = len(plan)
    for c in ("selection_ratio", "tpr_gap", "fpr_gap"):
        for suffix in ("", "_lo", "_hi"):
            if c + suffix not in out:
                out[c + suffix] = np.nan
    return out


def gate(metrics: pd.DataFrame) -> dict:
    fails = metrics[metrics.status == "fail"]
    return {"value": int(len(fails)),
            "rule": "no group disparity outside tolerance whose Bonferroni-corrected CI excludes parity",
            "passed": bool(len(fails) == 0),
            "insufficient_data": metrics[metrics.status == "insufficient_data"][["attribute", "group_value"]]
            .to_dict("records"),
            "failures": fails[["attribute", "group_value", "reasons"]].to_dict("records")}
