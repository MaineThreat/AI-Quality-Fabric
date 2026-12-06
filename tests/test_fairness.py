"""Fairness evaluation: method behaviour on controlled data, and outcomes on the synthetic estate."""

import json

import numpy as np
import pandas as pd
import pytest

from aiqf import fairness
from aiqf.scenarios import SCENARIOS

SC = SCENARIOS["finance"]  # attributes: age_band, sex


def _frame(n=1200, fpr_boost=0.0, seed=0):
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        "age_band": rng.choice(["18-34", "35-54", "55+"], n, p=[0.35, 0.40, 0.25]),
        "sex": rng.choice(["female", "male"], n),
        SC.target: rng.binomial(1, 0.2, n),
    })
    score = np.where(df[SC.target] == 1, rng.uniform(0.4, 1.0, n), rng.uniform(0.0, 0.8, n))
    older_neg = (df.age_band == "55+") & (df[SC.target] == 0)
    score = np.where(older_neg & (rng.random(n) < fpr_boost), 0.95, score)  # planted false positives
    return df, score


def test_no_disparity_means_no_failures():
    df, score = _frame()
    out = fairness.evaluate(df, SC, score, 0.6, "t")
    assert (out.status != "fail").all(), out[out.status == "fail"][["attribute", "group_value", "reasons"]]
    assert set(out.status) <= {"pass", "reference"}


def test_planted_false_positive_disparity_is_detected():
    df, score = _frame(fpr_boost=0.5)
    out = fairness.evaluate(df, SC, score, 0.6, "t")
    failing = out[out.status == "fail"]
    assert failing[["attribute", "group_value"]].values.tolist() == [["age_band", "55+"]]
    row = failing.iloc[0]
    assert row.fpr_gap > 0.1 and row.fpr_gap_lo > 0
    assert out.comparisons.iloc[0] >= 6  # Bonferroni denominator covers every comparison


def test_small_groups_are_reported_not_judged():
    df, score = _frame(n=150)
    out = fairness.evaluate(df, SC, score, 0.6, "t")
    small = out[out.n < 50]
    assert len(small) and (small.status == "insufficient_data").all()


@pytest.mark.parametrize("key", list(SCENARIOS))
def test_release_gate_includes_fairness_and_passes_on_clean_holdout(platform, key):
    card = json.loads((platform["models"] / key / "model_card.json").read_text())
    check = card["release_gate"]["checks"]["fairness"]
    assert check["passed"] and card["release_gate"]["passed"]
    assert card["fairness_holdout"], "holdout fairness metrics recorded in the model card"


def test_production_monitoring_finds_only_the_planted_disparity(platform):
    fm = pd.read_parquet(platform["data"] / "lake" / "fairness_metrics")
    prod_fail = fm[(fm.eval_window == "production") & (fm.status == "fail")]
    assert prod_fail[["scenario", "attribute", "group_value"]].values.tolist() == [["finance", "age_band", "55+"]]


def test_attributes_are_never_model_inputs(platform):
    for key, sc in SCENARIOS.items():
        card = json.loads((platform["models"] / key / "model_card.json").read_text())
        names = " ".join(card["explainability"]["top_coefficients"])
        for attr in sc.eval_attributes:
            assert attr not in sc.columns and attr not in names


def test_missing_attributes_are_excluded_not_a_pseudo_group():
    df, score = _frame()
    df.loc[df.index[:40], "age_band"] = None
    out = fairness.evaluate(df, SC, score, 0.6, "t")
    assert "nan" not in set(out.group_value)
    missing = out[out.status == "excluded_missing"]
    assert missing[["attribute", "n"]].values.tolist() == [["age_band", 40]]
