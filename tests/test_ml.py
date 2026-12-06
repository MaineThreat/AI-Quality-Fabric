import json

import numpy as np
import pandas as pd

from aiqf import ml
from aiqf.scenarios import SCENARIOS


def test_psi_detects_shift_only_when_present():
    rng = np.random.default_rng(0)
    a = rng.normal(0, 1, 5000)
    assert ml.psi(a, rng.normal(0, 1, 5000)) < 0.05
    assert ml.psi(a, rng.normal(1.0, 1, 5000)) > 0.25


def test_gate_blocks_weak_model():
    g = ml.evaluate_gate({"auc": 0.61, "brier": 0.1}, {"x": 0.01}, 500)
    assert not g.passed and not g.checks["auc"]["passed"] and g.checks["brier"]["passed"]
    assert ml.evaluate_gate({"auc": 0.8, "brier": 0.1}, {"x": 0.4}, 500).checks["max_feature_psi"]["passed"] is False


def test_training_contract_filters_bad_rows():
    sc = SCENARIOS["healthcare"]
    df = pd.DataFrame([{c: 1 for c in sc.columns} | {sc.id_col: "a", sc.category: "home"},
                       {c: 1 for c in sc.columns} | {sc.id_col: "a", sc.category: "home"},
                       {c: 1 for c in sc.columns} | {sc.id_col: "b", sc.category: "home", "age": 500},
                       {c: 1 for c in sc.columns} | {sc.id_col: "c", sc.category: "nope"}])
    clean, lineage = ml.validate_for_training(df, sc)
    assert clean[sc.id_col].tolist() == ["a"]
    assert lineage == {"input_rows": 4, "duplicates_removed": 1, "invalid_removed": 2}


def test_model_cards_are_complete_and_gated(platform):
    for key in SCENARIOS:
        card = json.loads((platform["models"] / key / "model_card.json").read_text())
        assert card["release_gate"]["passed"], card["release_gate"]
        assert card["holdout_metrics"]["auc"] >= 0.70
        assert len(card["lineage"]["training_data_sha256"]) == 64
        assert card["regulatory_refs"] and card["intended_use"] and card["out_of_scope"]
        # time-based split: no training data after the holdout starts
        assert card["training_window"][1] < card["holdout_window"][0]


def test_auc_standard_error_shrinks_with_sample_size():
    small, large = ml.auc_standard_error(0.75, 10, 90), ml.auc_standard_error(0.75, 100, 900)
    assert 0 < large < small < 0.1
    assert np.isnan(ml.auc_standard_error(0.75, 0, 100))
