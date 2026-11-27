"""Quality SQL tested on a tiny hand-built dataset with known answers, then on the full build."""

from datetime import date, timedelta

import pandas as pd
import pytest

from aiqf import datagen, quality
from aiqf.backend import LocalBackend
from aiqf.scenarios import SCENARIOS

SC = SCENARIOS["manufacturing"]


def _row(i, day, unit="SUP-001", defective=0, **over):
    r = {SC.id_col: f"L{i}", SC.unit_col: unit, SC.date_col: date(2026, 1, 1) + timedelta(days=day),
         "quantity": 100, "cpk": 1.4, "prior_ncr_90d": 0, "temp_excursion_hours": 1.0, "days_in_transit": 5,
         "first_article_passed": 1, SC.category: "casting", SC.target: defective}
    return r | over


@pytest.fixture
def tiny(tmp_path):
    rows = [_row(i, i % 40) for i in range(200)]
    rows[0]["cpk"] = None                       # 1 null
    rows[1]["cpk"] = 9.0                        # 1 invalid (range 0..3)
    rows[2][SC.category] = "unobtainium"        # 1 invalid domain value
    rows.append(dict(rows[3]))                  # 1 duplicate key
    rows.append(_row(999, 5, unit="SUP-404"))   # 1 orphan unit
    rows += [_row(1000 + i, 39, unit="SUP-002", defective=1) for i in range(6)]  # recurring defects
    pg = tmp_path / "pg"
    pg.mkdir()
    pd.DataFrame(rows).to_csv(pg / f"{SC.table}.csv", index=False)
    pd.DataFrame({"unit_id": ["SUP-001", "SUP-002"], "scenario": "manufacturing", "unit_name": ["A", "B"],
                  "region": "north", "accountable_owner": "o"}).to_csv(pg / "org_units.csv", index=False)
    datagen.write_parquet(pd.DataFrame({"scenario": ["manufacturing"] * 2, "entity_id": ["L5", "GHOST"]}),
                          tmp_path / "lake" / "model_predictions")
    return LocalBackend(tmp_path)


def test_profile_counts_exact(tiny):
    p = tiny.query(quality.profile_sql(SC)).iloc[0]
    assert p["total_rows"] == 208
    assert p["null_cpk"] == 1
    assert p["invalid_cpk"] == 1
    assert p[f"invalid_{SC.category}"] == 1
    assert p[f"dup_{SC.id_col}"] == 1


def test_orphans_and_federated_join(tiny):
    assert tiny.query(quality.orphan_units_sql(SC)).iloc[0]["orphan_rows"] == 1
    fed = tiny.query(quality.orphan_predictions_sql(SC)).iloc[0]
    assert (fed["total_rows"], fed["orphan_rows"]) == (2, 1)


def test_recurring_defect_unit_found(tiny):
    df = tiny.query(quality.recurring_defects_sql(SC))
    assert df["unit_id"].tolist() == ["SUP-002"]


# ---------------------------------------------------------------- full synthetic build
def test_full_build_finds_injected_problems(platform):
    b = LocalBackend(platform["data"])
    results, details = quality.run_checks(b, "t")
    frame = quality.results_frame(results)
    for key in SCENARIOS:
        assert details[key]["recurring_defects"]["unit_id"].str.endswith("-007").any(), key
        days = pd.to_datetime(details[key]["volume_anomalies"]["day"]).dt.date
        assert date(2026, 5, 1) + timedelta(days=120) in set(days), key
        assert len(details[key]["distribution_shift"]) > 0, "the injected measurement shift must be detected"
    fed = frame[(frame.scenario == "finance") & frame.check_name.str.contains("federated")].iloc[0]
    assert fed.failed_rows == 3 and fed.status == "fail"
    nulls = frame[frame.dimension == "completeness"]
    assert (nulls.failed_rows > 0).sum() == 6  # two injected columns per scenario


# ---------------------------------------------------------------- drift vs. degradation are distinct signals
def _evals(tmp_path, rows):
    datagen.write_parquet(pd.DataFrame(rows), tmp_path / "lake" / "model_evaluations")
    (tmp_path / "pg").mkdir(exist_ok=True)
    return LocalBackend(tmp_path)


def _w(day, auc, se=0.03, psi=0.05, baseline=0.80):
    return {"scenario": "finance", "model_version": "m1", "window_start": date(2026, 9, 1) + timedelta(days=7 * day),
            "rows": 120, "n_events": 15, "auc": auc, "auc_se": se, "baseline_auc": baseline, "brier": 0.1,
            "psi_drift_feature": psi, "drift_feature": "device_risk_score"}


def test_shift_without_degradation_is_investigation_not_failure(tmp_path):
    sc = SCENARIOS["finance"]
    b = _evals(tmp_path, [_w(0, 0.80), _w(1, 0.79, psi=2.0), _w(2, 0.81, psi=2.5)])
    assert len(b.query(quality.performance_degradation_sql(sc, 0.70))) == 0
    assert len(b.query(quality.distribution_shift_sql(sc, 0.25))) == 2


def test_single_noisy_week_below_gate_is_not_degradation(tmp_path):
    sc = SCENARIOS["finance"]
    # 0.66 with SE 0.07: upper bound 0.80 is above both the gate and the baseline; neighbours are fine
    b = _evals(tmp_path, [_w(0, 0.78), _w(1, 0.66, se=0.07), _w(2, 0.77)])
    assert len(b.query(quality.performance_degradation_sql(sc, 0.70))) == 0


def test_degradation_requires_confidence_bound_or_persistence(tmp_path):
    sc = SCENARIOS["finance"]
    b = _evals(tmp_path, [_w(0, 0.80), _w(1, 0.55, se=0.04), _w(2, 0.68, se=0.08), _w(3, 0.67, se=0.08)])
    flagged = b.query(quality.performance_degradation_sql(sc, 0.70))
    assert flagged.reason.tolist() == ["confidently_below_gate", "persistently_below_gate", "persistently_below_gate"]


def test_one_confident_dip_below_baseline_is_not_enough(tmp_path):
    sc = SCENARIOS["finance"]
    # upper bound 0.72 < 0.80 - 0.05 for ONE week only; above the gate -> not degradation
    one = _evals(tmp_path / "a", [_w(0, 0.80), _w(1, 0.66, se=0.03), _w(2, 0.79)])
    assert len(one.query(quality.performance_degradation_sql(sc, 0.60))) == 0
    two = _evals(tmp_path / "b", [_w(0, 0.80), _w(1, 0.66, se=0.03), _w(2, 0.67, se=0.03)])
    assert two.query(quality.performance_degradation_sql(sc, 0.60)).reason.tolist() == ["persistently_below_baseline"]


def test_empty_source_table_is_reported_not_a_crash(tmp_path):
    pg = tmp_path / "pg"
    pg.mkdir()
    cols = SC.columns
    pd.DataFrame([_row(0, 0)])[cols].iloc[0:0].to_csv(pg / f"{SC.table}.csv", index=False)
    pd.DataFrame({"unit_id": ["SUP-001"], "scenario": "manufacturing", "unit_name": ["A"], "region": "n",
                  "accountable_owner": "o"}).to_csv(pg / "org_units.csv", index=False)
    b = LocalBackend(tmp_path)
    results, _ = quality.run_checks(b, "t", scenarios=["manufacturing"], include_predictions=False)
    frame = quality.results_frame(results)
    assert frame[frame.check_name == "source_table_not_empty"].status.tolist() == ["fail"]
