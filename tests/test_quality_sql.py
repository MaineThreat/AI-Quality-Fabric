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
        assert len(details[key]["model_alerts"]) > 0, "drift in last 30 days must be detected"
    fed = frame[(frame.scenario == "finance") & frame.check_name.str.contains("federated")].iloc[0]
    assert fed.failed_rows == 3 and fed.status == "fail"
    nulls = frame[frame.dimension == "completeness"]
    assert (nulls.failed_rows > 0).sum() == 6  # two injected columns per scenario
