import pandas as pd

from aiqf import datagen
from aiqf.scenarios import SCENARIOS


def test_generation_is_deterministic():
    sc = SCENARIOS["finance"]
    a, _, _ = datagen.generate_scenario(sc, n=500, seed=1)
    b, _, _ = datagen.generate_scenario(sc, n=500, seed=1)
    pd.testing.assert_frame_equal(a, b)


def test_defects_are_injected_for_the_quality_layer():
    for sc in SCENARIOS.values():
        df, org, attrs = datagen.generate_scenario(sc, n=2000)
        assert df[sc.id_col].duplicated().sum() > 0, "duplicates expected"
        assert df[sc.features[0].name].isna().sum() > 0, "nulls expected"
        f = sc.features[2]
        assert (df[f.name] > f.hi).sum() > 0, "out-of-range values expected"
        assert set(df[sc.unit_col]) <= set(org["unit_id"])
        assert set(df.columns) == set(sc.columns), "evaluation attributes must not leak into the operational table"
        assert set(attrs.columns) == {sc.id_col, *sc.eval_attributes}
        assert attrs[sc.id_col].is_unique and set(attrs[sc.id_col]) == set(df[sc.id_col])


def test_junit_ingestion(tmp_path):
    xml = tmp_path / "r.xml"
    xml.write_text('<testsuite><testcase classname="tests.test_api" name="a" time="0.5"/>'
                   '<testcase classname="tests.test_api" name="b" time="0.1"><failure/></testcase></testsuite>')
    df = datagen.junit_to_frame(xml, "ci-x")
    assert df.status.tolist() == ["passed", "failed"]
    assert df.duration_ms.tolist() == [500, 100]
