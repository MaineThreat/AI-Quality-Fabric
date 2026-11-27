"""Runs against the docker-compose Trino cluster:  pytest -m trino
(see .github/workflows/trino-integration.yml). Skipped in the default unit run."""

import os
from pathlib import Path

import pandas as pd
import pytest

from aiqf import quality
from aiqf.backend import LocalBackend, TrinoBackend

pytestmark = pytest.mark.trino
DATA = Path(os.getenv("AIQF_DATA", Path(__file__).resolve().parents[1] / "data"))


def trino(user: str, source: str = "pytest") -> TrinoBackend:
    return TrinoBackend(user=user, source=source)


@pytest.fixture(scope="module")
def pipeline():
    return trino("pipeline_svc", "aiqf-tests")


def test_cluster_has_coordinator_and_worker():
    nodes = trino("platform_admin").query("SELECT coordinator, state FROM system.runtime.nodes")
    assert set(nodes.coordinator) == {True, False}
    assert (nodes.state == "active").all()


def test_same_results_as_local_engine(pipeline):
    """The SQL is engine-portable: Trino and the DuckDB stand-in agree on every check."""
    remote, _ = quality.run_checks(pipeline, "trino")
    local, _ = quality.run_checks(LocalBackend(DATA), "local")
    cols = ["scenario", "check_name", "rows_checked", "failed_rows", "status"]
    r = quality.results_frame(remote)[cols].sort_values(cols[:2]).reset_index(drop=True)
    lo = quality.results_frame(local)[cols].sort_values(cols[:2]).reset_index(drop=True)
    pd.testing.assert_frame_equal(r, lo, check_dtype=False)


def test_federated_join_spans_two_connectors(pipeline):
    plan = "\n".join(pipeline.query("EXPLAIN " + quality.orphan_predictions_sql(
        __import__("aiqf.scenarios", fromlist=["SCENARIOS"]).SCENARIOS["finance"])).iloc[:, 0])
    assert "lake:" in plan and "pg:" in plan


def test_filter_is_pushed_down_to_postgres(pipeline):
    plan = "\n".join(pipeline.query(
        "EXPLAIN SELECT count(*) FROM pg.ops.fin_transactions WHERE merchant_id = 'MER-007'").iloc[:, 0])
    assert "merchant_id" in plan and "ScanFilter" not in plan  # predicate handed to PostgreSQL, not filtered in Trino


def test_column_masking_for_executives():
    df = trino("exec_analyst").query("SELECT encounter_id, age FROM pg.ops.hc_encounters WHERE age IS NOT NULL LIMIT 20")
    assert df.encounter_id.str.startswith("ENC-").all()
    assert (df.age % 10 == 0).all()


def test_access_denied_outside_role():
    from trino.exceptions import TrinoUserError

    with pytest.raises(TrinoUserError, match="Access Denied"):
        trino("exec_analyst").query("SELECT * FROM lake.quality.audit_events LIMIT 1")
    with pytest.raises(TrinoUserError, match="Access Denied"):
        trino("ml_service").query("SELECT * FROM pg.ops.org_units LIMIT 1")
    with pytest.raises(TrinoUserError, match="Access Denied"):
        trino("pipeline_svc").query("DROP TABLE lake.quality.test_results")


def test_resource_groups_route_by_source():
    trino("superset", "superset-dashboard").query("SELECT 1")
    trino("pipeline_svc", "airflow-dq").query("SELECT 1")
    q = trino("platform_admin", "monitoring").query(
        "SELECT source, array_join(resource_group_id, '.') AS rg FROM system.runtime.queries "
        "WHERE source IN ('superset-dashboard', 'airflow-dq')")
    groups = dict(zip(q.source, q.rg, strict=False))
    assert "dashboards" in groups["superset-dashboard"]
    assert "pipelines" in groups["airflow-dq"]
