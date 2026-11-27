"""Runs against the docker-compose Trino cluster:  pytest -m trino
(see .github/workflows/trino-integration.yml). Skipped in the default unit run."""

import json
import os
from pathlib import Path

import pandas as pd
import pytest

from aiqf import quality
from aiqf.backend import LocalBackend, TrinoBackend

pytestmark = pytest.mark.trino
REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.getenv("AIQF_DATA", REPO / "data"))


def _use_generated_secrets() -> None:
    """Point clients at the credentials from `aiqf init-secrets` unless the environment overrides them."""
    os.environ.setdefault("TRINO_CA_FILE", str(REPO / "secrets" / "trino" / "trino.pem"))
    os.environ.setdefault("TRINO_CREDENTIALS_FILE", str(REPO / "secrets" / "trino_users.local.json"))
    os.environ.setdefault("S3_ENDPOINT", "http://localhost:9000")
    env = REPO / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            k, _, v = line.partition("=")
            if k in ("S3_ACCESS_KEY", "S3_SECRET_KEY"):
                os.environ.setdefault(k, v)


_use_generated_secrets()


def trino(user: str, source: str = "pytest") -> TrinoBackend:
    return TrinoBackend(user=user, source=source)


def _client(user: str, password: str | None, ca: str | None = None):
    """A Trino client with explicit credentials, bypassing the generated credentials file."""
    import requests
    import trino as trino_client

    session = requests.Session()
    session.trust_env = False
    session.verify = ca or os.environ["TRINO_CA_FILE"]
    if password is None:
        password = json.loads(Path(os.environ["TRINO_CREDENTIALS_FILE"]).read_text())[user]
    conn = trino_client.dbapi.connect(host="localhost", port=8443, http_scheme="https", user=user,
                                      auth=trino_client.auth.BasicAuthentication(user, password), http_session=session)

    class _B:
        def query(self, sql):
            cur = conn.cursor()
            cur.execute(sql)
            return cur.fetchall()

    return _B()


@pytest.fixture(scope="module")
def pipeline():
    return trino("pipeline_svc", "aiqf-tests")



# ---------------------------------------------------------------- authentication and transport security
def test_wrong_password_is_rejected():
    with pytest.raises(Exception, match="401"):
        _client("exec_analyst", "definitely-not-the-password").query("SELECT 1")


def test_certificate_from_another_ca_is_refused():
    import certifi  # public CA bundle: does not contain the platform CA

    with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED"):
        _client("exec_analyst", None, ca=certifi.where()).query("SELECT 1")


def test_plaintext_http_is_not_exposed():
    import requests

    with pytest.raises(requests.exceptions.RequestException):
        requests.get("http://localhost:8080/v1/info", timeout=3)


def test_cluster_has_coordinator_and_worker():
    """A worker reports healthy before it has announced itself to the coordinator, so wait for registration."""
    import time

    deadline = time.monotonic() + 90
    while True:
        nodes = trino("platform_admin").query("SELECT coordinator, state FROM system.runtime.nodes")
        if set(nodes.coordinator) == {True, False} or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert set(nodes.coordinator) == {True, False}, "worker never registered with the coordinator"
    assert (nodes.state == "active").all()


def test_same_results_as_local_engine(pipeline):
    """Parity for THESE queries on THIS data and configuration: Trino and the DuckDB stand-in return identical
    results for every platform quality check. This is not a claim that the two engines are equivalent."""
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


def test_evaluation_attributes_are_restricted():
    """Synthetic demographic attributes: readable by the governed pipeline only - not by QA, ML or BI users."""
    from trino.exceptions import TrinoUserError

    assert len(trino("pipeline_svc").query("SELECT * FROM pg.ops.fin_transactions_eval_attributes LIMIT 5")) == 5
    for user in ("qa_engineer", "ml_service", "exec_analyst", "superset"):
        with pytest.raises(TrinoUserError, match="Access Denied"):
            trino(user).query("SELECT * FROM pg.ops.fin_transactions_eval_attributes LIMIT 1")
    # aggregate fairness results (no individual attributes) are available to executives
    assert len(trino("exec_analyst").query("SELECT * FROM lake.quality.fairness_metrics")) > 0


def test_resource_groups_route_by_source():
    trino("superset", "superset-dashboard").query("SELECT 1")
    trino("pipeline_svc", "airflow-dq").query("SELECT 1")
    q = trino("platform_admin", "monitoring").query(
        "SELECT source, array_join(resource_group_id, '.') AS rg FROM system.runtime.queries "
        "WHERE source IN ('superset-dashboard', 'airflow-dq')")
    groups = dict(zip(q.source, q.rg, strict=False))
    assert "dashboards" in groups["superset-dashboard"]
    assert "pipelines" in groups["airflow-dq"]


def test_executives_can_query_the_roadmap_joined_to_master_data():
    """Federated: roadmap stages (lake) with the accountable owner of the affected unit (pg)."""
    df = trino("exec_analyst", "superset-roadmap").query("""
        SELECT r.issue_id, r.subject, r.stage_name, r.phase, r.end_date, o.unit_name, o.accountable_owner
        FROM lake.quality.resolution_roadmap r
        JOIN pg.ops.org_units o ON o.unit_id = r.subject AND o.scenario = r.scenario
        WHERE r.state <> 'done'
        ORDER BY r.end_date""")
    assert set(df.subject) == {"FAC-007", "MER-007", "SUP-007"}, "every recurring-defect roadmap row resolves to its owner"
    assert df.accountable_owner.notna().all() and set(df.phase) <= {"contain", "correct", "prevent", "assure"}


# ---------------------------------------------------------------- object storage (run once per S3 implementation)
@pytest.fixture(scope="module")
def s3():
    from aiqf.objectstore import S3

    if not os.getenv("S3_ACCESS_KEY"):
        pytest.skip("S3_ENDPOINT / S3_ACCESS_KEY / S3_SECRET_KEY not set")
    return S3(os.getenv("S3_ENDPOINT", "http://localhost:9000"), os.environ["S3_ACCESS_KEY"], os.environ["S3_SECRET_KEY"])


def test_uploaded_parquet_is_byte_identical_in_object_storage(s3):
    """Guards against S3 implementations that persist aws-chunked framing or alter payloads."""
    for table in ("model_predictions", "test_results"):
        local = (DATA / "lake" / table / "part-0000.parquet").read_bytes()
        remote = s3.get("lake", f"{table}/part-0000.parquet")
        assert remote == local, f"{table}: object differs from the uploaded file ({len(remote)} vs {len(local)} bytes)"


def test_trino_writes_valid_parquet_and_reads_it_back(s3):
    """Round trip through the Hive connector: Trino writes Parquet to the store, the bytes are valid Parquet
    when fetched directly, and Trino reads back exactly what it wrote."""
    import io
    import uuid

    import pyarrow.parquet as pq

    admin = trino("platform_admin", "aiqf-storage-probe")
    table = f"write_probe_{uuid.uuid4().hex[:8]}"
    src = """SELECT scenario, decision, count(*) AS n, round(avg(score), 6) AS avg_score
             FROM lake.quality.model_predictions GROUP BY scenario, decision"""
    # A managed table in a scratch schema (default location = the metastore catalog directory on the bucket).
    admin.query("CREATE SCHEMA IF NOT EXISTS lake.storage_probe")
    admin.query(f"CREATE TABLE lake.storage_probe.{table} WITH (format = 'PARQUET') AS {src}")
    try:
        expected = admin.query(src).sort_values(["scenario", "decision"]).reset_index(drop=True)
        got = admin.query(f"SELECT * FROM lake.storage_probe.{table}")
        got = got.sort_values(["scenario", "decision"]).reset_index(drop=True)
        pd.testing.assert_frame_equal(got, expected, check_dtype=False)

        # Managed tables live under the file metastore's catalog directory; skip its hidden metadata files.
        listing = s3.list("warehouse", f"metastore/storage_probe/{table}/")
        objects = [(k, n) for k, n in listing if n > 0 and not any(seg.startswith(".") for seg in k.split("/"))]
        assert objects, "Trino wrote no data objects under the table location"
        rows = 0
        for key, _ in objects:
            blob = s3.get("warehouse", key)
            assert blob[:4] == b"PAR1" and blob[-4:] == b"PAR1", f"{key} is not a Parquet file"
            rows += pq.read_table(io.BytesIO(blob)).num_rows
        assert rows == len(expected)
    finally:
        admin.query(f"DROP TABLE IF EXISTS lake.storage_probe.{table}")
    leftovers = [k for k, size in s3.list("warehouse", f"metastore/storage_probe/{table}/")
                 if size > 0 and not any(seg.startswith(".") for seg in k.split("/"))]
    assert not leftovers, f"managed table data must be removed on DROP: {leftovers}"
