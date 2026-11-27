"""Query backends.

All quality, governance and reporting SQL is written once against Trino's three-part
names (``catalog.schema.table``):

    pg.ops.*         -> PostgreSQL operational tables         (Trino postgresql connector)
    lake.quality.*   -> Parquet on S3/MinIO object storage    (Trino hive connector)

``TrinoBackend`` runs it on a real cluster. ``LocalBackend`` reproduces the same catalog
layout in an embedded DuckDB so that the unit tests, CI and a laptop demo run the *same*
SQL without a cluster. A cross-engine test (tests/test_trino_integration.py) proves the
two return identical results.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

import pandas as pd

from aiqf.scenarios import SCENARIOS

LAKE_TABLES = ("test_results", "model_predictions", "model_evaluations", "quality_results", "audit_events",
               "resolution_roadmap", "fairness_metrics")


class Backend(Protocol):
    name: str

    def query(self, sql: str) -> pd.DataFrame: ...


class LocalBackend:
    """DuckDB stand-in for Trino: catalogs ``pg`` and ``lake`` are attached databases."""

    name = "duckdb-local"

    def __init__(self, data_dir: str | Path):
        import duckdb

        self.data_dir = Path(data_dir)
        self.con = duckdb.connect()
        self.con.execute("ATTACH ':memory:' AS pg; CREATE SCHEMA pg.ops;")
        self.con.execute("ATTACH ':memory:' AS lake; CREATE SCHEMA lake.quality;")
        self.refresh()

    def refresh(self) -> None:
        pg = self.data_dir / "pg"
        for csv in sorted(pg.glob("*.csv")):
            self.con.execute(
                f"CREATE OR REPLACE TABLE pg.ops.{csv.stem} AS SELECT * FROM read_csv_auto('{csv.as_posix()}')"
            )
        for table in LAKE_TABLES:
            files = sorted((self.data_dir / "lake" / table).glob("*.parquet"))
            if files:
                paths = ", ".join(f"'{f.as_posix()}'" for f in files)
                self.con.execute(
                    f"CREATE OR REPLACE VIEW lake.quality.{table} AS "
                    f"SELECT * FROM read_parquet([{paths}], union_by_name=true)"
                )

    def query(self, sql: str) -> pd.DataFrame:
        return self.con.execute(sql).fetchdf()


class TrinoBackend:
    """Trino client. Production settings come from the environment:

    TRINO_HOST / TRINO_PORT / TRINO_HTTP_SCHEME (https)   where the coordinator listens
    TRINO_CA_FILE                                         PEM used to verify the coordinator's TLS certificate
    TRINO_CREDENTIALS_FILE                                JSON {user: password} (from `aiqf init-secrets`)
    TRINO_PASSWORD                                        alternatively, the password for the chosen user
    """

    name = "trino"

    def __init__(self, host: str | None = None, port: int | None = None, user: str | None = None,
                 source: str = "aiqf"):
        import json

        import trino

        user = user or os.getenv("TRINO_USER", "pipeline_svc")
        scheme = os.getenv("TRINO_HTTP_SCHEME", "https")
        password = os.getenv("TRINO_PASSWORD")
        creds = os.getenv("TRINO_CREDENTIALS_FILE")
        if creds and Path(creds).is_file():
            password = json.loads(Path(creds).read_text()).get(user, password)
        kwargs = {}
        if scheme == "https":
            if not password:
                raise RuntimeError(f"no Trino password for user '{user}': set TRINO_CREDENTIALS_FILE or TRINO_PASSWORD")
            kwargs["auth"] = trino.auth.BasicAuthentication(user, password)
            ca = os.getenv("TRINO_CA_FILE")
            if ca:
                # Pin the platform CA. A dedicated session stops REQUESTS_CA_BUNDLE / proxy environment variables
                # from silently replacing it (requests merges environment settings over session.verify).
                import requests

                session = requests.Session()
                session.trust_env = False
                session.verify = ca
                kwargs["http_session"] = session
            # TLS verification is never disabled; without TRINO_CA_FILE the system trust store is used.
        self.conn = trino.dbapi.connect(
            host=host or os.getenv("TRINO_HOST", "localhost"),
            port=int(port or os.getenv("TRINO_PORT", "8443" if scheme == "https" else "8080")),
            user=user,
            http_scheme=scheme,
            source=source,  # drives resource-group selection (see infra/trino/etc/resource-groups.json)
            **kwargs,
        )

    def query(self, sql: str) -> pd.DataFrame:
        cur = self.conn.cursor()
        cur.execute(sql)
        rows = cur.fetchall()
        if cur.description is None:  # DDL / DML without a result set
            return pd.DataFrame()
        cols = [d[0] for d in cur.description]
        return pd.DataFrame(rows, columns=cols)


def from_env(data_dir: str | Path = "data") -> Backend:
    if os.getenv("AIQF_BACKEND", "local") == "trino":
        return TrinoBackend()
    return LocalBackend(data_dir)


def scenario_tables() -> dict[str, str]:
    return {k: f"pg.ops.{s.table}" for k, s in SCENARIOS.items()}
