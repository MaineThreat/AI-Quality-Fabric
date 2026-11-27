# Airflow with the client libraries the aiqf DAG needs. The aiqf source itself is mounted (PYTHONPATH),
# so the DAG runs exactly the code that is tested in CI.
ARG BASE_IMAGE=apache/airflow:2.10.5-python3.12
FROM ${BASE_IMAGE}
RUN pip install --no-cache-dir "trino>=0.328,<0.341" "duckdb>=1.0,<3" "bcrypt>=4.1"
