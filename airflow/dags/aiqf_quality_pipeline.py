"""Daily governed-data pipeline: quality checks on Trino -> model monitoring -> evidence -> report.

Every task calls the same functions as the CLI, so what is tested in CI is what runs in production.
Queries run as `pipeline_svc` with source `airflow-*`, landing in the `pipelines` resource group.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path

from airflow.decorators import dag, task

ROOT = Path(os.getenv("AIQF_ROOT", "/opt/aiqf"))


@dag(schedule="0 5 * * *", start_date=datetime(2026, 1, 1), catchup=False, max_active_runs=1,
     default_args={"retries": 2, "retry_delay": timedelta(minutes=5)}, tags=["aiqf", "governance"])
def aiqf_quality_pipeline():
    @task
    def data_quality() -> dict:
        from aiqf.backend import TrinoBackend
        from aiqf.quality import results_frame, run_checks

        results, _ = run_checks(TrinoBackend(source="airflow-dq"), f"dq-{datetime.utcnow():%Y%m%dT%H%M}")
        df = results_frame(results)
        failed = df[df.status == "fail"]
        return {"checks": len(df), "failed": len(failed), "failures": failed.check_name.tolist()}

    @task
    def model_gate() -> None:
        from aiqf.cli import main

        if main(["--models", str(ROOT / "artifacts" / "models"), "gate"]) != 0:
            raise RuntimeError("a production model is outside its release gate - escalate to model risk")

    @task
    def blocking_controls(dq: dict) -> None:
        # Referential consistency failures block downstream reporting; anomalies only alert.
        blocking = [c for c in dq["failures"] if "entity_exists" in c or c.startswith("unique_")]
        if blocking:
            raise RuntimeError(f"blocking data controls failed: {blocking}")

    @task(trigger_rule="all_done")
    def publish_report() -> None:
        from aiqf.cli import main

        main(["--data", str(ROOT / "data"), "quality", "--json"])

    dq = data_quality()
    dq >> model_gate() >> blocking_controls(dq) >> publish_report()


aiqf_quality_pipeline()
