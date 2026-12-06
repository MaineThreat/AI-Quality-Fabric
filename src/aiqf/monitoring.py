"""Production monitoring of the Trino cluster through its ``system`` catalog."""

from __future__ import annotations

import pandas as pd

from aiqf.backend import TrinoBackend

HEALTH_SQL = {
    "nodes": "SELECT node_id, http_uri, node_version, coordinator, state FROM system.runtime.nodes",
    "queries_by_state": """
        SELECT state, source, COUNT(*) AS queries,
               ROUND(AVG(date_diff('millisecond', created, \"end\")), 0) AS avg_ms
        FROM system.runtime.queries
        GROUP BY state, source ORDER BY queries DESC""",
    "slowest_queries": """
        SELECT query_id, \"user\", source, resource_group_id, state,
               date_diff('millisecond', created, \"end\") AS elapsed_ms, substr(query, 1, 80) AS query
        FROM system.runtime.queries
        WHERE \"end\" IS NOT NULL
        ORDER BY elapsed_ms DESC LIMIT 10""",
    "failed_queries": """
        SELECT query_id, \"user\", error_type, error_code, substr(query, 1, 80) AS query
        FROM system.runtime.queries WHERE state = 'FAILED' ORDER BY created DESC LIMIT 10""",
}


def trino_health(backend: TrinoBackend | None = None) -> dict[str, pd.DataFrame]:
    backend = backend or TrinoBackend(user="platform_admin", source="monitoring")
    return {name: backend.query(sql) for name, sql in HEALTH_SQL.items()}
