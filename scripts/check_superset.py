"""Validate the Superset integration through its REST API (no browser):

1. log in with the generated admin password;
2. find the registered `trino_lake` database;
3. run SQL Lab queries that go Superset -> Trino (TLS, user `superset`) -> PostgreSQL / object storage;
4. confirm Trino's governance applies to BI traffic: identifiers are masked, the audit table is denied.

Exit code 0 only if every check passes. Usage: python scripts/check_superset.py [base_url]
"""

import json
import os
import sys
from pathlib import Path

import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8088"
ROOT = Path(__file__).resolve().parents[1]
lines = (ROOT / ".env").read_text().splitlines()
env = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))

s = requests.Session()
s.trust_env = False
tok = s.post(f"{BASE}/api/v1/security/login", json={"username": "admin", "password": env["SUPERSET_ADMIN_PASSWORD"],
                                                     "provider": "db", "refresh": True}, timeout=30)
tok.raise_for_status()
s.headers["Authorization"] = f"Bearer {tok.json()['access_token']}"
csrf = s.get(f"{BASE}/api/v1/security/csrf_token/", timeout=30).json()["result"]
s.headers.update({"X-CSRFToken": csrf, "Referer": BASE})

dbs = s.get(f"{BASE}/api/v1/database/", params={"q": json.dumps({"filters": [
    {"col": "database_name", "opr": "eq", "value": "trino_lake"}]})}, timeout=30).json()["result"]
assert dbs, "trino_lake database is not registered"
db_id = dbs[0]["id"]


def sql(query: str) -> dict:
    r = s.post(f"{BASE}/api/v1/sqllab/execute/", json={"database_id": db_id, "sql": query, "runAsync": False,
                                                        "schema": "quality", "json": True}, timeout=120)
    return {"status": r.status_code, "body": r.json()}


results = {}
q = sql("SELECT scenario, count(*) AS checks FROM lake.quality.quality_results GROUP BY scenario ORDER BY scenario")
assert q["status"] == 200, q
rows = q["body"]["data"]
results["federated_quality_results"] = rows
assert [r["scenario"] for r in rows] == ["finance", "healthcare", "manufacturing"], rows

q = sql("SELECT r.issue_id, o.accountable_owner FROM lake.quality.resolution_roadmap r "
        "JOIN pg.ops.org_units o ON o.unit_id = r.subject AND o.scenario = r.scenario LIMIT 5")
assert q["status"] == 200 and q["body"]["data"], q
results["federated_join_pg_x_lake"] = len(q["body"]["data"])

q = sql("SELECT encounter_id FROM pg.ops.hc_encounters LIMIT 5")
assert q["status"] == 200, q
masked = [r["encounter_id"] for r in q["body"]["data"]]
assert masked and all(v.startswith("ENC-") for v in masked), masked
results["column_mask_applied"] = masked[:2]

q = sql("SELECT * FROM lake.quality.audit_events LIMIT 1")
assert q["status"] != 200 and "Access Denied" in json.dumps(q["body"]), q
results["audit_table_denied"] = True

q = sql("SELECT * FROM pg.ops.fin_transactions_eval_attributes LIMIT 1")
assert q["status"] != 200 and "Access Denied" in json.dumps(q["body"]), q
results["demographic_attributes_denied"] = True

print(json.dumps({"superset": "ok", **results}, indent=2))
out = os.environ.get("EVIDENCE_FILE")
if out:
    Path(out).write_text(json.dumps(results, indent=2))
