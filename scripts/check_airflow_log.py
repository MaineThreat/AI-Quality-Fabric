"""Check the task outcomes of `airflow dags test aiqf_quality_pipeline` from its log.

Expected on the synthetic estate (which contains planted defects):
  data_quality        SUCCESS  - checks executed on Trino
  resolution_roadmap  SUCCESS  - issues refreshed, roadmap + brief published
  model_gate          SUCCESS  - released models are inside their gate
  blocking_controls   FAILED   - BY DESIGN: the planted orphaned predictions fail a blocking control
  publish_report      SUCCESS  - runs regardless (trigger_rule=all_done) so the failure is still reported
A blocking control that did NOT fail would mean the control is broken, so that is an error too.
"""

import json
import re
import sys

EXPECTED = {"data_quality": "SUCCESS", "resolution_roadmap": "SUCCESS", "model_gate": "SUCCESS",
            "blocking_controls": "FAILED", "publish_report": "SUCCESS"}

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
states = {}
for m in re.finditer(r"Marking task as (\w+)\.\s+dag_id=aiqf_quality_pipeline, task_id=(\w+)", text):
    states[m.group(2)] = m.group(1)
print(json.dumps({"observed": states, "expected": EXPECTED}, indent=2))
missing = set(EXPECTED) - set(states)
wrong = {t: (states[t], e) for t, e in EXPECTED.items() if t in states and states[t] != e}
if missing or wrong:
    print(f"missing={sorted(missing)} wrong={wrong}", file=sys.stderr)
    sys.exit(1)
