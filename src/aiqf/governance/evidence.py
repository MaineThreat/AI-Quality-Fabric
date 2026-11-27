"""Regulatory evidence pack: one JSON document per scenario that an auditor can follow
from a decision back to the data, the model, the policy and the human who approved it."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from aiqf.governance.ledger import Ledger
from aiqf.scenarios import POLICY_FILE, SCENARIOS, scenario_policy


def build_evidence_pack(scenario: str, ledger: Ledger, model_dir: Path, quality: pd.DataFrame | None) -> dict:
    sc = SCENARIOS[scenario]
    card_path = model_dir / scenario / "model_card.json"
    card = json.loads(card_path.read_text()) if card_path.exists() else None
    approvals = ledger.approvals(scenario=scenario)
    decided = [a for a in approvals if a["status"] != "pending"]
    q = quality[quality["scenario"] == scenario] if quality is not None and len(quality) else None
    pack = {
        "evidence_pack_version": "1.0",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "scenario": {"key": sc.key, "title": sc.title, "use_case": sc.use_case,
                     "source_table": f"pg.ops.{sc.table}"},
        "policy": {**scenario_policy(scenario),
                   "policy_file_sha256": hashlib.sha256(POLICY_FILE.read_bytes()).hexdigest()},
        "model": card,
        "data_quality": None if q is None else {
            "run_id": str(q["run_id"].iloc[0]),
            "checks": int(len(q)),
            "failed": int((q["status"] == "fail").sum()),
            "failures": q[q["status"] == "fail"][["dimension", "check_name", "failed_rows", "rows_checked",
                                                  "threshold", "detail"]].to_dict("records"),
        },
        "human_oversight": {
            "requests": len(approvals),
            "pending": sum(a["status"] == "pending" for a in approvals),
            "approved": sum(a["status"] == "approved" for a in approvals),
            "rejected": sum(a["status"] == "rejected" for a in approvals),
            "sample_decisions": decided[:5],
            "controls": ["segregation of duties (requester != reviewer)", "mandatory rationale",
                         "role-based authorisation on decision endpoint"],
        },
        "issue_resolution": _issues(ledger, scenario),
        "audit_trail": ledger.verify(),
    }
    return pack


def write_evidence(out_dir: Path, ledger: Ledger, model_dir: Path, quality: pd.DataFrame | None) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for key in SCENARIOS:
        p = out_dir / f"evidence_{key}.json"
        p.write_text(json.dumps(build_evidence_pack(key, ledger, model_dir, quality), indent=2, default=str))
        paths.append(p)
    return paths


def _issues(ledger: Ledger, scenario: str) -> list[dict]:
    from aiqf.resolution import Registry

    return [{k: i[k] for k in ("issue_id", "title", "severity", "status", "pathway_title", "stage_key", "authority_body",
                               "opened_at", "correct_due", "decisions")} | {"determination": i["determination"]["rationale"]}
            for i in Registry(ledger).issues(scenario=scenario)]
