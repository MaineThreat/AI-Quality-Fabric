"""Decision pathway determination, issue lifecycle and implementation roadmaps.

    quality findings ──► determine() ──► issue register ──► decisions (RBAC, SoD, audit) ──► roadmap ──► executive brief
                         pathway, severity,              stage-by-stage,
                         authority, SLA, recommended      option routes to the
                         option per decision + why        next stage / outcome

Pathway templates are policy-as-code in ``config/pathways.toml``; this module holds the
*determination rules* (which pathway, how severe, who decides, what we recommend and why)
and the scheduling logic that turns open issues into a dated roadmap.
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache
from pathlib import Path

import pandas as pd

from aiqf.governance.ledger import GovernanceError, Ledger
from aiqf.scenarios import ROOT, SCENARIOS, policies, scenario_policy

PATHWAY_FILE = ROOT / "config" / "pathways.toml"
TERMINAL = {"resolved", "accepted_risk"}
SEVERITY_ORDER = {"critical": 0, "serious": 1, "watch": 2}


@lru_cache
def config() -> dict:
    with open(PATHWAY_FILE, "rb") as fh:
        return tomllib.load(fh)


def pathway(key: str) -> dict:
    return config()["pathways"][key]


def stage(pw: dict, key: str) -> dict:
    for s in pw["stages"]:
        if s["key"] == key:
            return s
    raise KeyError(key)


# =========================================================================== findings
@dataclass
class Finding:
    scenario: str
    finding_type: str  # recurring_defect | model_deterioration | input_drift | data_integrity | ingestion_anomaly
    subject: str
    title: str
    evidence: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return f"{self.scenario}:{self.finding_type}:{self.subject}"


def extract_findings(quality: pd.DataFrame, details: dict, cards: dict | None = None) -> list[Finding]:
    """Turn raw quality output into business findings (one per thing that needs resolving)."""
    out: list[Finding] = []
    for key, d in details.items():
        sc = SCENARIOS[key]
        for r in d.get("recurring_defects", pd.DataFrame()).to_dict("records"):
            mult = r["rate_4w"] / r["baseline_rate"] if r["baseline_rate"] else 0.0
            out.append(
                Finding(
                    key,
                    "recurring_defect",
                    r["unit_id"],
                    f"{sc.unit_label} {r['unit_id']}: event rate {r['rate_4w']:.0%} vs {r['baseline_rate']:.0%} baseline",
                    {
                        "rate_4w": r["rate_4w"],
                        "baseline_rate": r["baseline_rate"],
                        "multiple": round(mult, 2),
                        "events_4w": int(r["events_4w"]),
                        "n_4w": int(r["n_4w"]),
                        "accountable_owner": r.get("accountable_owner"),
                    },
                )
            )
        perf = d.get("performance_alerts", pd.DataFrame())
        shift = d.get("distribution_shift", pd.DataFrame())
        latest_week = str(d.get("latest_window", ""))[:10]
        # Shift and degradation are separate findings. They are linked only when they coincide in time:
        # a shift during weeks of evidenced degradation points to the data as the likely cause.
        perf_weeks = {str(x)[:10] for x in perf.window_start} if len(perf) else set()
        shift_weeks = {str(x)[:10] for x in shift.window_start} if len(shift) else set()
        coincident = bool(perf_weeks & shift_weeks)
        if len(perf):
            out.append(
                Finding(
                    key,
                    "model_deterioration",
                    f"{key}-model",
                    f"{sc.title} model: performance degradation evidenced in {len(perf)} week(s)",
                    {
                        "weeks_breached": len(perf),
                        "min_auc": float(perf.auc.min()),
                        "below_gate": bool(perf.reason.isin(["confidently_below_gate", "persistently_below_gate"]).any()),
                        "latest_window_degraded": bool(len(perf)) and str(perf.window_start.max())[:10] == latest_week,
                        "reasons": sorted(set(perf.reason)),
                        "coincident_drift": coincident,
                        "model_version": str(perf.model_version.iloc[0]),
                    },
                )
            )
        if len(shift):
            out.append(
                Finding(
                    key,
                    "input_drift",
                    sc.drift_feature,
                    f"{sc.title}: input distribution shift on {sc.drift_feature} for {len(shift)} week(s) - investigate",
                    {
                        "feature": sc.drift_feature,
                        "weeks": len(shift),
                        "max_psi": float(shift.psi.max()),
                        "since": str(shift.window_start.min())[:10],
                        "coincides_with_degradation": coincident,
                    },
                )
            )
        fair = d.get("fairness", pd.DataFrame())
        if len(fair):
            for attr, grp in fair[fair.status == "fail"].groupby("attribute"):
                # headline the group with the largest disparity, not merely the first failing row
                severity_of = grp.fpr_gap.abs().fillna(0) + (grp.selection_ratio.fillna(1) - 1).abs()
                worst = grp.loc[severity_of.idxmax()]
                out.append(
                    Finding(
                        key,
                        "fairness_disparity",
                        attr,
                        f"{sc.title}: group disparity by {attr} ({', '.join(grp.group_value.astype(str))})",
                        {
                            "attribute": attr,
                            "groups": grp.group_value.astype(str).tolist(),
                            "reference_group": str(worst.reference_group),
                            "fpr_gap": None if pd.isna(worst.fpr_gap) else float(worst.fpr_gap),
                            "selection_ratio": None if pd.isna(worst.selection_ratio) else float(worst.selection_ratio),
                            "reasons": grp.reasons.tolist(),
                            "coincides_with_shift": bool(len(shift)),
                            "shift_feature": sc.drift_feature,
                        },
                    )
                )
        anomalies = d.get("volume_anomalies", pd.DataFrame())
        if len(anomalies):
            out.append(
                Finding(
                    key,
                    "ingestion_anomaly",
                    "daily_volume",
                    f"{sc.title}: ingestion volume anomaly ({len(anomalies)} day(s))",
                    {"days": [str(x)[:10] for x in anomalies.day], "max_z": float(anomalies.z_score.max())},
                )
            )
    if quality is not None and len(quality):
        bad = quality[(quality.dimension == "consistency") & (quality.status == "fail")]
        for r in bad.to_dict("records"):
            title = SCENARIOS[r["scenario"]].title
            if "prediction_entity_exists" in r["check_name"]:
                # Orphaned predictions: evidence = the orphaned IDs themselves (federated pg x lake check).
                sample = details.get(r["scenario"], {}).get("orphan_predictions", pd.DataFrame())
                ids = sample["entity_id"].astype(str).tolist() if "entity_id" in sample else []
                kind, what = "orphaned_predictions", "prediction(s) reference records missing from the system of record"
            else:
                # Any other referential control (e.g. unit_in_master_data) is a master-data gap - different
                # evidence, different remediation. Never mix in the orphaned-prediction IDs.
                ids, kind, what = [], "master_data_gap", f"record(s) fail {r['check_name']}"
            out.append(
                Finding(
                    r["scenario"],
                    "data_integrity",
                    r["check_name"],
                    f"{title}: {int(r['failed_rows'])} {what}",
                    {"kind": kind, "check": r["check_name"], "failed_rows": int(r["failed_rows"]),
                     "rows_checked": int(r["rows_checked"]), "sample_ids": ids},
                )
            )
    for key, card in (cards or {}).items():
        if not card["release_gate"]["passed"]:
            out.append(
                Finding(
                    key,
                    "model_deterioration",
                    f"{key}-release-gate",  # distinct from weekly degradation so neither overwrites the other
                    f"{SCENARIOS[key].title}: release gate failed",
                    {
                        "below_gate": True,
                        "release_blocked": True,
                        "coincident_drift": False,
                        "min_auc": card["holdout_metrics"]["auc"],
                        "weeks_breached": 0,
                        "model_version": card["model_version"],
                    },
                )
            )
    return out


# =========================================================================== determination
@dataclass
class Determination:
    pathway: str
    severity: str
    authority: dict
    contain_days: int
    correct_days: int
    recommendations: dict  # stage_key -> {"option": id, "rationale": str}
    rationale: list[str]
    depends_on: list[str]  # fingerprints


def _pathway_for(f: Finding) -> str:
    for key, pw in config()["pathways"].items():
        if pw["finding"] == f.finding_type and f.scenario in pw["scenarios"]:
            return key
    raise LookupError(f"no pathway for {f.finding_type} in {f.scenario}")


def determine(f: Finding, all_findings: list[Finding] | None = None) -> Determination:
    """Rules that decide pathway, severity, decision authority and recommended options - with reasons."""
    tier = scenario_policy(f.scenario)["risk_tier"]
    ev, why, rec = f.evidence, [], {}
    gate = policies()["model_gate"]

    if f.finding_type == "recurring_defect":
        mult = ev["multiple"]
        severity = "critical" if mult >= 4 or (mult >= 3 and tier == "high") else "serious"
        why.append(f"Rolling 4-week rate is {mult:.1f}x the enterprise baseline ({tier}-risk scenario).")
        full = mult >= 3
        rec["contain"] = {
            "option": "full_containment" if full else "tightened",
            "rationale": f"{'≥' if full else '<'} 3x baseline: "
            + (
                "contain every open case/lot until root cause is known."
                if full
                else "proportionate tightened controls are sufficient."
            ),
        }
    elif f.finding_type == "model_deterioration":
        severity = "critical" if tier == "high" and ev.get("below_gate") else "serious"
        why.append(
            f"Lowest weekly AUC {ev['min_auc']:.2f} vs gate {gate['min_auc']:.2f} over "
            f"{ev['weeks_breached']} week(s); scenario tier is {tier}."
        )
        rec["contain"] = (
            {
                "option": "route_all_to_review",
                "rationale": "High-risk use case: no automated clearance while the model is under review.",
            }
            if tier == "high"
            else {
                "option": "raise_threshold",
                "rationale": "Limited-risk use case: widen the human-review net rather than stop the model.",
            }
        )
        if ev.get("coincident_drift"):
            rec["diagnose"] = {
                "option": "data_issue",
                "rationale": "Deterioration coincides with a population shift on a monitored input - "
                "fix the source before retraining, or the model will learn the defect.",
            }
        else:
            rec["diagnose"] = {
                "option": "concept_drift",
                "rationale": "No input drift detected - the outcome relationship has likely changed; retrain.",
            }
    elif f.finding_type == "input_drift":
        # A shift alone is an investigation (watch); it is serious only when outcome data show degradation too.
        severity = "serious" if ev.get("coincides_with_degradation") else "watch"
        why.append("Distribution shift is not by itself evidence of model failure; "
                   + ("it coincides with evidenced performance degradation." if severity == "serious"
                      else "no performance degradation has been evidenced on labelled outcomes."))
        why.append(f"PSI {ev['max_psi']:.2f} on {ev['feature']} for {ev['weeks']} week(s) since {ev['since']}.")
        step = ev["max_psi"] > 1.0
        rec["reconcile"] = {
            "option": "fix_upstream" if step else "accept_new_baseline",
            "rationale": "An abrupt step change (PSI > 1.0) is the signature of a measurement or coding change, "
            "not real-world change."
            if step
            else "Gradual shift consistent with a genuine population change.",
        }
    elif f.finding_type == "data_integrity":
        severity = "critical" if tier == "high" else "serious"
        if ev.get("kind") == "master_data_gap":
            why.append(f"{ev['failed_rows']} record(s) reference units missing from governed master data ({ev['check']}).")
            rec["reconcile"] = {"option": "master_data_gap",
                                "rationale": "The records are valid but their unit is not registered: fix master data, "
                                             "do not void or re-score anything."}
        else:
            why.append(f"{ev['failed_rows']} prediction(s) reference records missing from the system of record "
                       "(federated pg × lake control).")
            tombstoned = bool(ev.get("sample_ids")) and all("PURGED" in i for i in ev["sample_ids"])
            rec["reconcile"] = (
                {"option": "purged_legitimately",
                 "rationale": "Every orphaned ID carries the retention-purge tombstone - void the predictions."}
                if tombstoned else
                {"option": "lost_in_pipeline",
                 "rationale": "No purge tombstone on the orphaned IDs - treat as pipeline loss, restore and re-score."}
            )
    elif f.finding_type == "fairness_disparity":
        severity = "critical" if tier == "high" else "serious"
        why.append(f"Disparity by {ev['attribute']} for {', '.join(ev['groups'])} vs {ev['reference_group']}, "
                   "outside tolerance with a multiple-comparison-corrected interval excluding parity.")
        rec["contain"] = {"option": "route_group_to_review",
                          "rationale": "Stop automated outcomes for the affected group while the cause is established; "
                                       "human review applies the same criteria to everyone."}
        rec["diagnose"] = (
            {"option": "measurement_bias",
             "rationale": f"The disparity appeared with a distribution shift on {ev['shift_feature']}; an input "
                          "measured differently for one group is the most likely mechanism."}
            if ev.get("coincides_with_shift") else
            {"option": "representation",
             "rationale": "No coincident input shift: check group representation and label quality first."})
    else:  # ingestion_anomaly
        severity = "watch"
        why.append(f"Daily volume z-score up to {ev['max_z']:.1f} on {', '.join(ev['days'])}.")
        rec["triage"] = {
            "option": "replay",
            "rationale": "Spike is a multiple of normal daily volume with repeated "
            "payloads - consistent with a replayed batch.",
        }

    auth_cfg = config()["authority"]
    if severity == "critical" and tier == "high":
        authority = auth_cfg["critical_high_tier"]
    elif severity == "critical":
        authority = auth_cfg["critical"]
    else:
        authority = auth_cfg["default"]
    why.append(f"Severity {severity}; closure requires sign-off by {authority['body']}.")

    depends = []
    if f.finding_type == "model_deterioration" and ev.get("coincident_drift") and all_findings:
        depends = [x.fingerprint for x in all_findings if x.scenario == f.scenario and x.finding_type == "input_drift"]
        if depends:
            why.append("Model remediation is sequenced after the upstream data reconciliation it depends on.")

    sla = config()["sla"][severity]
    return Determination(_pathway_for(f), severity, dict(authority), sla["contain"], sla["correct"], rec, why, depends)


# =========================================================================== issue register
SCHEMA = """
CREATE TABLE IF NOT EXISTS issues (
  issue_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, scenario TEXT NOT NULL, finding_type TEXT NOT NULL,
  subject TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, pathway TEXT NOT NULL, stage_key TEXT NOT NULL,
  status TEXT NOT NULL, authority_body TEXT NOT NULL, authority_action TEXT NOT NULL, escalated INTEGER NOT NULL DEFAULT 0,
  opened_at TEXT NOT NULL, stage_started_at TEXT NOT NULL, contain_due TEXT NOT NULL, correct_due TEXT NOT NULL,
  closed_at TEXT, occurrences INTEGER NOT NULL DEFAULT 1, evidence TEXT NOT NULL, determination TEXT NOT NULL,
  depends_on TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS issue_decisions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, issue_id TEXT NOT NULL, stage_key TEXT NOT NULL, option_id TEXT NOT NULL,
  next TEXT NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL, rationale TEXT NOT NULL, followed_recommendation INTEGER,
  decided_at TEXT NOT NULL
);
"""


def _ts(at: datetime | None) -> str:
    return (at or datetime.now(UTC)).replace(microsecond=0).isoformat()


class Registry:
    """Issue lifecycle stored next to the audit ledger; every transition is audited."""

    def __init__(self, ledger: Ledger):
        self.ledger = ledger
        self.db = ledger.db
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------------ intake
    def intake(self, findings: list[Finding], at: datetime | None = None) -> list[dict]:
        """Open an issue per new finding; refresh evidence on recurrences. Idempotent across runs and safe
        across processes: lookup, ID allocation and insert happen under the database write lock."""
        out = []
        for f in findings:
            det = determine(f, findings)
            with self.ledger.transaction():
                row = self.db.execute(
                    "SELECT * FROM issues WHERE fingerprint=? AND status NOT IN ('resolved','accepted_risk')",
                    (f.fingerprint,),
                ).fetchone()
                if row:
                    self.db.execute(
                        "UPDATE issues SET occurrences=occurrences+1, evidence=? WHERE issue_id=?",
                        (json.dumps(f.evidence, default=str), row["issue_id"]),
                    )
                    iid = row["issue_id"]
                else:
                    opened = at or datetime.now(UTC)
                    pw = pathway(det.pathway)
                    n = self.db.execute(
                        "SELECT COALESCE(MAX(CAST(substr(issue_id, 5) AS INTEGER)), 0) + 1 FROM issues"
                    ).fetchone()[0]
                    iid = f"ISS-{n:04d}"
                    self.db.execute(
                        "INSERT INTO issues (issue_id, fingerprint, scenario, finding_type, subject, title, severity,"
                        " pathway, stage_key, status, authority_body, authority_action, opened_at, stage_started_at,"
                        " contain_due, correct_due, evidence, determination, depends_on)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            iid, f.fingerprint, f.scenario, f.finding_type, f.subject, f.title, det.severity, det.pathway,
                            pw["stages"][0]["key"], "open", det.authority["body"], det.authority["action"],
                            _ts(opened), _ts(opened),
                            (opened + timedelta(days=det.contain_days)).date().isoformat(),
                            (opened + timedelta(days=det.correct_days)).date().isoformat(),
                            json.dumps(f.evidence, default=str), json.dumps(asdict(det)), json.dumps(det.depends_on),
                        ),
                    )
                    self.ledger.record(
                        "resolution-engine", "service", "issue.opened", f.scenario, iid,
                        {"pathway": det.pathway, "severity": det.severity, "authority": det.authority["body"],
                         "rationale": det.rationale},
                    )
            out.append(self.issue(iid))
        return out

    # ------------------------------------------------------------------ decisions
    def decide(
        self,
        issue_id: str,
        actor: str,
        role: str,
        allowed: list[str],
        option_id: str,
        rationale: str,
        at: datetime | None = None,
    ) -> dict:
        if len(rationale.strip()) < 10:
            raise GovernanceError("a rationale of at least 10 characters is required for the audit record")
        with self.ledger.transaction():  # read-check-write atomically; see the guarded UPDATEs below
            iss = self.issue(issue_id)
            if iss["status"] in TERMINAL:
                raise GovernanceError(f"issue already {iss['status']}")
            st = iss["current_stage"]
            opt = next((o for o in st["options"] if o["id"] == option_id), None)
            if opt is None:
                raise GovernanceError(
                    f"'{option_id}' is not an option at stage '{st['key']}': {[o['id'] for o in st['options']]}"
                )
            need = iss["authority_action"] if st["owner"] == "@authority" else "resolve"
            if need not in allowed:
                raise PermissionError(
                    f"stage '{st['key']}' requires the '{need}' permission ({iss['authority_body']})"
                    if need != "resolve"
                    else f"role '{role}' is not permitted to 'resolve'"
                )
            if st["owner"] == "@authority" and iss["decisions"] and iss["decisions"][-1]["actor"] == actor:
                raise GovernanceError(
                    "segregation of duties: closure must be signed off by someone other than "
                    "the person who made the preceding decision"
                )
            now = at or datetime.now(UTC)
            recommended = iss["determination"]["recommendations"].get(st["key"], {}).get("option")
            nxt = opt["next"]
            guard = " AND stage_key=? AND status NOT IN ('resolved','accepted_risk')"  # constant; values are bound
            if nxt in TERMINAL:
                # bandit B608: constant guard clause; values are bound
                cur = self.db.execute("UPDATE issues SET status=?, closed_at=? WHERE issue_id=?" + guard,  # nosec B608
                                      (nxt, _ts(now), issue_id, st["key"]))
            elif nxt == "escalate":
                body = config()["authority"][
                    "critical_high_tier" if scenario_policy(iss["scenario"])["risk_tier"] == "high" else "critical"
                ]
                # Escalation tightens the deadlines to the critical SLA (never loosens them).
                sla = config()["sla"]["critical"]
                contain = min(iss["contain_due"], (now + timedelta(days=sla["contain"])).date().isoformat())
                correct = min(iss["correct_due"], (now + timedelta(days=sla["correct"])).date().isoformat())
                cur = self.db.execute(
                    "UPDATE issues SET escalated=1, severity='critical', authority_body=?, authority_action=?,"  # nosec B608
                    " contain_due=?, correct_due=?, status='in_progress' WHERE issue_id=?" + guard,
                    (body["body"], body["action"], contain, correct, issue_id, st["key"]),
                )
            else:
                cur = self.db.execute(
                    "UPDATE issues SET stage_key=?, stage_started_at=?, status='in_progress' WHERE issue_id=?" + guard,  # nosec B608
                    (nxt, _ts(now), issue_id, st["key"]),
                )
            if cur.rowcount != 1:
                raise GovernanceError("issue was changed concurrently; reload and decide again")
            self.db.execute(
                "INSERT INTO issue_decisions (issue_id, stage_key, option_id, next, actor, role, rationale,"
                " followed_recommendation, decided_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (issue_id, st["key"], option_id, nxt, actor, role, rationale,
                 None if recommended is None else int(recommended == option_id), _ts(now)),
            )
            self.ledger.record(
                actor, role, "issue.escalated" if nxt == "escalate" else "issue.decision", iss["scenario"], issue_id,
                {"stage": st["key"], "option": option_id, "next": nxt, "rationale": rationale, "recommended": recommended},
            )
        return self.issue(issue_id)

    # ------------------------------------------------------------------ reads
    def issue(self, issue_id: str) -> dict:
        row = self.db.execute("SELECT * FROM issues WHERE issue_id=?", (issue_id,)).fetchone()
        if row is None:
            raise KeyError(issue_id)
        d = dict(row)
        for k in ("evidence", "determination", "depends_on"):
            d[k] = json.loads(d[k])
        pw = pathway(d["pathway"])
        d["pathway_title"] = pw["title"]
        d["current_stage"] = stage(pw, d["stage_key"])
        d["decisions"] = [
            dict(r) for r in self.db.execute("SELECT * FROM issue_decisions WHERE issue_id=? ORDER BY seq", (issue_id,))
        ]
        return d

    def issues(self, status: str | None = None, scenario: str | None = None) -> list[dict]:
        sql, args = "SELECT issue_id FROM issues WHERE 1=1", []
        if status == "active":
            sql += " AND status NOT IN ('resolved','accepted_risk')"
        elif status:
            sql, args = sql + " AND status=?", [*args, status]
        if scenario:
            sql, args = sql + " AND scenario=?", [*args, scenario]
        items = [self.issue(r[0]) for r in self.db.execute(sql, args)]
        return sorted(items, key=lambda i: (SEVERITY_ORDER[i["severity"]], i["correct_due"], i["issue_id"]))


# =========================================================================== roadmap
def _d(s: str) -> date:
    return datetime.fromisoformat(s).date()


def _plan_path(pw: dict, start_key: str, recs: dict) -> list[dict]:
    """Forward path from a stage: follow the recommended option, else the first forward-moving option."""
    keys = [s["key"] for s in pw["stages"]]
    path, cur, seen = [], start_key, set()
    while cur in keys and cur not in seen:
        seen.add(cur)
        st = stage(pw, cur)
        path.append(st)
        rec = recs.get(cur, {}).get("option")
        opts = st["options"]
        chosen = (
            next((o for o in opts if o["id"] == rec), None)
            or next((o for o in opts if o["next"] in keys and keys.index(o["next"]) > keys.index(cur)), None)
            or next((o for o in opts if o["next"] in TERMINAL), opts[0])
        )
        cur = chosen["next"]
    return path


def issue_roadmap(iss: dict, as_of: date, phase_floor: dict[str, date] | None = None) -> dict:
    pw = pathway(iss["pathway"])
    recs = iss["determination"]["recommendations"]
    items, cursor = [], _d(iss["opened_at"])
    for dec in iss["decisions"]:
        st = stage(pw, dec["stage_key"])
        end = _d(dec["decided_at"])
        items.append(
            {
                "stage": st["key"],
                "name": st["name"],
                "phase": st["phase"],
                "start": cursor,
                "end": max(end, cursor),
                "state": "done",
                "owner": _owner(st, iss),
                "decision": st["decision"],
                "chosen": dec["option_id"],
            }
        )
        cursor = max(end, cursor)
    if iss["status"] not in TERMINAL:
        cursor = max(cursor, _d(iss["stage_started_at"]))
        for i, st in enumerate(_plan_path(pw, iss["stage_key"], recs)):
            start = cursor
            if phase_floor and st["phase"] in phase_floor and i > 0:
                start = max(start, phase_floor[st["phase"]])
            end = start + timedelta(days=st["days"])
            overdue = 0
            if i == 0 and end < as_of:  # current stage already past its plan -> re-forecast from today
                overdue = (as_of - end).days
                end = as_of + timedelta(days=1)
            rec = recs.get(st["key"])
            items.append(
                {
                    "stage": st["key"],
                    "name": st["name"],
                    "phase": st["phase"],
                    "start": start,
                    "end": end,
                    "state": "current" if i == 0 else "planned",
                    "owner": _owner(st, iss),
                    "decision": st["decision"],
                    "options": [o["label"] for o in st["options"]],
                    "recommended": next((o["label"] for o in st["options"] if rec and o["id"] == rec["option"]), None),
                    "recommendation_rationale": rec["rationale"] if rec else None,
                    "overdue_days": overdue,
                }
            )
            cursor = end
    finish = items[-1]["end"] if items else as_of
    corrected = max((x["end"] for x in items if x["phase"] != "assure"), default=finish)
    due = _d(iss["correct_due"])
    cur = next((x for x in items if x["state"] == "current"), None)
    return {
        "issue_id": iss["issue_id"],
        "subject": iss["subject"],
        "title": iss["title"],
        "scenario": iss["scenario"],
        "severity": iss["severity"],
        "status": iss["status"],
        "pathway": iss["pathway_title"],
        "authority": iss["authority_body"],
        "escalated": bool(iss["escalated"]),
        "opened": _d(iss["opened_at"]),
        "contain_due": _d(iss["contain_due"]),
        "correct_due": due,
        "forecast_corrected": corrected,
        "forecast_completion": finish,
        "schedule": "closed" if iss["status"] in TERMINAL else ("on_track" if corrected <= due else "at_risk"),
        "days_late": max(0, (corrected - due).days),
        "depends_on": iss["depends_on"],
        "next_decision": None
        if cur is None
        else {
            "stage": cur["name"],
            "question": cur["decision"],
            "owner": cur["owner"],
            "due": cur["end"],
            "options": cur["options"],
            "recommended": cur["recommended"],
            "overdue_days": cur["overdue_days"],
            "rationale": cur["recommendation_rationale"] or iss["determination"]["rationale"][0],
        },
        "why": iss["determination"]["rationale"],
        "items": items,
    }


def _owner(st: dict, iss: dict) -> str:
    return iss["authority_body"] if st["owner"] == "@authority" else st["owner"]


def build_roadmap(registry: Registry, as_of: date | None = None) -> dict:
    as_of = as_of or datetime.now(UTC).date()
    active = registry.issues("active")
    by_fp = {i["fingerprint"]: i for i in active}
    first = {i["issue_id"]: issue_roadmap(i, as_of) for i in active}
    rows = []
    for iss in active:  # dependency: dependent's prevent/assure work starts after the dependency's correct phase ends
        floor = None
        for fp in iss["depends_on"]:
            if fp in by_fp:
                dep = first[by_fp[fp]["issue_id"]]
                ends = [x["end"] for x in dep["items"] if x["phase"] == "correct"]
                if ends:
                    floor = {"prevent": max(ends), "assure": max(ends)}
        rows.append(issue_roadmap(iss, as_of, floor) if floor else first[iss["issue_id"]])
    rows.sort(key=lambda r: (SEVERITY_ORDER[r["severity"]], r["correct_due"]))
    horizon = {"0-30 days": [], "31-60 days": [], "61-90 days": [], "beyond 90 days": []}
    for r in rows:
        for it in r["items"]:
            if it["state"] == "done":
                continue
            delta = (it["end"] - as_of).days
            bucket = (
                "0-30 days"
                if delta <= 30
                else "31-60 days"
                if delta <= 60
                else "61-90 days"
                if delta <= 90
                else "beyond 90 days"
            )
            horizon[bucket].append(
                {
                    "issue_id": r["issue_id"],
                    "milestone": it["name"],
                    "phase": it["phase"],
                    "owner": it["owner"],
                    "due": it["end"],
                }
            )
    decided = [d for i in registry.issues() for d in i["decisions"]]
    followed = [d["followed_recommendation"] for d in decided if d["followed_recommendation"] is not None]
    return {
        "as_of": as_of,
        "phases": config()["phases"],
        "issues": rows,
        "horizon": horizon,
        "summary": {
            "active": len(rows),
            "by_severity": {s: sum(r["severity"] == s for r in rows) for s in SEVERITY_ORDER},
            "decisions_due_7d": sum(1 for r in rows if r["next_decision"] and (r["next_decision"]["due"] - as_of).days <= 7),
            "at_risk": sum(r["schedule"] == "at_risk" for r in rows),
            "escalated": sum(r["escalated"] for r in rows),
            "overdue_decisions": sum(1 for r in rows if r["next_decision"] and r["next_decision"]["overdue_days"] > 0),
            "containment_overdue": sum(
                1
                for r in rows
                if r["contain_due"] < as_of
                and r["items"]
                and next(x for x in r["items"] if x["state"] != "done")["phase"] == "contain"
            ),
            "exec_signoffs": sum(r["authority"] != config()["authority"]["default"]["body"] for r in rows),
            "closed": sum(i["status"] in TERMINAL for i in registry.issues()),
            "recommendation_adoption": round(sum(followed) / len(followed), 2) if followed else None,
        },
    }


def roadmap_frame(rm: dict) -> pd.DataFrame:
    """Flat stage-level table for the lake (queryable from Trino / Superset)."""
    rows = []
    for r in rm["issues"]:
        for it in r["items"]:
            rows.append(
                {
                    "as_of": rm["as_of"],
                    "issue_id": r["issue_id"],
                    "subject": r["subject"],
                    "scenario": r["scenario"],
                    "severity": r["severity"],
                    "pathway": r["pathway"],
                    "authority": r["authority"],
                    "schedule": r["schedule"],
                    "correct_due": r["correct_due"],
                    "stage": it["stage"],
                    "stage_name": it["name"],
                    "phase": it["phase"],
                    "owner": it["owner"],
                    "state": it["state"],
                    "start_date": it["start"],
                    "end_date": it["end"],
                }
            )
    return pd.DataFrame(rows)


# =========================================================================== executive brief
def executive_brief(rm: dict) -> str:
    s, labels = rm["summary"], rm["phases"]["labels"]
    L = [
        f"# Executive brief: risk resolution roadmap ({rm['as_of']})",
        "",
        f"**{s['active']} active issues**: {s['by_severity']['critical']} critical, {s['by_severity']['serious']} serious, "
        f"{s['by_severity']['watch']} watch. **{s['decisions_due_7d']} decisions are due within 7 days**; "
        f"{s['overdue_decisions']} are already overdue, including {s['containment_overdue']} issue(s) "
        f"still uncontained past their containment SLA. "
        f"{s['at_risk']} issue(s) are forecast to miss their corrective-action SLA; "
        f"{s['exec_signoffs']} require executive sign-off to close.",
        "",
        "## Decisions required",
        "",
        "| Issue | Severity | Decision | Owner | Due | Recommended | Why |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rm["issues"]:
        nd = r["next_decision"]
        if nd:
            due = f"{nd['due']} (**overdue {nd['overdue_days']}d**)" if nd["overdue_days"] else str(nd["due"])
            L.append(
                f"| {r['issue_id']}: {r['title']} | {r['severity']} | {nd['question']} | {nd['owner']} | {due} | "
                f"{nd['recommended'] or '-'} | {nd['rationale'] or '-'} |"
            )
    L += ["", "## Implementation roadmap", ""]
    for bucket, ms in rm["horizon"].items():
        if not ms:
            continue
        L.append(f"**{bucket}**")
        L.append("")
        for m in sorted(ms, key=lambda m: m["due"]):
            L.append(f"- {m['due']} · {m['issue_id']} · {labels[m['phase']]}: {m['milestone']} ({m['owner']})")
        L.append("")
    L += ["## Decision pathways", ""]
    for r in rm["issues"]:
        chain = " → ".join(
            ("✔ " if it["state"] == "done" else "▶ " if it["state"] == "current" else "") + it["name"] for it in r["items"]
        )
        L += [
            f"### {r['issue_id']} · {r['title']}",
            f"*Pathway:* {r['pathway']} · *Closure authority:* {r['authority']} · "
            f"*Corrective action due:* {r['correct_due']}, forecast {r['forecast_corrected']} "
            f"({r['schedule'].replace('_', ' ')}) · *Forecast closure:* {r['forecast_completion']}",
            "",
            f"{chain}",
            "",
            *[f"- {w}" for w in r["why"]],
            "",
        ]
    L += [
        "---",
        "Generated by the AI Quality Fabric resolution engine from policy `config/pathways.toml`. "
        "Every decision above is recorded in the hash-chained audit ledger.",
    ]
    return "\n".join(L) + "\n"


def write_outputs(rm: dict, reports_dir: Path) -> dict[str, Path]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    paths = {"brief": reports_dir / "executive_brief.md", "json": reports_dir / "resolution_roadmap.json"}
    paths["brief"].write_text(executive_brief(rm))
    paths["json"].write_text(json.dumps(rm, indent=2, default=str))
    return paths


# =========================================================================== documentation (generated from policy)
def pathways_markdown() -> str:
    """Every pathway as a rendered SVG (scripts/render_diagrams.py) plus its Mermaid source, generated from
    config/pathways.toml (kept in sync by tests and the CI drift check)."""
    cfg = config()
    sla = cfg["sla"]
    out = [
        "# Decision pathways to resolution",
        "",
        "<!-- GENERATED by `aiqf render-sql` from config/pathways.toml - do not edit by hand. -->",
        "",
        "Every finding raised by the quality layer is assigned one of these pathways by the rules in "
        "`src/aiqf/resolution.py::determine`, together with a severity, a closure authority, SLAs and a recommended "
        "option for each decision, with the reason for it. Decisions are recorded through `POST /v1/issues/{id}/decisions` "
        "or the review console, enforced by role, and written to the hash-chained audit ledger.",
        "",
        "## Severity, SLA and closure authority",
        "",
        "| Severity | Containment due | Corrective action due | Closure authority |",
        "|---|---|---|---|",
    ]
    auth = cfg["authority"]
    out += [
        f"| critical (high-risk scenario) | {sla['critical']['contain']} days | {sla['critical']['correct']} days | "
        f"{auth['critical_high_tier']['body']} (`{auth['critical_high_tier']['action']}`) |",
        f"| critical | {sla['critical']['contain']} days | {sla['critical']['correct']} days | "
        f"{auth['critical']['body']} (`{auth['critical']['action']}`) |",
        f"| serious | {sla['serious']['contain']} days | {sla['serious']['correct']} days | "
        f"{auth['default']['body']} (`{auth['default']['action']}`) |",
        f"| watch | {sla['watch']['contain']} days | {sla['watch']['correct']} days | "
        f"{auth['default']['body']} (`{auth['default']['action']}`) |",
        "",
        "Closure sign-off must come from someone other than the person who made the preceding decision.",
        "",
    ]
    labels = cfg["phases"]["labels"]
    terminal = {"resolved": "RESOLVED", "accepted_risk": "ACCEPTED", "escalate": "ESCALATE"}
    for key, pw in cfg["pathways"].items():
        out += [f"## {pw['title']}", "", f"Finding: `{pw['finding']}` · Scenarios: {', '.join(pw['scenarios'])}", "",
                f"![{pw['title']}](../img/pathways/{key}.svg)", "",
                "<details><summary>Mermaid source (same graph)</summary>", "",
                "```mermaid", "flowchart LR"]
        for st in pw["stages"]:
            owner = "closure authority" if st["owner"] == "@authority" else st["owner"]
            out.append(f'  {st["key"]}["{labels[st["phase"]]}: {st["name"]}<br/><i>{owner} · {st["days"]}d</i>"]')
        for st in pw["stages"]:
            for o in st["options"]:
                target = terminal.get(o["next"], o["next"])
                out.append(f"  {st['key']} -- {o['id']} --> {target}")
        nexts = {o["next"] for s in pw["stages"] for o in s["options"]}
        if "resolved" in nexts:
            out.append('  RESOLVED(["Resolved"])')
        if "accepted_risk" in nexts:
            out.append('  ACCEPTED(["Residual risk accepted"])')
        if "escalate" in nexts:
            out.append('  ESCALATE{{"Escalate: severity → critical, authority raised"}}')
        out += ["```", "", "</details>", ""]
        out += ["| Stage | Phase | Owner | Days | Decision | Options → next |", "|---|---|---|---|---|---|"]
        for st in pw["stages"]:
            opts = "<br>".join(f"`{o['id']}` → {o['next']}" for o in st["options"])
            owner = "closure authority" if st["owner"] == "@authority" else st["owner"]
            out.append(f"| {st['name']} | {labels[st['phase']]} | {owner} | {st['days']} | {st['decision']} | {opts} |")
        out.append("")
    return "\n".join(out)
