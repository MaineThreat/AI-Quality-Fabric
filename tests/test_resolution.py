"""Decision pathway determination, issue lifecycle controls and roadmap scheduling."""

from datetime import UTC, date, datetime, timedelta

import pandas as pd
import pytest

from aiqf import resolution as rs
from aiqf.governance.ledger import GovernanceError, Ledger

ALL = ["read", "resolve", "signoff"]


def rd(scn="healthcare", mult=3.5):
    return rs.Finding(
        scn,
        "recurring_defect",
        "U-1",
        "unit spike",
        {"rate_4w": 0.5 * mult / 3.5, "baseline_rate": 0.5 / 3.5, "multiple": mult, "events_4w": 9, "n_4w": 20},
    )


def md(scn="finance", drift=True):
    return rs.Finding(
        scn,
        "model_deterioration",
        f"{scn}-model",
        "model down",
        {"weeks_breached": 3, "min_auc": 0.6, "below_gate": True, "coincident_drift": drift, "model_version": "m"},
    )


def dr(scn="finance", psi=2.0):
    return rs.Finding(scn, "input_drift", "f", "drift", {"feature": "f", "weeks": 3, "max_psi": psi, "since": "2026-10-01"})


# ------------------------------------------------------------------ policy integrity
def test_every_pathway_is_well_formed():
    cfg = rs.config()
    phases = set(cfg["phases"]["order"])
    for key, pw in cfg["pathways"].items():
        keys = [s["key"] for s in pw["stages"]]
        assert len(keys) == len(set(keys)), key
        assert pw["stages"][-1]["owner"] == "@authority", f"{key} must end in a closure sign-off"
        assert any(o["next"] in rs.TERMINAL for o in pw["stages"][-1]["options"])
        for st in pw["stages"]:
            assert st["phase"] in phases and st["days"] > 0 and st["decision"].endswith("?")
            for o in st["options"]:
                assert o["next"] in {*keys, *rs.TERMINAL, "escalate"}, f"{key}.{st['key']}.{o['id']} -> {o['next']}"


@pytest.mark.parametrize(
    "ftype", ["recurring_defect", "model_deterioration", "input_drift", "data_integrity", "ingestion_anomaly"]
)
@pytest.mark.parametrize("scn", ["healthcare", "finance", "manufacturing"])
def test_every_finding_type_has_a_pathway_in_every_scenario(ftype, scn):
    assert rs._pathway_for(rs.Finding(scn, ftype, "x", "t")) in rs.config()["pathways"]


# ------------------------------------------------------------------ determination rules
def test_recurring_defect_severity_and_containment_follow_evidence():
    hc = rs.determine(rd("healthcare", 3.5))
    assert (hc.pathway, hc.severity) == ("clinical_quality_review", "critical")
    assert hc.authority["body"] == "Executive Risk Committee" and hc.authority["action"] == "signoff"
    assert hc.recommendations["contain"]["option"] == "full_containment"

    mfg = rs.determine(rd("manufacturing", 3.5))  # limited tier: same evidence, lower severity
    assert (mfg.pathway, mfg.severity, mfg.authority["action"]) == ("supplier_capa", "serious", "resolve")
    assert rs.determine(rd("manufacturing", 2.2)).recommendations["contain"]["option"] == "tightened"
    assert rs.determine(rd("manufacturing", 4.5)).severity == "critical"
    assert rs.determine(rd("manufacturing", 4.5)).authority["body"] == "Accountable Executive"


def test_model_diagnosis_recommendation_depends_on_coincident_drift():
    findings = [md(), dr()]
    with_drift = rs.determine(findings[0], findings)
    assert with_drift.recommendations["diagnose"]["option"] == "data_issue"
    assert with_drift.depends_on == ["finance:input_drift:f"]
    assert with_drift.recommendations["contain"]["option"] == "route_all_to_review"  # high tier
    no_drift = rs.determine(md(drift=False))
    assert no_drift.recommendations["diagnose"]["option"] == "concept_drift" and no_drift.depends_on == []
    assert rs.determine(md("manufacturing")).recommendations["contain"]["option"] == "raise_threshold"


def test_shift_alone_is_a_watch_item_but_serious_when_degradation_coincides():
    alone = rs.determine(dr())
    assert alone.severity == "watch" and any("not by itself evidence" in w for w in alone.rationale)
    ev = {"feature": "f", "weeks": 3, "max_psi": 2.0, "since": "2026-10-01", "coincides_with_degradation": True}
    linked = rs.Finding("finance", "input_drift", "f", "drift", ev)
    assert rs.determine(linked).severity == "serious"


def test_drift_and_integrity_recommendations():
    assert rs.determine(dr(psi=2.0)).recommendations["reconcile"]["option"] == "fix_upstream"
    assert rs.determine(dr(psi=0.4)).recommendations["reconcile"]["option"] == "accept_new_baseline"
    purged = rs.Finding(
        "finance",
        "data_integrity",
        "c",
        "t",
        {"failed_rows": 2, "rows_checked": 9, "sample_ids": ["FI-PURGED-1", "FI-PURGED-2"]},
    )
    lost = rs.Finding("finance", "data_integrity", "c", "t", {"failed_rows": 2, "rows_checked": 9, "sample_ids": ["X1"]})
    assert rs.determine(purged).recommendations["reconcile"]["option"] == "purged_legitimately"
    assert rs.determine(lost).recommendations["reconcile"]["option"] == "lost_in_pipeline"
    assert rs.determine(purged).severity == "critical"


# ------------------------------------------------------------------ lifecycle controls
@pytest.fixture
def reg():
    return rs.Registry(Ledger())


def test_intake_is_idempotent(reg):
    first = reg.intake([rd(), md(), dr()])
    again = reg.intake([rd(), md(), dr()])
    assert [i["issue_id"] for i in first] == [i["issue_id"] for i in again]
    assert all(i["occurrences"] == 2 for i in again)
    assert len(reg.issues()) == 3


def test_decision_controls_and_full_lifecycle(reg):
    iss = reg.intake([rd("healthcare", 3.5)])[0]
    iid = iss["issue_id"]
    with pytest.raises(GovernanceError, match="not an option"):
        reg.decide(iid, "a", "risk_owner", ALL, "teleport", "a reasonable rationale")
    with pytest.raises(GovernanceError, match="rationale"):
        reg.decide(iid, "a", "risk_owner", ALL, "full_containment", "ok")
    with pytest.raises(PermissionError):
        reg.decide(iid, "a", "analyst", ["read", "predict"], "full_containment", "a reasonable rationale")

    for opt in ("full_containment", "process", "implemented", "effective"):
        iss = reg.decide(iid, "quality.lead", "risk_owner", ["read", "resolve"], opt, f"decided {opt} with evidence")
    assert iss["stage_key"] == "signoff"
    # critical + high tier: risk owner cannot close; the same person cannot sign off their own preceding decision
    with pytest.raises(PermissionError, match="signoff"):
        reg.decide(iid, "other.owner", "risk_owner", ["read", "resolve"], "close", "evidence reviewed and accepted")
    with pytest.raises(GovernanceError, match="segregation"):
        reg.decide(iid, "quality.lead", "executive", ALL, "close", "evidence reviewed and accepted")
    done = reg.decide(iid, "cro.adams", "executive", ALL, "close", "evidence reviewed and accepted")
    assert done["status"] == "resolved" and done["closed_at"]
    assert [d["followed_recommendation"] for d in done["decisions"]][0] == 1
    with pytest.raises(GovernanceError, match="already resolved"):
        reg.decide(iid, "cro.adams", "executive", ALL, "close", "second attempt at closing")
    actions = reg.ledger.events()["action"].tolist()
    assert actions.count("issue.decision") == 5 and "issue.opened" in actions
    assert reg.ledger.verify()["valid"]


def test_escalation_raises_severity_and_authority(reg):
    iid = reg.intake([rd("manufacturing", 3.5)])[0]["issue_id"]
    reg.decide(iid, "sqe", "risk_owner", ALL, "tightened", "proportionate containment chosen")
    iss = reg.decide(iid, "sqe", "risk_owner", ALL, "not_confirmed", "supplier evidence is inconclusive")
    assert iss["escalated"] == 1 and iss["severity"] == "critical"
    assert iss["authority_body"] == "Accountable Executive" and iss["stage_key"] == "root_cause"


# ------------------------------------------------------------------ roadmap
def test_roadmap_schedule_overdue_and_dependencies(reg):
    t0 = datetime(2026, 11, 1, tzinfo=UTC)
    reg.intake([md(), dr()], at=t0)
    as_of = date(2026, 11, 20)
    rm = rs.build_roadmap(reg, as_of)
    model = next(r for r in rm["issues"] if r["pathway"].startswith("Model risk"))
    drift = next(r for r in rm["issues"] if r["pathway"].startswith("Data distribution shift"))
    cur = model["items"][0]
    assert cur["state"] == "current" and cur["end"] == as_of + timedelta(days=1)
    assert model["next_decision"]["overdue_days"] == (as_of - (t0.date() + timedelta(days=1))).days
    for a, b in zip(model["items"], model["items"][1:], strict=False):
        assert b["start"] >= a["end"], "stages are sequential"
    drift_correct_end = max(i["end"] for i in drift["items"] if i["phase"] == "correct")
    first_prevent = next(i for i in model["items"] if i["phase"] == "prevent")
    assert first_prevent["start"] >= drift_correct_end, "model fix waits for the data reconciliation"
    assert model["next_decision"]["recommended"].startswith("Suspend auto-clear")
    assert rm["summary"]["containment_overdue"] == 2 and rm["summary"]["overdue_decisions"] == 2
    brief = rs.executive_brief(rm)
    assert "## Decisions required" in brief and "overdue" in brief and "Implementation roadmap" in brief
    frame = rs.roadmap_frame(rm)
    assert {"issue_id", "phase", "start_date", "end_date", "state", "owner"} <= set(frame.columns)


def test_full_build_opens_issues_for_every_planted_problem(platform):
    led = Ledger(platform["ledger"])
    reg = rs.Registry(led)
    issues = reg.issues()
    fps = {i["fingerprint"] for i in issues}
    for scn, unit in (("healthcare", "FAC-007"), ("finance", "MER-007"), ("manufacturing", "SUP-007")):
        assert f"{scn}:recurring_defect:{unit}" in fps
        assert any(fp.startswith(f"{scn}:input_drift:") for fp in fps)
    # Drift is not degradation: every scenario has an injected input shift, but only in healthcare does the shift
    # actually degrade outcomes, so only healthcare gets a model-performance issue.
    assert {fp for fp in fps if ":model_deterioration:" in fp} == {"healthcare:model_deterioration:healthcare-model"}
    shifts = {i["scenario"]: i["severity"] for i in issues if i["finding_type"] == "input_drift"}
    assert shifts == {"healthcare": "serious", "finance": "watch", "manufacturing": "watch"}
    assert [i["scenario"] for i in issues if i["finding_type"] == "data_integrity"] == ["finance"]
    fair = [i for i in issues if i["finding_type"] == "fairness_disparity"]
    assert [(i["scenario"], i["subject"]) for i in fair] == [("finance", "age_band")], "only the planted disparity"
    assert fair[0]["severity"] == "critical"
    assert fair[0]["determination"]["recommendations"]["diagnose"]["option"] == "measurement_bias"
    assert sum(i["status"] == "resolved" for i in issues) == 1
    rm = rs.build_roadmap(reg)
    assert rm["summary"]["recommendation_adoption"] == 0.8  # one owner overrode the recommendation
    assert (platform["reports"] / "executive_brief.md").exists()
    assert led.verify()["valid"]


def test_escalation_tightens_deadlines_to_the_critical_sla(reg):
    t0 = datetime(2026, 11, 1, tzinfo=UTC)
    sup = reg.intake([rd("manufacturing", 2.2)], at=t0)[0]  # serious: 5 / 60 day SLA
    assert sup["severity"] == "serious"
    reg.decide(sup["issue_id"], "sqe", "risk_owner", ALL, "tightened", "tightened sampling agreed", at=t0)
    at = t0 + timedelta(days=3)
    esc = reg.decide(sup["issue_id"], "sqe", "risk_owner", ALL, "not_confirmed", "supplier evidence inconclusive", at=at)
    critical = rs.config()["sla"]["critical"]
    assert esc["severity"] == "critical" and esc["escalated"] == 1
    assert esc["correct_due"] == (at + timedelta(days=critical["correct"])).date().isoformat() < sup["correct_due"]


def test_concurrent_decisions_on_one_stage_are_serialised(tmp_path):
    import threading

    path = tmp_path / "g.db"
    iid = rs.Registry(Ledger(path)).intake([rd("healthcare", 3.5)])[0]["issue_id"]
    barrier, outcomes = threading.Barrier(2), []

    def go(actor, option):
        r = rs.Registry(Ledger(path))
        barrier.wait()
        try:
            outcomes.append(r.decide(iid, actor, "risk_owner", ALL, option, "containment decision recorded")["stage_key"])
        except GovernanceError as e:
            outcomes.append(f"refused: {e}")

    ts = [threading.Thread(target=go, args=("a", "full_containment")), threading.Thread(target=go, args=("b", "tightened"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    decisions = rs.Registry(Ledger(path)).issue(iid)["decisions"]
    # either both succeed sequentially (second acts on the next stage and fails as an invalid option) or one is refused;
    # in no case may two decisions be recorded for the same stage
    assert [d["stage_key"] for d in decisions].count("contain") == 1, (outcomes, decisions)


def test_master_data_gap_is_not_treated_as_orphaned_predictions():
    q = pd.DataFrame([{"scenario": "finance", "dimension": "consistency", "check_name": "unit_in_master_data",
                       "status": "fail", "failed_rows": 4, "rows_checked": 100}])
    details = {"finance": {"orphan_predictions": pd.DataFrame({"entity_id": ["FI-PURGED-1"]})}}
    [f] = rs.extract_findings(q, details)
    assert f.evidence["kind"] == "master_data_gap" and f.evidence["sample_ids"] == []
    det = rs.determine(f)
    assert det.recommendations["reconcile"]["option"] == "master_data_gap"
    assert not any("prediction" in w for w in det.rationale)


def test_gate_failure_and_degradation_are_separate_issues(reg):
    card = {"release_gate": {"passed": False}, "holdout_metrics": {"auc": 0.6}, "model_version": "m"}
    perf = pd.DataFrame({"window_start": ["2026-10-01"], "auc": [0.6], "model_version": ["m"],
                         "reason": ["confidently_below_gate"]})
    findings = rs.extract_findings(pd.DataFrame(), {"healthcare": {"performance_alerts": perf}}, {"healthcare": card})
    issues = reg.intake(findings)
    assert len({i["fingerprint"] for i in issues}) == 2 and all(i["occurrences"] == 1 for i in issues)
