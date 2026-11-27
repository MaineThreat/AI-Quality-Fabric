import json
import sqlite3

import pytest

from aiqf.governance.evidence import build_evidence_pack
from aiqf.governance.ledger import GovernanceError, Ledger


def test_hash_chain_verifies_and_detects_tampering(tmp_path):
    led = Ledger(tmp_path / "l.db")
    for i in range(5):
        led.record("svc", "service", "prediction.made", "finance", f"t{i}", {"score": i / 10})
    assert led.verify() == {"valid": True, "events": 5, "head_hash": led.verify()["head_hash"]}

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        led.db.execute("UPDATE audit_events SET actor='mallory' WHERE seq=3")
    # a privileged attacker drops the trigger and edits history -> chain breaks at that row
    led.db.execute("DROP TRIGGER audit_no_update")
    led.db.execute("""UPDATE audit_events SET payload='{"score": 0.0}' WHERE seq=3""")
    led.db.commit()
    v = led.verify()
    assert v["valid"] is False and v["broken_at_seq"] == 3


def test_approval_workflow_controls():
    led = Ledger()
    rid = led.request_approval("healthcare", "E1", "m1", 0.91, "analyst.jones")
    with pytest.raises(GovernanceError, match="segregation of duties"):
        led.decide(rid, "analyst.jones", "approved", "looks right to me")
    with pytest.raises(GovernanceError, match="rationale"):
        led.decide(rid, "dr.ortiz", "approved", "ok")
    done = led.decide(rid, "dr.ortiz", "rejected", "Score driven by stale comorbidity coding.")
    assert done["status"] == "rejected" and done["reviewer"] == "dr.ortiz"
    with pytest.raises(GovernanceError, match="already rejected"):
        led.decide(rid, "rn.chen", "approved", "second opinion overrides")
    actions = led.events()["action"].tolist()
    assert actions[0] == "approval.rejected" and "approval.requested" in actions
    assert led.verify()["valid"]


def test_evidence_pack_traces_decision_to_policy(platform):
    import pandas as pd

    led = Ledger(platform["ledger"])
    dq = pd.read_parquet(platform["data"] / "lake" / "quality_results")
    pack = build_evidence_pack("finance", led, platform["models"], dq)
    assert pack["audit_trail"]["valid"]
    assert pack["model"]["release_gate"]["passed"]
    assert len(pack["policy"]["policy_file_sha256"]) == 64
    assert pack["human_oversight"]["requests"] > 0
    assert any("federated" in f["check_name"] for f in pack["data_quality"]["failures"])
    json.dumps(pack, default=str)  # serialisable for auditors


# ---------------------------------------------------------------- concurrency (assurance review findings)
def test_two_writers_on_one_database_keep_the_chain_intact(tmp_path):
    """API and Airflow share governance.db: concurrent writers must never fork the hash chain."""
    import threading

    path = tmp_path / "shared.db"
    a, b = Ledger(path), Ledger(path)  # two independent connections, as two processes would have
    barrier = threading.Barrier(2)

    def write(led, who):
        barrier.wait()
        for i in range(60):
            led.record(who, "service", "prediction.made", "finance", f"{who}-{i}", {"i": i})

    threads = [threading.Thread(target=write, args=(a, "api")), threading.Thread(target=write, args=(b, "airflow"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert Ledger(path).verify() == {"valid": True, "events": 120, "head_hash": Ledger(path).verify()["head_hash"]}


def test_an_approval_cannot_be_decided_twice_concurrently(tmp_path):
    import threading

    path = tmp_path / "shared.db"
    rid = Ledger(path).request_approval("healthcare", "E1", "m1", 0.9, "analyst.jones", "analyst")
    barrier, outcomes = threading.Barrier(2), []

    def decide(reviewer, decision):
        led = Ledger(path)
        barrier.wait()
        try:
            outcomes.append(led.decide(rid, reviewer, decision, "independent clinical review done")["status"])
        except GovernanceError as e:
            outcomes.append(f"refused: {e}")

    ts = [threading.Thread(target=decide, args=("dr.ortiz", "approved")),
          threading.Thread(target=decide, args=("rn.chen", "rejected"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(not o.startswith("refused") for o in outcomes) == 1, outcomes
    events = Ledger(path).events()["action"].tolist()
    assert events.count("approval.approved") + events.count("approval.rejected") == 1


def test_roles_are_recorded_as_given():
    led = Ledger()
    rid = led.request_approval("finance", "T1", "m", 0.9, "analyst.jones", "analyst")
    led.decide(rid, "risk.lead", "approved", "verified against the case file", role="executive")
    roles = dict(zip(led.events()["action"], led.events()["role"], strict=True))
    assert roles["approval.requested"] == "analyst" and roles["approval.approved"] == "executive"


def test_only_high_tier_scenarios_have_human_approvals(platform):
    led = Ledger(platform["ledger"])
    assert led.approvals(scenario="manufacturing") == []  # limited tier: flags for inspection, no approver
    assert led.approvals(scenario="healthcare") and led.approvals(scenario="finance")
