import json

from aiqf import cli


def test_dashboard_and_kpis_written(platform):
    html = (platform["reports"] / "executive_dashboard.html").read_text()
    assert "/*__KPIS__*/null" not in html, "KPI payload must be embedded"
    kpis = json.loads((platform["reports"] / "kpis.json").read_text())
    for s in kpis["scenarios"].values():
        assert 0 < s["events_caught"] <= s["events"] <= s["scored"]
        assert s["routed"] < s["scored"], "review queue must be smaller than total volume"
    assert kpis["audit"]["valid"]
    assert len(list((platform["reports"] / "evidence").glob("evidence_*.json"))) == 3


def test_cli_gate_passes_on_released_models(platform, capsys):
    assert cli.main(["--models", str(platform["models"]), "gate"]) == 0
    assert capsys.readouterr().out.count("PASS") == 3


def test_cli_gate_fails_closed_without_models(tmp_path):
    assert cli.main(["--models", str(tmp_path), "gate"]) == 2


def test_build_if_missing_never_wipes_an_existing_audit_trail(platform, capsys):
    from aiqf.governance.ledger import Ledger

    before = Ledger(platform["ledger"]).verify()
    rc = cli.main(["--data", str(platform["data"]), "--models", str(platform["models"]), "--reports",
                   str(platform["reports"]), "--ledger", str(platform["ledger"]), "build", "--if-missing"])
    assert rc == 0 and "not rebuilding" in capsys.readouterr().out
    assert Ledger(platform["ledger"]).verify() == before
