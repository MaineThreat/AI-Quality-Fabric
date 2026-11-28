"""Infrastructure-as-code drift checks: generated DDL and Trino config must match the code."""

import json
from pathlib import Path

from aiqf import infra
from aiqf.scenarios import SCENARIOS

ROOT = Path(__file__).resolve().parents[1]


def test_postgres_ddl_is_up_to_date():
    assert infra.PG_INIT.read_text() == infra.render_pg(), "run `aiqf render-sql` and commit"


def test_lake_ddl_matches_parquet_schemas(platform):
    assert infra.LAKE_DDL.read_text() == infra.render_lake(platform["data"]), "run `aiqf render-sql` and commit"


def test_pathway_documentation_is_generated_from_policy():
    from aiqf.resolution import pathways_markdown

    assert infra.PATHWAYS_DOC.read_text() == pathways_markdown(), "run `aiqf render-sql` and commit"


def test_access_rules_cover_every_scenario_table_and_mask_identifiers():
    rules = json.loads((ROOT / "infra/trino/etc/rules.json").read_text())
    exec_rules = [r for r in rules["tables"] if "exec_analyst" in r.get("user", "")]
    covered = " ".join(r.get("table", "") for r in exec_rules)
    for sc in SCENARIOS.values():
        assert sc.table in covered, f"no executive access rule for {sc.table}"
    masked = {c["name"] for r in exec_rules for c in r.get("columns", []) if "mask" in c}
    assert {"encounter_id", "txn_id"} <= masked
    assert rules["catalogs"][-1] == {"allow": "none"}, "access control must default-deny"


def test_resource_group_selectors_end_with_catch_all():
    rg = json.loads((ROOT / "infra/trino/etc/resource-groups.json").read_text())
    assert rg["selectors"][-1] == {"group": "global.adhoc"}
    groups = {g["name"] for g in rg["rootGroups"][0]["subGroups"]}
    assert {"pipelines", "dashboards", "ml", "adhoc"} == groups


def test_no_secrets_in_catalog_files():
    for f in (ROOT / "infra/trino/etc/catalog").glob("*.properties"):
        for line in f.read_text().splitlines():
            if any(k in line for k in ("password=", "secret-key=", "access-key=")):
                assert "${ENV:" in line, f"{f.name}: credentials must come from the environment"


def test_workflow_and_compose_files_are_valid_yaml():
    yaml = __import__("yaml")

    class ComposeLoader(yaml.SafeLoader):
        """SafeLoader plus Docker Compose's merge-control tags (!reset, !override)."""

    for tag in ("!reset", "!override"):
        ComposeLoader.add_constructor(tag, lambda loader, node: None if isinstance(node, yaml.ScalarNode)
                                      else loader.construct_object(node, deep=True))
    files = [*ROOT.glob(".github/workflows/*.yml"), *ROOT.glob("docker-compose*.yml")]
    assert len(files) >= 4
    for f in files:
        doc = yaml.load(f.read_text(), Loader=ComposeLoader)  # noqa: S506 - SafeLoader subclass
        assert isinstance(doc, dict), f
        if ".github" in str(f):
            assert "jobs" in doc and all("runs-on" in j for j in doc["jobs"].values()), f
            # shell: bash => -eo pipefail; without it `cmd | tee` hides failures (assurance finding)
            assert doc.get("defaults", {}).get("run", {}).get("shell") == "bash", f"{f.name}: set defaults.run.shell"


def test_user_selectors_precede_source_selectors_in_resource_groups():
    """Selectors match in order: ml_service must not be captured by the generic pipeline source selector."""
    sel = json.loads((ROOT / "infra/trino/etc/resource-groups.json").read_text())["selectors"]
    ml = next(i for i, s in enumerate(sel) if s.get("user") == "ml_service")
    assert all(ml < i for i, s in enumerate(sel) if "source" in s)


def test_policy_lock_matches_the_committed_policy():
    """Changing a policy needs an explicit, reviewable re-lock (`aiqf policy lock --by <approver>`)."""
    from aiqf.control import policy_lock

    assert policy_lock.status()["ok"], policy_lock.status()["reason"]
