"""Industry scenario registry.

One platform, three regulated domains. Each scenario declares its operational
table (PostgreSQL), its feature contract (used by the API schema, the data
quality rules and the model) and its governance tier (from config/policies.toml).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _root() -> Path:
    """Project root: $AIQF_ROOT, the source checkout, or the working directory (installed package)."""
    if os.getenv("AIQF_ROOT"):
        return Path(os.environ["AIQF_ROOT"])
    checkout = Path(__file__).resolve().parents[2]
    return checkout if (checkout / "config" / "policies.toml").exists() else Path.cwd()


ROOT = _root()
POLICY_FILE = Path(os.getenv("AIQF_POLICY", ROOT / "config" / "policies.toml"))


@dataclass(frozen=True)
class Feature:
    name: str
    lo: float
    hi: float
    kind: str = "numeric"  # numeric | binary


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    use_case: str
    table: str
    id_col: str
    unit_col: str  # facility / merchant / supplier - the "who" for recurring-defect analysis
    unit_label: str
    date_col: str
    target: str
    features: tuple[Feature, ...]
    category: str
    categories: tuple[str, ...]
    drift_feature: str  # feature that shifts in the final 30 days of synthetic data
    # Evaluation-only attributes for fairness testing: {name: (groups, population shares)}.
    # SYNTHETIC, neutrally labelled, stored in a separate restricted table and NEVER used as model inputs.
    eval_attributes: dict = field(default_factory=dict, compare=False)
    extra: dict = field(default_factory=dict, compare=False)

    @property
    def attributes_table(self) -> str:
        return f"{self.table}_eval_attributes"

    @property
    def feature_names(self) -> list[str]:
        return [f.name for f in self.features]

    @property
    def columns(self) -> list[str]:
        return [self.id_col, self.unit_col, self.date_col, *self.feature_names, self.category, self.target]


SCENARIOS: dict[str, Scenario] = {
    "healthcare": Scenario(
        key="healthcare",
        title="Healthcare quality management",
        use_case="30-day readmission risk to target discharge follow-up",
        table="hc_encounters",
        id_col="encounter_id",
        unit_col="facility_id",
        unit_label="Facility",
        date_col="discharge_date",
        target="readmitted_30d",
        features=(
            Feature("age", 0, 110),
            Feature("length_of_stay", 0, 365),
            Feature("prior_admissions_12m", 0, 50),
            Feature("comorbidity_index", 0, 20),
            Feature("medication_count", 0, 60),
            Feature("followup_scheduled", 0, 1, "binary"),
        ),
        category="discharge_disposition",
        categories=("home", "home_health", "skilled_nursing", "rehab", "against_advice"),
        drift_feature="comorbidity_index",
        eval_attributes={
            "sex": (("female", "male"), (0.52, 0.48)),
            "ethnicity_group": (("group_a", "group_b", "group_c", "group_d"), (0.55, 0.20, 0.15, 0.10)),
        },
    ),
    "finance": Scenario(
        key="finance",
        title="Financial risk intelligence",
        use_case="Transaction fraud risk scoring with analyst review",
        table="fin_transactions",
        id_col="txn_id",
        unit_col="merchant_id",
        unit_label="Merchant",
        date_col="txn_date",
        target="is_fraud",
        features=(
            Feature("amount", 0, 1_000_000),
            Feature("velocity_1h", 0, 100),
            Feature("device_risk_score", 0, 1),
            Feature("account_age_days", 0, 20_000),
            Feature("cross_border", 0, 1, "binary"),
        ),
        category="channel",
        categories=("card_present", "ecommerce", "wire", "ach"),
        drift_feature="device_risk_score",
        eval_attributes={
            "age_band": (("18-34", "35-54", "55+"), (0.35, 0.40, 0.25)),
            "sex": (("female", "male"), (0.50, 0.50)),
        },
    ),
    "manufacturing": Scenario(
        key="manufacturing",
        title="Manufacturing supplier quality",
        use_case="Incoming supplier lot defect risk for inspection prioritisation",
        table="mfg_supplier_lots",
        id_col="lot_id",
        unit_col="supplier_id",
        unit_label="Supplier",
        date_col="received_date",
        target="defective",
        features=(
            Feature("quantity", 1, 100_000),
            Feature("cpk", 0, 3),
            Feature("prior_ncr_90d", 0, 50),
            Feature("temp_excursion_hours", 0, 240),
            Feature("days_in_transit", 0, 120),
            Feature("first_article_passed", 0, 1, "binary"),
        ),
        category="part_family",
        categories=("casting", "machined", "electronic", "polymer", "fastener"),
        drift_feature="cpk",
        # Suppliers are organisations, not people: supplier size is a commercial-equity check
        # (are small suppliers flagged disproportionately?), not a protected characteristic.
        eval_attributes={"supplier_size": (("small", "medium", "large"), (0.33, 0.34, 0.33))},
    ),
}


@lru_cache
def policies(path: str | None = None) -> dict:
    with open(path or POLICY_FILE, "rb") as fh:
        return tomllib.load(fh)


def scenario_policy(key: str) -> dict:
    return policies()["scenarios"][key]


def get(key: str) -> Scenario:
    try:
        return SCENARIOS[key]
    except KeyError as exc:
        raise KeyError(f"unknown scenario '{key}', expected one of {sorted(SCENARIOS)}") from exc
