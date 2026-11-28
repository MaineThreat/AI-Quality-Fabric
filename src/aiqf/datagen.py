"""Synthetic enterprise data for the three scenarios.

The data is deliberately imperfect so the quality layer has something real to find:
  * missing values in two features            -> completeness checks
  * out-of-range values                        -> validity checks
  * duplicated business keys                   -> uniqueness checks
  * a population shift in the last 30 days     -> drift (PSI) + model deterioration
  * one "problem" unit with a defect spike     -> recurring-defect detection
  * a daily volume spike                        -> volume anomaly (z-score)

Output layout (``data/``):
  pg/<table>.csv          operational tables loaded into PostgreSQL (catalog ``pg``)
  pg/org_units.csv        master data for facilities / merchants / suppliers
  lake/test_results/      automated QA history, Parquet on object storage (catalog ``lake``)
"""

from __future__ import annotations

import zlib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from aiqf.scenarios import SCENARIOS, Scenario

START = date(2026, 5, 1)
DAYS = 180
REGIONS = ("north", "south", "east", "west")


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-x))


def _features(key: str, n: int, rng: np.random.Generator, drift: np.ndarray,
              attrs: dict[str, np.ndarray] | None = None) -> tuple[dict, np.ndarray]:
    """Return feature columns and the latent risk logit for one scenario."""
    if key == "healthcare":
        age = rng.normal(64, 15, n).clip(18, 101).round()
        los = rng.gamma(2.0, 2.5, n).round(1)
        prior = rng.poisson(0.8, n)
        comorb = rng.poisson(2.5, n).astype(float)
        meds = rng.poisson(7, n)
        follow = rng.binomial(1, 0.62, n)
        logit = -3.3 + 0.02 * (age - 64) + 0.12 * los + 0.55 * prior + 0.22 * comorb + 0.03 * meds - 0.9 * follow
        # Measurement drift: a coding-practice change inflates the recorded index, not the true risk.
        comorb_obs = comorb + drift * rng.poisson(3.0, n)
        cols = dict(age=age, length_of_stay=los, prior_admissions_12m=prior, comorbidity_index=comorb_obs,
                    medication_count=meds, followup_scheduled=follow)
    elif key == "finance":
        amount = np.round(rng.lognormal(4.2, 1.3, n), 2)
        velocity = rng.poisson(1.5, n)
        device = rng.beta(1.5, 8, n)
        acct_age = rng.integers(1, 6000, n)
        xborder = rng.binomial(1, 0.12, n)
        logit = (-5.0 + 0.35 * np.log1p(amount) + 0.35 * velocity + 6.0 * device
                 - 0.0004 * acct_age + 1.1 * xborder)
        # Measurement drift: the device-intelligence vendor recalibrated its score upward - and, as a planted
        # fairness defect, inflated it further for older customers (legacy devices). True fraud risk is
        # unaffected, so this shows up as a higher false-positive rate for that group in production only.
        older = (attrs or {}).get("age_band", np.array([""] * n)) == "55+"
        device_obs = (device + drift * rng.uniform(0.15, 0.35, n) + drift * older * 0.25).clip(0, 1).round(3)
        cols = dict(amount=amount, velocity_1h=velocity, device_risk_score=device_obs, account_age_days=acct_age,
                    cross_border=xborder)
    else:
        qty = rng.integers(50, 20000, n)
        cpk = rng.normal(1.45, 0.3, n).clip(0.2, 2.8)
        ncr = rng.poisson(0.7, n)
        temp = rng.exponential(3, n).round(1)
        transit = rng.integers(1, 40, n)
        fa = rng.binomial(1, 0.9, n)
        logit = -1.0 - 2.6 * (cpk - 1.0) + 0.6 * ncr + 0.08 * temp + 0.02 * transit - 1.2 * fa
        # Measurement drift: a supplier switched gauges and now under-reports capability.
        cpk_obs = (cpk - drift * rng.uniform(0.2, 0.5, n)).clip(0.2, 2.8).round(2)
        cols = dict(quantity=qty, cpk=cpk_obs, prior_ncr_90d=ncr, temp_excursion_hours=temp,
                    days_in_transit=transit, first_article_passed=fa)
    return cols, logit


def generate_scenario(sc: Scenario, n: int = 3000, seed: int = 7) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    rng = np.random.default_rng(seed + zlib.crc32(sc.key.encode()) % 1000)
    day_offsets = np.sort(rng.integers(0, DAYS, n))
    drift = (day_offsets >= DAYS - 30).astype(float)

    # Evaluation-only attributes come from a separate random stream so the operational data is unchanged.
    attr_rng = np.random.default_rng(seed + 7919 + zlib.crc32(sc.key.encode()) % 1000)
    attrs = {name: attr_rng.choice(groups, n, p=shares) for name, (groups, shares) in sc.eval_attributes.items()
             if name != "supplier_size"}
    cols, logit = _features(sc.key, n, rng, drift, attrs)
    prefix = {"healthcare": "FAC", "finance": "MER", "manufacturing": "SUP"}[sc.key]
    n_units = 12
    units = np.array([f"{prefix}-{i:03d}" for i in range(1, n_units + 1)])
    unit = units[rng.integers(0, n_units, n)]
    if "supplier_size" in sc.eval_attributes:  # an attribute of the supplier, not of the lot
        size_of = {u: ("small", "medium", "large")[i * 3 // n_units] for i, u in enumerate(units)}
        attrs["supplier_size"] = np.array([size_of[u] for u in unit])

    # Problem unit: defect/incident spike in the last 45 days (recurring-defect scenario).
    problem = f"{prefix}-007"
    late = day_offsets >= DAYS - 45
    logit = logit + np.where((unit == problem) & late, 2.2, 0.0)

    y = rng.binomial(1, _sigmoid(logit))
    df = pd.DataFrame({
        sc.id_col: [f"{sc.key[:2].upper()}{i:07d}" for i in range(n)],
        sc.unit_col: unit,
        sc.date_col: [START + timedelta(days=int(d)) for d in day_offsets],
        **cols,
        sc.category: rng.choice(sc.categories, n),
        sc.target: y,
        **attrs,
    })

    # Volume anomaly: duplicate ~one day's traffic on day 120 (e.g. replayed batch).
    spike_day = START + timedelta(days=120)
    spike = df[df[sc.date_col] == spike_day]
    if len(spike):
        extra = spike.sample(len(spike) * 4, replace=True, random_state=seed).copy()
        extra[sc.id_col] = [f"{sc.key[:2].upper()}9{i:06d}" for i in range(len(extra))]
        df = pd.concat([df, extra], ignore_index=True)

    # Data defects ----------------------------------------------------------
    num = [f.name for f in sc.features if f.kind == "numeric"]
    for col in num[:2]:  # completeness
        idx = rng.choice(len(df), int(0.02 * len(df)), replace=False)
        df.loc[idx, col] = np.nan
    bad = rng.choice(len(df), int(0.004 * len(df)), replace=False)  # validity
    feat = sc.features[2]
    df.loc[bad, feat.name] = feat.hi * 3 + 1
    dups = df.sample(int(0.003 * len(df)), random_state=seed)  # uniqueness
    df = pd.concat([df, dups], ignore_index=True).sort_values(sc.date_col, kind="stable").reset_index(drop=True)

    # Split the evaluation attributes into their own restricted table.
    names = list(sc.eval_attributes)
    attributes = df[[sc.id_col, *names]].drop_duplicates(sc.id_col).reset_index(drop=True)
    df = df.drop(columns=names)

    org = pd.DataFrame({
        "unit_id": units,
        "scenario": sc.key,
        "unit_name": [f"{sc.unit_label} {u[-3:]}" for u in units],
        "region": [REGIONS[i % len(REGIONS)] for i in range(n_units)],
        "accountable_owner": [f"owner_{sc.key[:3]}_{i % 4}" for i in range(n_units)],
    })
    return df, org, attributes


def generate_test_history(seed: int = 11, runs: int = 60) -> pd.DataFrame:
    """Synthetic CI history so the quality layer can show test-health trends from day one.

    Real runs are appended with ``aiqf ingest-junit`` (see :func:`junit_to_frame`)."""
    rng = np.random.default_rng(seed)
    suites = {
        "api_contract": ["test_predict_schema", "test_rejects_out_of_range", "test_health"],
        "data_quality": ["test_completeness", "test_validity", "test_uniqueness", "test_orphans"],
        "model_gate": ["test_auc_gate", "test_brier_gate", "test_psi_gate"],
        "governance": ["test_hash_chain", "test_sod_enforced", "test_evidence_pack"],
        "e2e_ui": ["review_console_approve", "dashboard_renders"],
    }
    rows = []
    t0 = datetime(2026, 5, 1, 9)
    for r in range(runs):
        ts = t0 + timedelta(days=r * 3, hours=int(rng.integers(0, 8)))
        for suite, tests in suites.items():
            for name in tests:
                flaky = name == "review_console_approve" and rng.random() < 0.12
                broken = suite == "model_gate" and 40 <= r <= 43 and name == "test_psi_gate"
                status = "failed" if (flaky or broken) else "passed"
                rows.append(dict(run_id=f"ci-{r:04d}", suite=suite, test_name=name, status=status,
                                 duration_ms=int(rng.gamma(2, 60)), executed_at=ts))
    return pd.DataFrame(rows)


def junit_to_frame(xml_path: str | Path, run_id: str) -> pd.DataFrame:
    import xml.etree.ElementTree as ET

    rows = []
    now = datetime.now(UTC).replace(tzinfo=None).replace(microsecond=0)
    # bandit B314: the operator's own JUnit report; expat resolves no external entities
    for case in ET.parse(xml_path).getroot().iter("testcase"):  # nosec B314
        failed = any(child.tag in ("failure", "error") for child in case)
        skipped = any(child.tag == "skipped" for child in case)
        rows.append(dict(run_id=run_id, suite=case.get("classname", "").split(".")[-1], test_name=case.get("name"),
                         status="failed" if failed else "skipped" if skipped else "passed",
                         duration_ms=int(float(case.get("time", 0)) * 1000), executed_at=now))
    return pd.DataFrame(rows)


def write_parquet(df: pd.DataFrame, directory: Path, name: str = "part-0000.parquet") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    out = directory / name
    # Millisecond timestamps keep the files readable by Trino's Hive connector as TIMESTAMP(3).
    df = df.copy()
    for col in df.select_dtypes(include=["datetime64"]).columns:
        df[col] = df[col].astype("datetime64[ms]")
    df.to_parquet(out, index=False)
    return out


def generate_all(data_dir: Path, n: int = 3000, seed: int = 7) -> dict[str, pd.DataFrame]:
    pg = data_dir / "pg"
    pg.mkdir(parents=True, exist_ok=True)
    frames, orgs = {}, []
    for sc in SCENARIOS.values():
        df, org, attributes = generate_scenario(sc, n=n, seed=seed)
        df.to_csv(pg / f"{sc.table}.csv", index=False)
        attributes.to_csv(pg / f"{sc.attributes_table}.csv", index=False)
        frames[sc.key] = df
        orgs.append(org)
    pd.concat(orgs).to_csv(pg / "org_units.csv", index=False)
    write_parquet(generate_test_history(), data_dir / "lake" / "test_results")
    return frames


def load_attributes(data_dir: Path, sc: Scenario) -> pd.DataFrame | None:
    path = Path(data_dir) / "pg" / f"{sc.attributes_table}.csv"
    return pd.read_csv(path) if path.exists() else None
