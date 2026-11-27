# Fairness evaluation: design, method and limits

**Implementation:** `src/aiqf/fairness.py`
**Policy:** `[fairness]` in `config/policies.toml`
**Tests:** `tests/test_fairness.py`, `tests/test_trino_integration.py::test_evaluation_attributes_are_restricted`

## 1. What this is, and what it is not

This evaluation shows how a group-fairness control works inside a governed ML lifecycle: data handling, metrics, statistical decision rules, release gating, monitoring and resolution.

**It does not establish that any real system is fair.** The demographic attributes are synthetic, generated independently of everything else except where a disparity is deliberately planted. Real data carries correlations, label bias and measurement problems that synthetic data cannot reproduce. Before any real deployment you would need:

- a legal review, for example of ECOA / Regulation B for credit, ACA §1557 for healthcare, and EU AI Act Art. 10 data governance;
- a documented choice of which fairness metric binds for each use case.

## 2. Synthetic evaluation attributes

| Scenario | Attribute | Groups (population share) | Nature |
|---|---|---|---|
| Healthcare | `sex` | female 52%, male 48% | protected characteristic (synthetic) |
| Healthcare | `ethnicity_group` | group_a 55%, group_b 20%, group_c 15%, group_d 10% | protected characteristic, **neutral labels on purpose** |
| Finance | `age_band` | 18-34 35%, 35-54 40%, 55+ 25% | protected characteristic (synthetic) |
| Finance | `sex` | female 50%, male 50% | protected characteristic (synthetic) |
| Manufacturing | `supplier_size` | small, medium, large (by supplier) | **commercial equity, not a protected characteristic.** Suppliers are organisations |

### Data handling (governance by design)

- **Generation.** The attributes are generated from a separate random stream, so the operational data is identical with or without them.
- **Storage.** They live in separate tables (`pg.ops.<table>_eval_attributes`).
- **Read access.** In Trino only the governed pipeline (`pipeline_svc`) and `platform_admin` can read them. QA, ML-serving, executive and BI users are denied.
- **Executives.** They see only aggregate results (`lake.quality.fairness_metrics`).
- **Model inputs.** The attributes are **never model inputs**. They are joined only at evaluation time, and a test asserts they appear in neither the model's columns nor its coefficients.
- **API.** The scoring API's input contract rejects them (`extra="forbid"`; a test sends `sex` and expects HTTP 422).

### The planted disparity (to prove detection works)

In finance, the device-intelligence vendor's recalibration in the last 30 days inflates the device risk score more for customers aged 55+ (legacy devices). True fraud risk is unchanged. This is a realistic **proxy / measurement bias**: the model never sees age, but an input behaves differently by age.

Expected outcome:

- the release gate passes, because the holdout period has no recalibration;
- production monitoring detects a higher false-positive rate for 55+;
- nothing else fails.

Tests assert exactly this.

## 3. Metrics

Each group is compared with the largest group of the same attribute (the reference):

| Metric | Definition | Tolerance (policy) | Why it matters |
|---|---|---|---|
| Selection ratio | P(flagged \| group) / P(flagged \| reference) | 0.80 – 1.25 (4/5ths rule, both directions) | Who bears the review or intervention burden |
| TPR gap | TPR(group) − TPR(reference) | ±0.10 | Equal opportunity: are adverse events caught equally? |
| FPR gap | FPR(group) − FPR(reference) | ±0.10 | Are people without an adverse event flagged equally? |

When base rates differ between groups, these metrics cannot all be satisfied at once (Chouldechova 2017; Kleinberg et al. 2016). Which ones bind is a per-use-case policy decision recorded in `policies.toml`, not a technical default.

## 4. Decision rules: conservative by design

A metric **fails** only if **both** of these hold:

1. the point estimate is outside tolerance, **and**
2. the bootstrap confidence interval of the gap excludes parity (0 for gaps, 1 for the ratio).

Three safeguards prevent noise from being reported as bias:

| Safeguard | Setting |
|---|---|
| Minimum group size | groups with n < 50 are `insufficient_data`, never a silent pass |
| Minimum events / non-events | TPR is judged only with ≥ 10 events, and FPR only with ≥ 30 non-events, in both groups |
| Multiple-comparison correction | Bonferroni across every comparison in one evaluation (about 15 per scenario); family-wise α = 0.05 |

**Why the correction matters:** without it, the first implementation flagged two healthcare groups as "biased" on intervals that barely excluded zero (upper bounds −0.021 and −0.001), in data that contains no bias. That is the expected false-alarm rate when about 15 uncorrected tests run at 95%. With the correction, healthcare and manufacturing pass and only the planted finance disparity remains.

**Known limit (power).** The production window is small (about 150–330 rows per group). TPR intervals are therefore wide, and a moderate real TPR disparity could go undetected. The evaluation reports the intervals rather than hiding them. Absence of a failure is not proof of fairness.

## 5. Where it runs

| Stage | What happens | Effect |
|---|---|---|
| Release gate (holdout) | `fairness.evaluate(..., "holdout")` inside `ml.train` | A failure **blocks the release** (`release_gate.checks.fairness`) |
| Production monitoring | `fairness.evaluate(..., "production")` in `ml.score_and_monitor` → `lake.quality.fairness_metrics` | A `fairness` quality check fails, which opens a `fairness_disparity` issue |
| Resolution | `fairness_review` pathway: contain (route the group to human review) → diagnose (measurement / representation / label bias, or a lawful difference) → mitigate under change control → validate including compliance → sign-off | Critical in high-risk scenarios, so closure needs the Executive Risk Committee |

For the planted finance case, the pathway recommends **measurement bias** as the diagnosis. The disparity appeared together with the distribution shift on `device_risk_score`, which is the most likely mechanism.

## 6. Results on the synthetic estate (latest build)

| Scenario | Holdout gate | Production |
|---|---|---|
| Healthcare | pass | all groups within tolerance |
| Finance | pass | **age_band 55+: FPR gap +0.32 (corrected CI +0.17 … +0.46), selection ratio 2.37 → disparity** |
| Manufacturing | pass | all supplier sizes within tolerance |
