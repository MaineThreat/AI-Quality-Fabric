# Design note: industry-configurable Fabrics

**Status:** proposal for the next phase (after release assurance). No new technology is required.

## Idea

The Fabric core stays the same across industries. What changes per industry is **configuration**:

- the data model,
- the quality rules,
- the governance policy,
- the resolution pathways.

One architecture can then ship as a *Financial Intelligence Fabric*, a *Healthcare Quality Fabric* and an *Industrial Quality Fabric*, rather than three separate platforms.

## The seams already exist

| Concern | Industry-specific today | Industry-neutral core |
|---|---|---|
| Data contract (entities, features, ranges, categories, drift feature, evaluation attributes) | `src/aiqf/scenarios.py` (`Scenario` dataclass) | quality SQL generators, DDL renderer, API input contracts, fairness evaluation |
| Governance policy (risk tier, review threshold, gate thresholds, fairness tolerances, regulatory references, roles) | `config/policies.toml` | release gate, routing, RBAC, evidence packs |
| Resolution pathways (8D/CAPA, clinical RCA, SR 11-7 model review, …) | `config/pathways.toml` | determination engine, issue lifecycle, roadmap, executive brief |
| Access rules and masks | `infra/trino/etc/rules.json` | Trino file-based access control |
| Planted defects for demonstration | `src/aiqf/datagen.py` | none: demonstration only |

## Proposed packaging: an "industry pack"

```
packs/
  financial/
    pack.toml            # entities + feature contracts (replaces the Scenario literals)
    policies.toml        # tiers, thresholds, fairness tolerances, regulatory refs (SR 11-7, ECOA/Reg B, EU AI Act)
    pathways.toml        # merchant review, model risk review, fraud-ops containment …
    rules.json.tmpl      # Trino masks and denials for the pack's identifiers
    sql/                 # optional extra checks, e.g. portfolio concentration, PD/LGD backtests
  healthcare/            # clinical validation, HIPAA audit controls, FDA CDS criteria, clinical RCA
  industrial/            # supplier quality, production data, equipment telemetry, 8D/CAPA, IATF 16949
```

`aiqf --pack financial build` would load one pack. The core would then validate the pack against a schema, so a malformed policy fails at load time and never at decision time.

## Candidate scope per Fabric

| Fabric | Data and quality | AI oversight | Evidence |
|---|---|---|---|
| Financial Intelligence | credit, fraud and portfolio data quality; reconciliation across ledgers | credit/fraud model validation (SR 11-7), fair-lending checks | model inventory, effective-challenge record |
| Healthcare Quality | clinical data validation, encounter completeness, coding drift | readmission / deterioration model oversight, clinician-in-the-loop | HIPAA audit controls, PHI masking proof |
| Industrial Quality | supplier lots, production data, sensor and inspection streams | predictive maintenance, automated inspection assurance | 8D/CAPA trail, supplier scorecards |

## Preconditions (from the assurance report)

1. Identity and secrets integration: SSO/OIDC, organisational PKI, a secrets manager.
2. Pack schema and validation tests: a pack must be testable in CI exactly like the current scenarios.
3. One real-data pilot per Fabric, under the governance that pack defines, before any claim of fitness for that industry.

## Worked example: the Financial pack beneath an existing financial-risk platform

The owner of this repository also has a companion financial-risk platform. It covers credit, fraud, model governance, capacity and capital analytics, has a model registry and a closed-loop calibration engine, and produces executive reporting over a PostgreSQL data mart. It is a natural *front end* for the Financial Intelligence Fabric. The Fabric does not replace its analytics. It supplies the **governed substrate underneath**:

| Companion-platform capability | Fabric component that governs it |
|---|---|
| Data ingest (CSV, REST, direct DB feeds) | Input contracts and data-quality checks on arrival (completeness, validity, uniqueness, referential consistency, volume anomalies). Trino federation over the loan book, defaults, market and fraud tables without copying them |
| Model registry (PD, LGD, EAD, fraud; champion/challenger; drift indicators) | **Signed certificates** per model version (artifact hash, gate and fairness result, policy, expiry). A champion is only executable while its certificate is valid |
| Closed-loop calibration engine (automatic recalibration triggers) | **Drift is not degradation.** A distribution shift opens an *investigation*, not a recalibration. A recalibrated model is a *new model version*: it must pass the release gate and be certified before the T=0 gate will release any of its decisions. Automatic triggers therefore become gated proposals, which is what SR 11-7 effective challenge expects |
| Fraud operations queue | Human-review routing, segregation of duties and receipted approval decisions |
| Executive / board reporting | The executive brief and roadmap, plus **evidence links**: every reported decision can cite a receipt ID that an examiner can replay |
| Regulatory frameworks named by the platform (Basel III, IFRS 9, SR 11-7) | Policy-as-code in the pack's `policies.toml` and `pathways.toml` (for example an IFRS 9 stage-transfer review pathway), locked and approved through `aiqf policy lock` |
| Stress testing and capacity analytics | Out of scope for the Fabric's control plane. Their *outputs* can be gated like any other consequential action, for example a capital-allocation recommendation that needs authorised sign-off |

### Integration contract (proposed)

1. **Certification check before champion promotion.** Before any model-registry promotion, call `GET /v1/execution/status`; a model without a valid certificate cannot become champion.
2. **Decisions with receipts.** Have the platform's decisioning call the Fabric's scoring endpoint, or embed `aiqf.control.gate`. Then every credit or fraud decision carries a `receipt_id`, and refusals arrive with the failed check.
3. **Recalibration as a governed proposal.** Route recalibration triggers into the model-risk-review pathway (`config/pathways.toml`) instead of retraining automatically.
4. **Evidence in board packs.** Board reports cite receipt IDs and chain-verification results, so examiners can replay decisions independently of application logs.
