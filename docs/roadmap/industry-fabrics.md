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
