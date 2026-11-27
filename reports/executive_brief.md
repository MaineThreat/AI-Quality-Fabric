# Executive brief: risk resolution roadmap (2026-11-27)

**12 active issues**: 4 critical, 4 serious, 4 watch. **11 decisions are due within 7 days**; 9 are already overdue, including 8 issue(s) still uncontained past their containment SLA. 1 issue(s) are forecast to miss their corrective-action SLA; 4 require executive sign-off to close.

## Decisions required

| Issue | Severity | Decision | Owner | Due | Recommended | Why |
|---|---|---|---|---|---|---|
| ISS-0001: Facility FAC-007: event rate 54% vs 15% baseline | critical | What is the primary contributing factor? | Clinical Governance | 2026-12-02 | - | Rolling 4-week rate is 3.5x the enterprise baseline (high-risk scenario). |
| ISS-0002: Healthcare quality management model: performance degradation evidenced in 6 week(s) | critical | What is causing the performance loss? | Model Validation | 2026-11-28 (**overdue 6d**) | Upstream data / measurement change - fix the source, then recalibrate | Deterioration coincides with a population shift on a monitored input - fix the source before retraining, or the model will learn the defect. |
| ISS-0005: Merchant MER-007: event rate 42% vs 7% baseline | critical | Which interim restriction should apply to this merchant? | Fraud Operations | 2026-11-28 (**overdue 11d**) | Hold all transactions for manual review | ≥ 3x baseline: contain every open case/lot until root cause is known. |
| ISS-0013: Financial risk intelligence: 3 record(s) fail prediction_entity_exists [federated pg x lake] | critical | Is the preventive control deployed and tested? | Data Platform | 2026-11-29 | - | 3 prediction(s) reference records missing from the system of record (federated pg × lake control). |
| ISS-0003: Healthcare quality management: input distribution shift on comorbidity_index for 4 week(s) - investigate | serious | Hold automated retraining on the shifted feature while the shift is investigated? | Data Owner | 2026-11-28 (**overdue 11d**) | - | Distribution shift is not by itself evidence of model failure; it coincides with evidenced performance degradation. |
| ISS-0006: Financial risk intelligence model: performance degradation evidenced in 1 week(s) | serious | Which interim control should apply while the model is under review? | Model Owner | 2026-11-28 (**overdue 11d**) | Suspend auto-clear: route every case to human review | High-risk use case: no automated clearance while the model is under review. |
| ISS-0009: Supplier SUP-007: event rate 47% vs 13% baseline | serious | Has the corrective action been implemented and the control plan / PFMEA updated? | Supplier + Procurement | 2026-12-15 | - | Rolling 4-week rate is 3.6x the enterprise baseline (limited-risk scenario). |
| ISS-0010: Manufacturing supplier quality model: performance degradation evidenced in 1 week(s) | serious | Which interim control should apply while the model is under review? | Model Owner | 2026-11-28 (**overdue 11d**) | Lower the review threshold by 0.10 | Limited-risk use case: widen the human-review net rather than stop the model. |
| ISS-0004: Healthcare quality management: ingestion volume anomaly (2 day(s)) | watch | Is the spike a replayed or duplicated batch? | Data Platform | 2026-11-28 (**overdue 10d**) | Replay - deduplicate | Spike is a multiple of normal daily volume with repeated payloads - consistent with a replayed batch. |
| ISS-0007: Financial risk intelligence: input distribution shift on device_risk_score for 5 week(s) - investigate | watch | Hold automated retraining on the shifted feature while the shift is investigated? | Data Owner | 2026-11-28 (**overdue 11d**) | - | Distribution shift is not by itself evidence of model failure; no performance degradation has been evidenced on labelled outcomes. |
| ISS-0011: Manufacturing supplier quality: input distribution shift on cpk for 4 week(s) - investigate | watch | Hold automated retraining on the shifted feature while the shift is investigated? | Data Owner | 2026-11-28 (**overdue 11d**) | - | Distribution shift is not by itself evidence of model failure; no performance degradation has been evidenced on labelled outcomes. |
| ISS-0012: Manufacturing supplier quality: ingestion volume anomaly (2 day(s)) | watch | Is the spike a replayed or duplicated batch? | Data Platform | 2026-11-28 (**overdue 10d**) | Replay - deduplicate | Spike is a multiple of normal daily volume with repeated payloads - consistent with a replayed batch. |

## Implementation roadmap

**0-30 days**

- 2026-11-28 · ISS-0002 · Correct: Diagnosis: data issue vs. concept drift (Model Validation)
- 2026-11-28 · ISS-0005 · Contain: Interim restriction (Fraud Operations)
- 2026-11-28 · ISS-0003 · Contain: Investigate the shift; hold automated retraining (Data Owner)
- 2026-11-28 · ISS-0006 · Contain: Interim model controls (Model Owner)
- 2026-11-28 · ISS-0010 · Contain: Interim model controls (Model Owner)
- 2026-11-28 · ISS-0004 · Contain: Triage volume anomaly (Data Platform)
- 2026-11-28 · ISS-0007 · Contain: Investigate the shift; hold automated retraining (Data Owner)
- 2026-11-28 · ISS-0011 · Contain: Investigate the shift; hold automated retraining (Data Owner)
- 2026-11-28 · ISS-0012 · Contain: Triage volume anomaly (Data Platform)
- 2026-11-29 · ISS-0013 · Prevent recurrence: Add pipeline control (FK / tombstone propagation) (Data Platform)
- 2026-12-01 · ISS-0013 · Assure & close: Closure sign-off (Executive Risk Committee)
- 2026-12-02 · ISS-0001 · Correct: Root cause analysis (care pathway review) (Clinical Governance)
- 2026-12-03 · ISS-0006 · Correct: Diagnosis: data issue vs. concept drift (Model Validation)
- 2026-12-03 · ISS-0010 · Correct: Diagnosis: data issue vs. concept drift (Model Validation)
- 2026-12-03 · ISS-0004 · Correct: Deduplicate and add idempotent load key (Data Platform)
- 2026-12-03 · ISS-0012 · Correct: Deduplicate and add idempotent load key (Data Platform)
- 2026-12-04 · ISS-0004 · Assure & close: Closure sign-off (Process Owner)
- 2026-12-04 · ISS-0012 · Assure & close: Closure sign-off (Process Owner)
- 2026-12-05 · ISS-0003 · Correct: Source reconciliation with the system owner (Data Owner)
- 2026-12-05 · ISS-0007 · Correct: Source reconciliation with the system owner (Data Owner)
- 2026-12-05 · ISS-0011 · Correct: Source reconciliation with the system owner (Data Owner)
- 2026-12-08 · ISS-0005 · Correct: Merchant investigation (Financial Crime)
- 2026-12-10 · ISS-0003 · Prevent recurrence: Update data contract + drift alert (Data Platform)
- 2026-12-10 · ISS-0007 · Prevent recurrence: Update data contract + drift alert (Data Platform)
- 2026-12-10 · ISS-0011 · Prevent recurrence: Update data contract + drift alert (Data Platform)
- 2026-12-12 · ISS-0003 · Assure & close: Closure sign-off (Process Owner)
- 2026-12-12 · ISS-0007 · Assure & close: Closure sign-off (Process Owner)
- 2026-12-12 · ISS-0011 · Assure & close: Closure sign-off (Process Owner)
- 2026-12-13 · ISS-0006 · Prevent recurrence: Recalibrate / retrain under change control (Model Owner)
- 2026-12-13 · ISS-0010 · Prevent recurrence: Recalibrate / retrain under change control (Model Owner)
- 2026-12-15 · ISS-0002 · Prevent recurrence: Recalibrate / retrain under change control (Model Owner)
- 2026-12-15 · ISS-0009 · Prevent recurrence: Permanent corrective action (D5-D7) (Supplier + Procurement)
- 2026-12-27 · ISS-0006 · Assure & close: Independent validation + shadow run (2 weeks) (Model Validation)
- 2026-12-27 · ISS-0010 · Assure & close: Independent validation + shadow run (2 weeks) (Model Validation)

**31-60 days**

- 2026-12-29 · ISS-0002 · Assure & close: Independent validation + shadow run (2 weeks) (Model Validation)
- 2026-12-29 · ISS-0005 · Prevent recurrence: Control remediation / offboarding (Merchant Services)
- 2026-12-29 · ISS-0006 · Assure & close: Redeployment / closure sign-off (Process Owner)
- 2026-12-29 · ISS-0010 · Assure & close: Redeployment / closure sign-off (Process Owner)
- 2026-12-31 · ISS-0002 · Assure & close: Redeployment / closure sign-off (Executive Risk Committee)
- 2027-01-01 · ISS-0001 · Prevent recurrence: Improvement action plan (PDSA cycles) (Facility Quality Lead)
- 2027-01-12 · ISS-0009 · Assure & close: Effectiveness verification (4 weeks of lots) (Supplier Quality Engineer)
- 2027-01-15 · ISS-0009 · Assure & close: Closure sign-off (D8) (Process Owner)

**61-90 days**

- 2027-01-28 · ISS-0005 · Assure & close: Post-remediation monitoring (30 days) (Fraud Operations)
- 2027-01-30 · ISS-0005 · Assure & close: Closure sign-off (Executive Risk Committee)

**beyond 90 days**

- 2027-02-26 · ISS-0001 · Assure & close: Outcome monitoring (8 weeks) (Clinical Governance)
- 2027-03-01 · ISS-0001 · Assure & close: Closure sign-off (Executive Risk Committee)

## Decision pathways

### ISS-0001 · Facility FAC-007: event rate 54% vs 15% baseline
*Pathway:* Clinical quality review (root cause analysis) · *Closure authority:* Executive Risk Committee · *Corrective action due:* 2026-12-30, forecast 2027-01-01 (at risk) · *Forecast closure:* 2027-03-01

✔ Safety huddle + interim measures → ▶ Root cause analysis (care pathway review) → Improvement action plan (PDSA cycles) → Outcome monitoring (8 weeks) → Closure sign-off

- Rolling 4-week rate is 3.5x the enterprise baseline (high-risk scenario).
- Severity critical; closure requires sign-off by Executive Risk Committee.

### ISS-0002 · Healthcare quality management model: performance degradation evidenced in 6 week(s)
*Pathway:* Model risk review (SR 11-7 effective challenge) · *Closure authority:* Executive Risk Committee · *Corrective action due:* 2026-12-30, forecast 2026-12-15 (on track) · *Forecast closure:* 2026-12-31

✔ Interim model controls → ▶ Diagnosis: data issue vs. concept drift → Recalibrate / retrain under change control → Independent validation + shadow run (2 weeks) → Redeployment / closure sign-off

- Lowest weekly AUC 0.59 vs gate 0.70 over 6 week(s); scenario tier is high.
- Severity critical; closure requires sign-off by Executive Risk Committee.
- Model remediation is sequenced after the upstream data reconciliation it depends on.

### ISS-0005 · Merchant MER-007: event rate 42% vs 7% baseline
*Pathway:* Merchant risk review · *Closure authority:* Executive Risk Committee · *Corrective action due:* 2026-12-30, forecast 2026-12-29 (on track) · *Forecast closure:* 2027-01-30

▶ Interim restriction → Merchant investigation → Control remediation / offboarding → Post-remediation monitoring (30 days) → Closure sign-off

- Rolling 4-week rate is 5.7x the enterprise baseline (high-risk scenario).
- Severity critical; closure requires sign-off by Executive Risk Committee.

### ISS-0013 · Financial risk intelligence: 3 record(s) fail prediction_entity_exists [federated pg x lake]
*Pathway:* Data integrity remediation · *Closure authority:* Executive Risk Committee · *Corrective action due:* 2026-12-30, forecast 2026-11-29 (on track) · *Forecast closure:* 2026-12-01

✔ Block downstream use of affected records → ✔ Reconcile against the system of record → ▶ Add pipeline control (FK / tombstone propagation) → Closure sign-off

- 3 prediction(s) reference records missing from the system of record (federated pg × lake control).
- Severity critical; closure requires sign-off by Executive Risk Committee.

### ISS-0003 · Healthcare quality management: input distribution shift on comorbidity_index for 4 week(s) - investigate
*Pathway:* Data distribution shift investigation · *Closure authority:* Process Owner · *Corrective action due:* 2027-01-14, forecast 2026-12-10 (on track) · *Forecast closure:* 2026-12-12

▶ Investigate the shift; hold automated retraining → Source reconciliation with the system owner → Update data contract + drift alert → Closure sign-off

- Distribution shift is not by itself evidence of model failure; it coincides with evidenced performance degradation.
- PSI 2.27 on comorbidity_index for 4 week(s) since 2026-09-28.
- Severity serious; closure requires sign-off by Process Owner.

### ISS-0006 · Financial risk intelligence model: performance degradation evidenced in 1 week(s)
*Pathway:* Model risk review (SR 11-7 effective challenge) · *Closure authority:* Process Owner · *Corrective action due:* 2027-01-14, forecast 2026-12-13 (on track) · *Forecast closure:* 2026-12-29

▶ Interim model controls → Diagnosis: data issue vs. concept drift → Recalibrate / retrain under change control → Independent validation + shadow run (2 weeks) → Redeployment / closure sign-off

- Lowest weekly AUC 0.61 vs gate 0.70 over 1 week(s); scenario tier is high.
- Severity serious; closure requires sign-off by Process Owner.

### ISS-0009 · Supplier SUP-007: event rate 47% vs 13% baseline
*Pathway:* Supplier corrective action (8D / CAPA) · *Closure authority:* Process Owner · *Corrective action due:* 2027-01-14, forecast 2026-12-15 (on track) · *Forecast closure:* 2027-01-15

✔ Containment (8D D3) → ✔ Root cause analysis (D4) → ▶ Permanent corrective action (D5-D7) → Effectiveness verification (4 weeks of lots) → Closure sign-off (D8)

- Rolling 4-week rate is 3.6x the enterprise baseline (limited-risk scenario).
- Severity serious; closure requires sign-off by Process Owner.

### ISS-0010 · Manufacturing supplier quality model: performance degradation evidenced in 1 week(s)
*Pathway:* Model risk review (SR 11-7 effective challenge) · *Closure authority:* Process Owner · *Corrective action due:* 2027-01-14, forecast 2026-12-13 (on track) · *Forecast closure:* 2026-12-29

▶ Interim model controls → Diagnosis: data issue vs. concept drift → Recalibrate / retrain under change control → Independent validation + shadow run (2 weeks) → Redeployment / closure sign-off

- Lowest weekly AUC 0.57 vs gate 0.70 over 1 week(s); scenario tier is limited.
- Severity serious; closure requires sign-off by Process Owner.

### ISS-0004 · Healthcare quality management: ingestion volume anomaly (2 day(s))
*Pathway:* Ingestion incident triage · *Closure authority:* Process Owner · *Corrective action due:* 2026-12-15, forecast 2026-12-03 (on track) · *Forecast closure:* 2026-12-04

▶ Triage volume anomaly → Deduplicate and add idempotent load key → Closure sign-off

- Daily volume z-score up to 17.1 on 2026-06-30, 2026-08-29.
- Severity watch; closure requires sign-off by Process Owner.

### ISS-0007 · Financial risk intelligence: input distribution shift on device_risk_score for 5 week(s) - investigate
*Pathway:* Data distribution shift investigation · *Closure authority:* Process Owner · *Corrective action due:* 2026-12-15, forecast 2026-12-10 (on track) · *Forecast closure:* 2026-12-12

▶ Investigate the shift; hold automated retraining → Source reconciliation with the system owner → Update data contract + drift alert → Closure sign-off

- Distribution shift is not by itself evidence of model failure; no performance degradation has been evidenced on labelled outcomes.
- PSI 5.75 on device_risk_score for 5 week(s) since 2026-08-24.
- Severity watch; closure requires sign-off by Process Owner.

### ISS-0011 · Manufacturing supplier quality: input distribution shift on cpk for 4 week(s) - investigate
*Pathway:* Data distribution shift investigation · *Closure authority:* Process Owner · *Corrective action due:* 2026-12-15, forecast 2026-12-10 (on track) · *Forecast closure:* 2026-12-12

▶ Investigate the shift; hold automated retraining → Source reconciliation with the system owner → Update data contract + drift alert → Closure sign-off

- Distribution shift is not by itself evidence of model failure; no performance degradation has been evidenced on labelled outcomes.
- PSI 1.94 on cpk for 4 week(s) since 2026-09-28.
- Severity watch; closure requires sign-off by Process Owner.

### ISS-0012 · Manufacturing supplier quality: ingestion volume anomaly (2 day(s))
*Pathway:* Ingestion incident triage · *Closure authority:* Process Owner · *Corrective action due:* 2026-12-15, forecast 2026-12-03 (on track) · *Forecast closure:* 2026-12-04

▶ Triage volume anomaly → Deduplicate and add idempotent load key → Closure sign-off

- Daily volume z-score up to 15.0 on 2026-06-03, 2026-08-29.
- Severity watch; closure requires sign-off by Process Owner.

---
Generated by the AI Quality Fabric resolution engine from policy `config/pathways.toml`. Every decision above is recorded in the hash-chained audit ledger.
