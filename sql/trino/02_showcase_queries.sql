-- Showcase queries. Run over TLS with the generated credentials, e.g.:
--   docker compose exec -T -e TRINO_PASSWORD=<qa_engineer password> trino trino --server https://localhost:8443 \
--     --truststore-path /etc/trino-secrets/trino.pem --user qa_engineer --password < sql/trino/02_showcase_queries.sql
-- Every query joins or analyses data across two systems (PostgreSQL `pg` and Parquet-on-S3 `lake`)
-- without copying either into a warehouse first.

-- 1. FEDERATED JOIN + CTE: review-queue effectiveness per facility (model decisions in the lake, outcomes in PostgreSQL)
WITH decisions AS (
  SELECT entity_id, decision, score
  FROM lake.quality.model_predictions
  WHERE scenario = 'healthcare'
)
SELECT e.facility_id,
       o.region,
       COUNT(*)                                                         AS encounters,
       SUM(CASE WHEN d.decision <> 'auto_clear' THEN 1 ELSE 0 END)      AS routed_to_review,
       SUM(e.readmitted_30d)                                            AS readmissions,
       SUM(CASE WHEN d.decision <> 'auto_clear' AND e.readmitted_30d = 1 THEN 1 ELSE 0 END) AS caught
FROM pg.ops.hc_encounters e
JOIN decisions d       ON d.entity_id = e.encounter_id
JOIN pg.ops.org_units o ON o.unit_id = e.facility_id
GROUP BY e.facility_id, o.region
ORDER BY readmissions DESC;

-- 2. WINDOW FUNCTIONS: supplier defect rate, 4-week rolling, with rank and week-over-week change
WITH weekly AS (
  SELECT supplier_id, date_trunc('week', received_date) AS week,
         COUNT(*) AS lots, SUM(defective) AS defects
  FROM pg.ops.mfg_supplier_lots
  GROUP BY 1, 2
)
SELECT supplier_id, week, lots, defects,
       SUM(defects) OVER w4 * 1.0 / SUM(lots) OVER w4                                 AS rolling_rate_4w,
       RANK() OVER (PARTITION BY week ORDER BY defects DESC)                         AS rank_in_week,
       defects - LAG(defects) OVER (PARTITION BY supplier_id ORDER BY week)          AS wow_change
FROM weekly
WINDOW w4 AS (PARTITION BY supplier_id ORDER BY week ROWS BETWEEN 3 PRECEDING AND CURRENT ROW)
ORDER BY week DESC, rank_in_week
LIMIT 20;

-- 3. SUBQUERY + DATA QUALITY: latest quality run, failures only, with the owner of the affected unit
SELECT q.scenario, q.dimension, q.check_name, q.failed_rows, q.rows_checked, q.detail
FROM lake.quality.quality_results q
WHERE q.run_id = (SELECT max(run_id) FROM lake.quality.quality_results)
  AND q.status = 'fail'
ORDER BY q.scenario, q.dimension;

-- 4. MODEL MONITORING: weeks where AUC fell more than 0.05 below the first production window
SELECT scenario, window_start, auc,
       first_value(auc) OVER (PARTITION BY scenario ORDER BY window_start) - auc AS auc_drop,
       psi_drift_feature
FROM lake.quality.model_evaluations
ORDER BY scenario, window_start;

-- 5. GOVERNANCE: who decided what, and how quickly (audit events in the lake)
SELECT scenario, actor, action, COUNT(*) AS events, min(event_time) AS first_seen, max(event_time) AS last_seen
FROM lake.quality.audit_events
WHERE action LIKE 'approval.%'
GROUP BY scenario, actor, action
ORDER BY scenario, action;

-- 6. EXECUTIVE ROADMAP: open milestones in the next 30 days with the accountable owner from master data
SELECT r.end_date, r.issue_id, r.severity, r.phase, r.stage_name, r.owner AS stage_owner,
       o.unit_name, o.accountable_owner, r.schedule
FROM lake.quality.resolution_roadmap r
LEFT JOIN pg.ops.org_units o ON o.unit_id = r.subject AND o.scenario = r.scenario
WHERE r.state <> 'done' AND r.end_date <= r.as_of + INTERVAL '30' DAY
ORDER BY r.end_date, r.severity;

-- 7. PERFORMANCE ENGINEERING: inspect the plan - the merchant filter is pushed into PostgreSQL,
--    the scenario filter is applied while scanning Parquet, and the join is distributed.
EXPLAIN
SELECT t.merchant_id, count(*) AS predictions
FROM lake.quality.model_predictions p
JOIN pg.ops.fin_transactions t ON t.txn_id = p.entity_id
WHERE p.scenario = 'finance' AND t.merchant_id = 'MER-007'
GROUP BY t.merchant_id;
