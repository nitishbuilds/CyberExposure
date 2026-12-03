-- Run with SQLite against data/flagship/warehouse.sqlite3.
-- These are intelligence signals, not measured organizational exposure.
SELECT review_bucket, COUNT(*) AS cves FROM risk_signals GROUP BY 1 ORDER BY 2 DESC;

-- Indian advisories cross-referenced with exploitation and severity signals.
SELECT cve, cvss, in_kev, epss, score_date, certin_advisory_count
FROM risk_signals WHERE certin_advisory_count > 0 AND status <> 'Rejected'
ORDER BY in_kev DESC, epss DESC, cvss DESC;

-- Scores changing between first and last loaded date, within the same model.
WITH dates AS (SELECT MIN(score_date) AS first_day, MAX(score_date) AS last_day FROM epss)
SELECT a.cve, a.score_date AS first_day, b.score_date AS last_day,
       a.score AS first_score, b.score AS last_score, b.score-a.score AS change
FROM epss a JOIN epss b ON a.cve=b.cve AND a.model=b.model CROSS JOIN dates d
JOIN nvd n ON n.cve=a.cve
WHERE a.score_date=d.first_day AND b.score_date=d.last_day AND d.first_day<>d.last_day
AND n.status <> 'Rejected' ORDER BY change DESC LIMIT 25;

-- Source-level monitoring: failures are not hidden by other successful loads.
SELECT source, partition_id, status, started_at, finished_at, detail FROM runs ORDER BY id DESC;
