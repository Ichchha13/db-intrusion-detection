-- ============================================================================
--  04_views.sql  :  Analytics views consumed by the dashboard
-- ============================================================================
USE ids_db;

DROP VIEW IF EXISTS vw_attack_summary;
DROP VIEW IF EXISTS vw_top_attackers;
DROP VIEW IF EXISTS vw_recent_attacks;
DROP VIEW IF EXISTS vw_hourly_trend;
DROP VIEW IF EXISTS vw_active_blocks;
DROP VIEW IF EXISTS vw_kpi;

-- Attacks grouped by category
CREATE VIEW vw_attack_summary AS
SELECT  t.type_name,
        t.default_severity                  AS severity,
        COUNT(*)                            AS total_attacks,
        MAX(da.detected_at)                 AS last_seen
FROM    detected_attacks da
JOIN    attack_signatures s ON da.signature_id = s.signature_id
JOIN    attack_types      t ON s.type_id       = t.type_id
GROUP BY t.type_name, t.default_severity
ORDER BY total_attacks DESC;

-- Most active source IPs (with live blocked status via the function)
CREATE VIEW vw_top_attackers AS
SELECT  ip_address,
        COUNT(*)                            AS total_attacks,
        MAX(detected_at)                    AS last_seen,
        fn_is_blocked(ip_address)           AS currently_blocked
FROM    detected_attacks
GROUP BY ip_address
ORDER BY total_attacks DESC;

-- Newest detections with the offending input
CREATE VIEW vw_recent_attacks AS
SELECT  da.attack_id,
        da.detected_at,
        da.ip_address,
        t.type_name,
        da.severity,
        ql.endpoint,
        ql.raw_input
FROM    detected_attacks da
JOIN    query_logs       ql ON da.log_id       = ql.log_id
JOIN    attack_signatures s ON da.signature_id = s.signature_id
JOIN    attack_types      t ON s.type_id       = t.type_id
ORDER BY da.detected_at DESC;

-- Attacks per hour (trend line)
CREATE VIEW vw_hourly_trend AS
SELECT  DATE_FORMAT(detected_at, '%Y-%m-%d %H:00') AS hour_bucket,
        COUNT(*)                                   AS attacks
FROM    detected_attacks
GROUP BY hour_bucket
ORDER BY hour_bucket DESC;

-- Currently enforced blocks
CREATE VIEW vw_active_blocks AS
SELECT  ip_address, reason, attack_count, blocked_at, expires_at
FROM    blocked_ips
WHERE   is_active = 1
  AND   (expires_at IS NULL OR expires_at > NOW())
ORDER BY blocked_at DESC;

-- Single-row KPI strip for the dashboard header
CREATE VIEW vw_kpi AS
SELECT
    (SELECT COUNT(*) FROM query_logs)                                   AS total_requests,
    (SELECT COUNT(*) FROM detected_attacks)                             AS total_attacks,
    (SELECT COUNT(DISTINCT ip_address) FROM detected_attacks)           AS unique_attackers,
    (SELECT COUNT(*) FROM blocked_ips
        WHERE is_active = 1
          AND (expires_at IS NULL OR expires_at > NOW()))               AS active_blocks;
