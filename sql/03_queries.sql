-- PacketPulse audit queries for MySQL 8.0+
-- Each query starts with a "-- Qnn." line so the app can load it

USE packetpulse;

-- Q01. Port scan detection
-- Which sources probed 10+ distinct TCP ports on one target in a session?
SELECT ss.session_id,
       ss.session_name,
       sd.hostname                  AS scanner,
       si.ip_address                AS scanner_ip,
       td.hostname                  AS target,
       COUNT(DISTINCT t.dst_port)   AS distinct_ports,
       MIN(t.dst_port)              AS lowest_port,
       MAX(t.dst_port)              AS highest_port,
       SUM(p.status = 'Dropped')    AS blocked_probes
FROM packets p
INNER JOIN tcp_packets t          ON t.packet_id = p.packet_id
INNER JOIN simulation_sessions ss ON ss.session_id = p.session_id
INNER JOIN interfaces si          ON si.interface_id = p.src_interface_id
INNER JOIN devices sd             ON sd.device_id = si.device_id
INNER JOIN interfaces ti          ON ti.interface_id = p.dst_interface_id
INNER JOIN devices td             ON td.device_id = ti.device_id
WHERE t.tcp_flags = 'SYN'
GROUP BY ss.session_id, ss.session_name, sd.hostname, si.ip_address, td.hostname
HAVING COUNT(DISTINCT t.dst_port) >= 10
ORDER BY distinct_ports DESC;

-- Q02. Top bandwidth talkers per session
-- Who sent the most bytes in each session, ranked with RANK()?
WITH device_bytes AS (
    SELECT p.session_id,
           d.hostname,
           d.device_type,
           COUNT(*)          AS packets_sent,
           SUM(p.size_bytes) AS bytes_sent
    FROM packets p
    INNER JOIN interfaces i ON i.interface_id = p.src_interface_id
    INNER JOIN devices d    ON d.device_id = i.device_id
    GROUP BY p.session_id, d.hostname, d.device_type
)
SELECT session_id,
       hostname,
       device_type,
       packets_sent,
       bytes_sent,
       RANK() OVER (PARTITION BY session_id ORDER BY bytes_sent DESC) AS talker_rank,
       ROUND(100 * bytes_sent / SUM(bytes_sent) OVER (PARTITION BY session_id), 2) AS pct_of_session
FROM device_bytes
ORDER BY session_id, talker_rank;

-- Q03. Open high-risk alerts per analyst
-- How many High/Critical alerts are still unacknowledged for each analyst's sessions?
SELECT an.analyst_id,
       an.full_name,
       an.role,
       COUNT(a.alert_id)                             AS open_high_critical,
       SUM(CASE WHEN a.severity = 'Critical' THEN 1 ELSE 0 END) AS open_critical,
       MIN(a.triggered_at)                           AS oldest_open_alert
FROM analysts an
LEFT JOIN simulation_sessions ss ON ss.analyst_id = an.analyst_id
LEFT JOIN alerts a               ON a.session_id = ss.session_id
                                AND a.is_acknowledged = FALSE
                                AND a.severity IN ('High', 'Critical')
GROUP BY an.analyst_id, an.full_name, an.role
ORDER BY open_high_critical DESC, an.full_name;

-- Q04. Packet drop rate by scenario
-- What share of packets is dropped or retransmitted in each scenario type?
SELECT ss.scenario_type,
       COUNT(DISTINCT ss.session_id)                              AS sessions,
       COUNT(p.packet_id)                                         AS total_packets,
       SUM(CASE WHEN p.status = 'Dropped' THEN 1 ELSE 0 END)       AS dropped,
       SUM(CASE WHEN p.status = 'Retransmitted' THEN 1 ELSE 0 END) AS retransmitted,
       ROUND(100 * SUM(CASE WHEN p.status = 'Dropped' THEN 1 ELSE 0 END)
             / NULLIF(COUNT(p.packet_id), 0), 2)                  AS drop_rate_pct,
       CASE
           WHEN SUM(p.status = 'Dropped') / NULLIF(COUNT(p.packet_id), 0) >= 0.10 THEN 'Unhealthy'
           WHEN SUM(p.status = 'Dropped') / NULLIF(COUNT(p.packet_id), 0) >= 0.03 THEN 'Watch'
           ELSE 'Healthy'
       END                                                        AS link_health
FROM simulation_sessions ss
LEFT JOIN packets p ON p.session_id = ss.session_id
GROUP BY ss.scenario_type
ORDER BY drop_rate_pct DESC;

-- Q05. Protocol distribution per subnet
-- What mix of TCP, UDP and ICMP leaves each subnet?
SELECT sn.subnet_name,
       sn.cidr_block,
       COUNT(p.packet_id)                                    AS packets_out,
       SUM(CASE WHEN p.protocol = 'TCP'  THEN 1 ELSE 0 END)  AS tcp,
       SUM(CASE WHEN p.protocol = 'UDP'  THEN 1 ELSE 0 END)  AS udp,
       SUM(CASE WHEN p.protocol = 'ICMP' THEN 1 ELSE 0 END)  AS icmp,
       ROUND(100 * SUM(p.protocol = 'TCP') / NULLIF(COUNT(p.packet_id), 0), 1) AS tcp_pct
FROM subnets sn
LEFT JOIN devices d     ON d.subnet_id = sn.subnet_id
LEFT JOIN interfaces i  ON i.device_id = d.device_id
LEFT JOIN packets p     ON p.src_interface_id = i.interface_id
GROUP BY sn.subnet_id, sn.subnet_name, sn.cidr_block
ORDER BY packets_out DESC;

-- Q06. Clean devices vs repeat offenders
-- Which devices sent packets that caused zero, one, or many alerts?
SELECT d.hostname,
       d.device_type,
       sn.subnet_name,
       COUNT(DISTINCT a.alert_id) AS alerts_caused,
       CASE
           WHEN COUNT(DISTINCT a.alert_id) = 0 THEN 'Clean'
           WHEN COUNT(DISTINCT a.alert_id) = 1 THEN 'One-off'
           ELSE 'Repeat offender'
       END                         AS classification
FROM devices d
INNER JOIN subnets sn   ON sn.subnet_id = d.subnet_id
LEFT JOIN interfaces i  ON i.device_id = d.device_id
LEFT JOIN packets p     ON p.src_interface_id = i.interface_id
LEFT JOIN alerts a      ON a.packet_id = p.packet_id
GROUP BY d.device_id, d.hostname, d.device_type, sn.subnet_name
ORDER BY alerts_caused DESC, d.hostname;

-- Q07. Devices above their subnet's average outbound bytes
-- Which devices send more bytes than the average device in the same subnet? (correlated subquery)
SELECT d.hostname,
       sn.subnet_name,
       out_bytes.total_bytes,
       ROUND((SELECT AVG(x.total_bytes)
              FROM (SELECT d2.device_id, d2.subnet_id, SUM(p2.size_bytes) AS total_bytes
                    FROM devices d2
                    INNER JOIN interfaces i2 ON i2.device_id = d2.device_id
                    INNER JOIN packets p2    ON p2.src_interface_id = i2.interface_id
                    GROUP BY d2.device_id, d2.subnet_id) x
              WHERE x.subnet_id = d.subnet_id), 1) AS subnet_avg_bytes
FROM devices d
INNER JOIN subnets sn ON sn.subnet_id = d.subnet_id
INNER JOIN (SELECT i.device_id, SUM(p.size_bytes) AS total_bytes
            FROM interfaces i
            INNER JOIN packets p ON p.src_interface_id = i.interface_id
            GROUP BY i.device_id) out_bytes ON out_bytes.device_id = d.device_id
WHERE out_bytes.total_bytes > (SELECT AVG(x.total_bytes)
                               FROM (SELECT d2.device_id, d2.subnet_id, SUM(p2.size_bytes) AS total_bytes
                                     FROM devices d2
                                     INNER JOIN interfaces i2 ON i2.device_id = d2.device_id
                                     INNER JOIN packets p2    ON p2.src_interface_id = i2.interface_id
                                     GROUP BY d2.device_id, d2.subnet_id) x
                               WHERE x.subnet_id = d.subnet_id)
ORDER BY out_bytes.total_bytes DESC;

-- Q08. Rule effectiveness
-- How often has each rule fired, how many were acknowledged, and which rules never fired?
SELECT r.rule_name,
       r.protocol_filter,
       r.severity,
       r.is_enabled,
       COUNT(a.alert_id)                                 AS times_fired,
       SUM(CASE WHEN a.is_acknowledged THEN 1 ELSE 0 END) AS acknowledged,
       CASE
           WHEN COUNT(a.alert_id) = 0 THEN 'Never fired'
           ELSE CONCAT(ROUND(100 * SUM(a.is_acknowledged) / COUNT(a.alert_id), 0), '% acknowledged')
       END                                               AS review_status
FROM alert_rules r
LEFT JOIN alerts a ON a.rule_id = r.rule_id
GROUP BY r.rule_id, r.rule_name, r.protocol_filter, r.severity, r.is_enabled
ORDER BY times_fired DESC, r.rule_name;

-- Q09. Restricted port access attempts
-- Who tried to reach a port listed in an enabled restricted-port rule, and was it blocked?
SELECT p.packet_id,
       p.captured_at,
       CONCAT(sd.hostname, ' (', si.ip_address, ')') AS source,
       CONCAT(td.hostname, ' (', ti.ip_address, ')') AS destination,
       t.dst_port,
       r.rule_name,
       p.status
FROM tcp_packets t
INNER JOIN packets p     ON p.packet_id = t.packet_id
INNER JOIN interfaces si ON si.interface_id = p.src_interface_id
INNER JOIN devices sd    ON sd.device_id = si.device_id
INNER JOIN interfaces ti ON ti.interface_id = p.dst_interface_id
INNER JOIN devices td    ON td.device_id = ti.device_id
INNER JOIN alert_rules r ON r.restricted_port = t.dst_port
                        AND r.is_enabled = TRUE
                        AND r.protocol_filter IN ('TCP', 'ALL')
ORDER BY p.captured_at, p.packet_id;

-- Q10. Traffic on unhealthy interfaces
-- Which Down or Degraded interfaces still show traffic, and how bad is their latency?
SELECT i.interface_id,
       d.hostname,
       i.interface_name,
       i.status,
       COUNT(p.packet_id)            AS packets_seen,
       ROUND(AVG(p.latency_ms), 3)   AS avg_latency_ms,
       MAX(p.latency_ms)             AS worst_latency_ms,
       SUM(p.status = 'Dropped')     AS dropped
FROM interfaces i
INNER JOIN devices d ON d.device_id = i.device_id
INNER JOIN packets p ON p.src_interface_id = i.interface_id
                     OR p.dst_interface_id = i.interface_id
WHERE i.interface_id IN (SELECT interface_id FROM interfaces WHERE status IN ('Down', 'Degraded'))
GROUP BY i.interface_id, d.hostname, i.interface_name, i.status
ORDER BY avg_latency_ms DESC;

-- Q11. Running byte total over each session
-- How fast does traffic volume build up inside a session? (SUM() OVER)
SELECT p.session_id,
       p.packet_id,
       p.captured_at,
       p.protocol,
       p.size_bytes,
       SUM(p.size_bytes) OVER (PARTITION BY p.session_id
                               ORDER BY p.captured_at, p.packet_id)  AS running_bytes,
       ROW_NUMBER() OVER (PARTITION BY p.session_id
                          ORDER BY p.captured_at, p.packet_id)       AS packet_seq
FROM packets p
ORDER BY p.session_id, packet_seq;

-- Q12. Half-open TCP connections
-- Which SYN packets never got a SYN,ACK back on the same port pair? (correlated NOT EXISTS)
SELECT p.session_id,
       p.packet_id,
       si.ip_address AS src_ip,
       t.src_port,
       ti.ip_address AS dst_ip,
       t.dst_port,
       p.status
FROM packets p
INNER JOIN tcp_packets t ON t.packet_id = p.packet_id
INNER JOIN interfaces si ON si.interface_id = p.src_interface_id
INNER JOIN interfaces ti ON ti.interface_id = p.dst_interface_id
WHERE t.tcp_flags = 'SYN'
  AND NOT EXISTS (SELECT 1
                  FROM packets r
                  INNER JOIN tcp_packets rt ON rt.packet_id = r.packet_id
                  WHERE r.session_id = p.session_id
                    AND r.src_interface_id = p.dst_interface_id
                    AND r.dst_interface_id = p.src_interface_id
                    AND rt.src_port = t.dst_port
                    AND rt.dst_port = t.src_port
                    AND rt.tcp_flags = 'SYN,ACK')
ORDER BY p.session_id, p.packet_id;

-- Q13. Session alert load vs incident coverage
-- Which sessions raised alerts, and do they have an incident report yet?
SELECT ss.session_id,
       ss.session_name,
       ss.scenario_type,
       COALESCE(an.full_name, 'Unassigned')            AS analyst,
       COUNT(DISTINCT a.alert_id)                      AS alerts,
       COUNT(DISTINCT ir.report_id)                    AS reports,
       COALESCE(MAX(ir.resolution_status), 'No report') AS latest_report_status,
       TIMESTAMPDIFF(SECOND, ss.started_at, ss.ended_at) AS duration_sec
FROM simulation_sessions ss
LEFT JOIN analysts an         ON an.analyst_id = ss.analyst_id
LEFT JOIN alerts a            ON a.session_id = ss.session_id
LEFT JOIN incident_reports ir ON ir.session_id = ss.session_id
GROUP BY ss.session_id, ss.session_name, ss.scenario_type, an.full_name, ss.started_at, ss.ended_at
HAVING COUNT(DISTINCT a.alert_id) > 0
ORDER BY alerts DESC;

-- Q14. Peak packets per second in each session
-- What was the busiest second of each session, and which protocol dominated it?
WITH per_second AS (
    SELECT session_id,
           captured_at,
           COUNT(*)                        AS pkts,
           SUM(protocol = 'TCP')           AS tcp,
           SUM(protocol = 'UDP')           AS udp,
           SUM(protocol = 'ICMP')          AS icmp
    FROM packets
    GROUP BY session_id, captured_at
),
ranked AS (
    SELECT ps.*,
           DENSE_RANK() OVER (PARTITION BY session_id ORDER BY pkts DESC) AS busy_rank
    FROM per_second ps
)
SELECT r.session_id,
       ss.scenario_type,
       r.captured_at AS busiest_second,
       r.pkts        AS packets_in_second,
       CASE
           WHEN r.tcp >= r.udp AND r.tcp >= r.icmp THEN 'TCP'
           WHEN r.udp >= r.icmp THEN 'UDP'
           ELSE 'ICMP'
       END           AS dominant_protocol
FROM ranked r
INNER JOIN simulation_sessions ss ON ss.session_id = r.session_id
WHERE r.busy_rank = 1
ORDER BY r.session_id, r.captured_at;

-- Q15. Analyst workload leaderboard
-- How much work has each analyst handled across sessions, packets, alerts and reports?
WITH work AS (
    SELECT an.analyst_id,
           an.full_name,
           an.role,
           (SELECT COUNT(*) FROM simulation_sessions s WHERE s.analyst_id = an.analyst_id) AS sessions_run,
           (SELECT COALESCE(SUM(s.total_packets), 0)
              FROM simulation_sessions s WHERE s.analyst_id = an.analyst_id)              AS packets_simulated,
           (SELECT COUNT(*) FROM alerts a
              INNER JOIN simulation_sessions s ON s.session_id = a.session_id
              WHERE s.analyst_id = an.analyst_id)                                          AS alerts_raised,
           (SELECT COUNT(*) FROM incident_reports ir WHERE ir.analyst_id = an.analyst_id)  AS reports_written
    FROM analysts an
)
SELECT full_name,
       role,
       sessions_run,
       packets_simulated,
       alerts_raised,
       reports_written,
       DENSE_RANK() OVER (ORDER BY reports_written + sessions_run DESC) AS workload_rank
FROM work
ORDER BY workload_rank, full_name;
