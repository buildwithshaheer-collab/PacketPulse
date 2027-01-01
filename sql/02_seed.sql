-- PacketPulse sample data for MySQL 8.0+
-- run after 01_schema.sql

USE packetpulse;

SET FOREIGN_KEY_CHECKS = 1;
START TRANSACTION;

INSERT INTO analysts (analyst_id, full_name, email, role, created_at) VALUES
    (1, 'Ayesha Siddiqui', 'ayesha.siddiqui@packetpulse.local', 'Admin', '2026-11-02 09:15:00'),
    (2, 'Bilal Chaudhry', 'bilal.chaudhry@packetpulse.local', 'Security Analyst', '2026-11-03 10:40:00'),
    (3, 'Hira Malik', 'hira.malik@packetpulse.local', 'Network Engineer', '2026-11-05 14:05:00'),
    (4, 'Usman Tariq', 'usman.tariq@packetpulse.local', 'Viewer', '2026-11-10 11:20:00');

INSERT INTO subnets (subnet_id, subnet_name, cidr_block, vlan_id, description) VALUES
    (1, 'Core-Backbone', '10.0.0.0/24', 10, 'Router and firewall transit links'),
    (2, 'Corporate-LAN', '10.10.0.0/24', 20, 'Staff workstations and laptops'),
    (3, 'Server-DMZ', '172.16.0.0/24', 30, 'Public web and internal database servers'),
    (4, 'Guest-WiFi', '192.168.50.0/24', 40, 'Untrusted guest wireless clients');

-- supertype rows first, then matching subtype rows
INSERT INTO devices (device_id, hostname, device_type, os_version, is_active, subnet_id) VALUES
    (1, 'core-rtr-01', 'Router', 'Cisco IOS XE 17.9', TRUE, 1),
    (2, 'edge-rtr-01', 'Router', 'Juniper Junos 23.2', TRUE, 1),
    (3, 'dist-rtr-02', 'Router', 'MikroTik RouterOS 7.14', TRUE, 2),
    (4, 'perimeter-fw-01', 'Firewall', 'Palo Alto PAN-OS 11.1', TRUE, 3),
    (5, 'internal-fw-02', 'Firewall', 'FortiOS 7.4', TRUE, 2),
    (6, 'hr-ws-014', 'Host', 'Windows 11 23H2', TRUE, 2),
    (7, 'dev-laptop-22', 'Host', 'Ubuntu 24.04 LTS', TRUE, 2),
    (8, 'web-srv-01', 'Host', 'Ubuntu Server 22.04 LTS', TRUE, 3),
    (9, 'db-srv-01', 'Host', 'RHEL 9.4', TRUE, 3),
    (10, 'guest-tab-07', 'Host', 'Android 14', FALSE, 4);

INSERT INTO routers (device_id, routing_protocol, max_routes) VALUES
    (1, 'OSPF', 50000),
    (2, 'BGP', 800000),
    (3, 'RIP', 2000);

INSERT INTO firewalls (device_id, inspection_mode, max_rules) VALUES
    (4, 'Next-Gen DPI', 10000),
    (5, 'Stateful', 4000);

INSERT INTO hosts (device_id, owner_department, endpoint_type) VALUES
    (6, 'Human Resources', 'Workstation'),
    (7, 'Engineering', 'Laptop'),
    (8, 'IT Operations', 'Server'),
    (9, 'IT Operations', 'Server'),
    (10, 'Guest', 'Tablet');

INSERT INTO interfaces (interface_id, device_id, interface_name, ip_address, mac_address, bandwidth_mbps, status) VALUES
    (1, 1, 'Gi0/0', '10.0.0.1', '00:1A:2B:10:00:01', 10000, 'Up'),
    (2, 1, 'Gi0/1', '10.10.0.1', '00:1A:2B:10:00:02', 10000, 'Up'),
    (3, 2, 'ge-0/0/0', '10.0.0.2', '00:1A:2B:20:00:01', 10000, 'Up'),
    (4, 2, 'ge-0/0/1', '192.168.50.1', '00:1A:2B:20:00:02', 1000, 'Up'),
    (5, 3, 'ether1', '10.10.0.2', '4C:5E:0C:30:00:01', 1000, 'Up'),
    (6, 3, 'ether2', '10.0.0.3', '4C:5E:0C:30:00:02', 1000, 'Degraded'),
    (7, 4, 'ethernet1/1', '172.16.0.1', '00:86:9C:40:00:01', 10000, 'Up'),
    (8, 4, 'ethernet1/2', '10.0.0.4', '00:86:9C:40:00:02', 10000, 'Up'),
    (9, 5, 'port1', '10.10.0.3', '00:09:0F:50:00:01', 1000, 'Up'),
    (10, 5, 'port2', '10.0.0.5', '00:09:0F:50:00:02', 1000, 'Up'),
    (11, 6, 'eth0', '10.10.0.14', 'D4:BE:D9:60:00:0E', 1000, 'Up'),
    (12, 7, 'wlan0', '10.10.0.22', 'A4:83:E7:70:00:16', 867, 'Up'),
    (13, 8, 'eth0', '172.16.0.10', '52:54:00:80:00:0A', 10000, 'Up'),
    (14, 9, 'eth0', '172.16.0.20', '52:54:00:90:00:14', 10000, 'Up'),
    (15, 10, 'wlan0', '192.168.50.107', '3C:28:6D:A0:00:6B', 300, 'Down');

-- rate rules: TCP = SYN rate, ICMP = echo rate, ALL = drop rate
INSERT INTO alert_rules (rule_id, rule_name, protocol_filter, max_packet_size, restricted_port,
                         rate_threshold_per_sec, severity, is_enabled, description) VALUES
    (1, 'Oversized Packet', 'ALL', 1500, NULL, NULL, 'High', TRUE,
        'Any packet larger than a standard 1500 byte Ethernet MTU'),
    (2, 'Restricted Port SSH (22)', 'TCP', NULL, 22, NULL, 'High', TRUE,
        'SSH access is only allowed from the admin jump host'),
    (3, 'Restricted Port Telnet (23)', 'TCP', NULL, 23, NULL, 'Critical', TRUE,
        'Telnet is plaintext and banned on every segment'),
    (4, 'Restricted Port RDP (3389)', 'TCP', NULL, 3389, NULL, 'High', TRUE,
        'Remote desktop exposure is a common ransomware entry point'),
    (5, 'SYN Flood Burst', 'TCP', NULL, NULL, 50, 'Critical', TRUE,
        'More than 50 bare SYN packets in one second'),
    (6, 'ICMP Ping Spike', 'ICMP', NULL, NULL, 20, 'Medium', TRUE,
        'More than 20 ICMP echo requests in one second'),
    (7, 'Dropped Packet Threshold', 'ALL', NULL, NULL, 10, 'Medium', TRUE,
        'More than 10 dropped packets in one second');

INSERT INTO simulation_sessions (session_id, session_name, scenario_type, started_at, ended_at,
                                 total_packets, status, analyst_id) VALUES
    (1, 'Baseline office traffic', 'Normal', '2026-12-20 10:00:00', '2026-12-20 10:00:25', 20, 'Completed', 2),
    (2, 'Port scan on DMZ web server', 'Port_Scan', '2026-12-22 14:30:00', '2026-12-22 14:30:09', 29, 'Completed', 3);

INSERT INTO session_devices (session_id, device_id, role_in_session) VALUES
    (1, 1, 'Gateway'),
    (1, 2, 'Gateway'),
    (1, 3, 'Gateway'),
    (1, 4, 'Gateway'),
    (1, 5, 'Gateway'),
    (1, 6, 'Sender'),
    (1, 7, 'Sender'),
    (1, 8, 'Receiver'),
    (1, 9, 'Sender'),
    (1, 10, 'Sender'),
    (2, 1, 'Gateway'),
    (2, 2, 'Gateway'),
    (2, 6, 'Sender'),
    (2, 7, 'Sender'),
    (2, 8, 'Target'),
    (2, 9, 'Receiver'),
    (2, 10, 'Attacker');

INSERT INTO packets (packet_id, session_id, src_interface_id, dst_interface_id, protocol,
                     size_bytes, ttl, latency_ms, status, captured_at) VALUES
    (1, 1, 11, 13, 'TCP', 60, 128, 1.842, 'Delivered', '2026-12-20 10:00:01'),
    (2, 1, 13, 11, 'TCP', 60, 64, 1.911, 'Delivered', '2026-12-20 10:00:01'),
    (3, 1, 11, 13, 'TCP', 52, 128, 1.775, 'Delivered', '2026-12-20 10:00:02'),
    (4, 1, 11, 13, 'TCP', 583, 128, 2.304, 'Delivered', '2026-12-20 10:00:02'),
    (5, 1, 13, 11, 'TCP', 1460, 64, 3.118, 'Delivered', '2026-12-20 10:00:03'),
    (6, 1, 13, 11, 'TCP', 1460, 64, 3.402, 'Retransmitted', '2026-12-20 10:00:03'),
    (7, 1, 12, 2, 'UDP', 74, 64, 0.912, 'Delivered', '2026-12-20 10:00:04'),
    (8, 1, 2, 12, 'UDP', 122, 255, 0.947, 'Delivered', '2026-12-20 10:00:04'),
    (9, 1, 7, 10, 'UDP', 90, 64, 0.655, 'Delivered', '2026-12-20 10:00:06'),
    (10, 1, 12, 14, 'TCP', 60, 64, 2.617, 'Delivered', '2026-12-20 10:00:08'),
    (11, 1, 14, 12, 'TCP', 60, 64, 2.701, 'Delivered', '2026-12-20 10:00:08'),
    (12, 1, 12, 14, 'TCP', 412, 64, 2.889, 'Delivered', '2026-12-20 10:00:09'),
    (13, 1, 11, 2, 'ICMP', 74, 128, 0.402, 'Delivered', '2026-12-20 10:00:11'),
    (14, 1, 2, 11, 'ICMP', 74, 255, 0.398, 'Delivered', '2026-12-20 10:00:11'),
    (15, 1, 14, 13, 'TCP', 8960, 64, 6.214, 'Delivered', '2026-12-20 10:00:15'),
    (16, 1, 1, 9, 'UDP', 210, 255, 0.733, 'Delivered', '2026-12-20 10:00:18'),
    (17, 1, 6, 9, 'UDP', 98, 254, 12.560, 'Dropped', '2026-12-20 10:00:20'),
    (18, 1, 9, 6, 'ICMP', 56, 64, 11.902, 'Dropped', '2026-12-20 10:00:21'),
    (19, 1, 15, 4, 'TCP', 60, 64, 4.102, 'Delivered', '2026-12-20 10:00:24'),
    (20, 1, 15, 4, 'TCP', 52, 64, 4.380, 'Delivered', '2026-12-20 10:00:25'),
    (21, 2, 15, 13, 'TCP', 44, 52, 0.951, 'Delivered', '2026-12-22 14:30:02'),
    (22, 2, 13, 15, 'TCP', 40, 64, 0.893, 'Delivered', '2026-12-22 14:30:02'),
    (23, 2, 15, 13, 'TCP', 44, 52, 1.612, 'Delivered', '2026-12-22 14:30:02'),
    (24, 2, 13, 15, 'TCP', 44, 64, 0.938, 'Delivered', '2026-12-22 14:30:02'),
    (25, 2, 15, 13, 'TCP', 44, 52, 0.912, 'Delivered', '2026-12-22 14:30:02'),
    (26, 2, 13, 15, 'TCP', 40, 64, 1.682, 'Delivered', '2026-12-22 14:30:02'),
    (27, 2, 15, 13, 'TCP', 44, 52, 0.895, 'Delivered', '2026-12-22 14:30:02'),
    (28, 2, 13, 15, 'TCP', 40, 64, 0.998, 'Delivered', '2026-12-22 14:30:02'),
    (29, 2, 15, 13, 'TCP', 44, 52, 1.157, 'Delivered', '2026-12-22 14:30:02'),
    (30, 2, 13, 15, 'TCP', 40, 64, 1.733, 'Delivered', '2026-12-22 14:30:02'),
    (31, 2, 15, 13, 'TCP', 44, 52, 0.899, 'Delivered', '2026-12-22 14:30:03'),
    (32, 2, 13, 15, 'TCP', 44, 64, 1.435, 'Delivered', '2026-12-22 14:30:03'),
    (33, 2, 15, 13, 'TCP', 44, 52, 0.875, 'Delivered', '2026-12-22 14:30:03'),
    (34, 2, 13, 15, 'TCP', 40, 64, 1.013, 'Delivered', '2026-12-22 14:30:03'),
    (35, 2, 15, 13, 'TCP', 44, 52, 1.471, 'Dropped', '2026-12-22 14:30:03'),
    (36, 2, 15, 13, 'TCP', 44, 52, 0.988, 'Delivered', '2026-12-22 14:30:03'),
    (37, 2, 13, 15, 'TCP', 44, 64, 1.696, 'Delivered', '2026-12-22 14:30:03'),
    (38, 2, 15, 13, 'TCP', 44, 52, 1.089, 'Dropped', '2026-12-22 14:30:03'),
    (39, 2, 15, 13, 'TCP', 44, 52, 1.714, 'Delivered', '2026-12-22 14:30:04'),
    (40, 2, 13, 15, 'TCP', 40, 64, 1.396, 'Delivered', '2026-12-22 14:30:04'),
    (41, 2, 15, 13, 'TCP', 44, 52, 1.676, 'Delivered', '2026-12-22 14:30:04'),
    (42, 2, 13, 15, 'TCP', 40, 64, 1.703, 'Delivered', '2026-12-22 14:30:04'),
    (43, 2, 15, 13, 'TCP', 44, 52, 1.790, 'Dropped', '2026-12-22 14:30:04'),
    (44, 2, 15, 13, 'TCP', 44, 52, 1.889, 'Delivered', '2026-12-22 14:30:04'),
    (45, 2, 13, 15, 'TCP', 40, 64, 2.044, 'Delivered', '2026-12-22 14:30:04'),
    (46, 2, 15, 13, 'ICMP', 4028, 52, 5.871, 'Dropped', '2026-12-22 14:30:06'),
    (47, 2, 12, 14, 'TCP', 388, 64, 2.455, 'Delivered', '2026-12-22 14:30:07'),
    (48, 2, 11, 2, 'UDP', 74, 128, 0.881, 'Delivered', '2026-12-22 14:30:08'),
    (49, 2, 8, 3, 'ICMP', 74, 64, 0.611, 'Delivered', '2026-12-22 14:30:09');

INSERT INTO tcp_packets (packet_id, src_port, dst_port, seq_number, ack_number, tcp_flags) VALUES
    (1, 51544, 443, 1390951128, 0, 'SYN'),
    (2, 443, 51544, 647992279, 1390951129, 'SYN,ACK'),
    (3, 51544, 443, 1390951129, 647992280, 'ACK'),
    (4, 51544, 443, 1390951129, 647992280, 'PSH,ACK'),
    (5, 443, 51544, 647992280, 1390951660, 'PSH,ACK'),
    (6, 443, 51544, 647992280, 1390951660, 'PSH,ACK'),
    (10, 40122, 3306, 1695853998, 0, 'SYN'),
    (11, 3306, 40122, 2795842288, 1695853999, 'SYN,ACK'),
    (12, 40122, 3306, 1695853999, 2795842289, 'PSH,ACK'),
    (15, 50211, 873, 207488624, 311211475, 'PSH,ACK'),
    (19, 38211, 80, 3527446212, 0, 'SYN'),
    (20, 38211, 80, 3527446213, 2301695691, 'FIN,ACK'),
    (21, 61000, 21, 2503155453, 0, 'SYN'),
    (22, 21, 61000, 0, 1, 'RST,ACK'),
    (23, 61001, 22, 161142648, 0, 'SYN'),
    (24, 22, 61001, 1796135739, 1, 'SYN,ACK'),
    (25, 61002, 23, 389709433, 0, 'SYN'),
    (26, 23, 61002, 0, 1, 'RST,ACK'),
    (27, 61003, 25, 2428705135, 0, 'SYN'),
    (28, 25, 61003, 0, 1, 'RST,ACK'),
    (29, 61004, 53, 2694905173, 0, 'SYN'),
    (30, 53, 61004, 0, 1, 'RST,ACK'),
    (31, 61005, 80, 2514981269, 0, 'SYN'),
    (32, 80, 61005, 949639216, 1, 'SYN,ACK'),
    (33, 61006, 110, 3687193963, 0, 'SYN'),
    (34, 110, 61006, 0, 1, 'RST,ACK'),
    (35, 61007, 139, 2322328204, 0, 'SYN'),
    (36, 61008, 443, 1325019352, 0, 'SYN'),
    (37, 443, 61008, 2929279284, 1, 'SYN,ACK'),
    (38, 61009, 445, 2498053681, 0, 'SYN'),
    (39, 61010, 3306, 806999909, 0, 'SYN'),
    (40, 3306, 61010, 0, 1, 'RST,ACK'),
    (41, 61011, 3389, 269776599, 0, 'SYN'),
    (42, 3389, 61011, 0, 1, 'RST,ACK'),
    (43, 61012, 5900, 2132184004, 0, 'SYN'),
    (44, 61013, 8080, 1836594974, 0, 'SYN'),
    (45, 8080, 61013, 0, 1, 'RST,ACK'),
    (47, 40310, 3306, 1999844784, 2515069041, 'PSH,ACK');

INSERT INTO udp_packets (packet_id, src_port, dst_port, udp_length) VALUES
    (7, 53012, 53, 54),
    (8, 53, 53012, 102),
    (9, 123, 123, 70),
    (16, 514, 514, 190),
    (17, 161, 161, 78),
    (48, 55001, 53, 54);

INSERT INTO icmp_packets (packet_id, icmp_type, icmp_code, message_label) VALUES
    (13, 8, 0, 'Echo Request'),
    (14, 0, 0, 'Echo Reply'),
    (18, 3, 1, 'Destination Host Unreachable'),
    (46, 8, 0, 'Echo Request'),
    (49, 8, 0, 'Echo Request');

INSERT INTO alerts (session_id, packet_id, rule_id, severity, details, is_acknowledged, triggered_at) VALUES
    (1, 15, 1, 'High', 'Oversized packet: 8960 bytes > 1500 byte limit (db-srv-01 -> web-srv-01)', TRUE, '2026-12-20 10:00:15'),
    (2, 23, 2, 'High', 'Restricted port 22 (SSH) contacted by 192.168.50.107', TRUE, '2026-12-22 14:30:02'),
    (2, 25, 3, 'Critical', 'Restricted port 23 (Telnet) contacted by 192.168.50.107', FALSE, '2026-12-22 14:30:02'),
    (2, 41, 4, 'High', 'Restricted port 3389 (RDP) contacted by 192.168.50.107', FALSE, '2026-12-22 14:30:04'),
    (2, 46, 1, 'High', 'Oversized packet: 4028 bytes > 1500 byte limit (ICMP probe from 192.168.50.107)', FALSE, '2026-12-22 14:30:06');

INSERT INTO incident_reports (session_id, analyst_id, title, summary, recommendation,
                              resolution_status, created_at) VALUES
    (1, 2, 'Jumbo frame from db-srv-01 during nightly backup',
        'A single 8960 byte rsync frame crossed the DMZ link where the MTU is 1500. The web server accepted it but the transfer was fragmented upstream.',
        'Either enable jumbo frames end to end on the DMZ switch or cap the backup job MTU at 1500.',
        'Resolved', '2026-12-20 11:05:00'),
    (2, 3, 'External port scan against web-srv-01',
        'guest-tab-07 swept 14 common ports on web-srv-01 within four seconds, including SSH, Telnet and RDP. Three ports were dropped by perimeter-fw-01.',
        'Isolate the guest VLAN from the DMZ, block 22/23/3389 at the edge and review DHCP logs for the tablet owner.',
        'Investigating', '2026-12-22 15:10:00');

COMMIT;
