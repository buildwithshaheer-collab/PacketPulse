-- PacketPulse schema for MySQL 8.0.16+ / 8.4 LTS (InnoDB)
-- Supertype/subtype tables use class table inheritance

CREATE DATABASE IF NOT EXISTS packetpulse
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_0900_ai_ci;
USE packetpulse;

-- drop in reverse dependency order
DROP TABLE IF EXISTS incident_reports;
DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS icmp_packets;
DROP TABLE IF EXISTS udp_packets;
DROP TABLE IF EXISTS tcp_packets;
DROP TABLE IF EXISTS packets;
DROP TABLE IF EXISTS session_devices;
DROP TABLE IF EXISTS simulation_sessions;
DROP TABLE IF EXISTS interfaces;
DROP TABLE IF EXISTS firewalls;
DROP TABLE IF EXISTS routers;
DROP TABLE IF EXISTS hosts;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS subnets;
DROP TABLE IF EXISTS analysts;

-- people using the system
CREATE TABLE analysts (
    analyst_id  INT AUTO_INCREMENT,
    full_name   VARCHAR(100) NOT NULL,
    email       VARCHAR(150) NOT NULL,
    role        VARCHAR(30)  NOT NULL,
    created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_analysts PRIMARY KEY (analyst_id),
    CONSTRAINT uq_analysts_email UNIQUE (email),
    CONSTRAINT chk_analysts_role
        CHECK (role IN ('Admin', 'Security Analyst', 'Network Engineer', 'Viewer'))
) ENGINE = InnoDB;

CREATE TABLE subnets (
    subnet_id    INT AUTO_INCREMENT,
    subnet_name  VARCHAR(80)  NOT NULL,
    cidr_block   VARCHAR(32)  NOT NULL,
    vlan_id      INT          NOT NULL,
    description  VARCHAR(500) NOT NULL DEFAULT '',
    CONSTRAINT pk_subnets PRIMARY KEY (subnet_id),
    CONSTRAINT uq_subnets_name UNIQUE (subnet_name),
    CONSTRAINT uq_subnets_cidr UNIQUE (cidr_block),
    CONSTRAINT chk_subnets_vlan CHECK (vlan_id BETWEEN 1 AND 4094)
) ENGINE = InnoDB;

-- device supertype
CREATE TABLE devices (
    device_id    INT AUTO_INCREMENT,
    hostname     VARCHAR(100) NOT NULL,
    device_type  VARCHAR(20)  NOT NULL,
    os_version   VARCHAR(80)  NOT NULL,
    is_active    BOOLEAN      NOT NULL DEFAULT TRUE,
    subnet_id    INT          NOT NULL,
    CONSTRAINT pk_devices PRIMARY KEY (device_id),
    CONSTRAINT uq_devices_hostname UNIQUE (hostname),
    CONSTRAINT chk_devices_type CHECK (device_type IN ('Host', 'Router', 'Firewall')),
    INDEX idx_devices_subnet (subnet_id),
    CONSTRAINT fk_devices_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets (subnet_id)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE = InnoDB;

-- device subtypes
CREATE TABLE hosts (
    device_id         INT         NOT NULL,
    owner_department  VARCHAR(80) NOT NULL,
    endpoint_type     VARCHAR(50) NOT NULL DEFAULT 'Workstation',
    CONSTRAINT pk_hosts PRIMARY KEY (device_id),
    CONSTRAINT fk_hosts_device FOREIGN KEY (device_id)
        REFERENCES devices (device_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE routers (
    device_id         INT         NOT NULL,
    routing_protocol  VARCHAR(20) NOT NULL DEFAULT 'OSPF',
    max_routes        INT         NOT NULL,
    CONSTRAINT pk_routers PRIMARY KEY (device_id),
    CONSTRAINT chk_routers_max_routes CHECK (max_routes > 0),
    CONSTRAINT fk_routers_device FOREIGN KEY (device_id)
        REFERENCES devices (device_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE firewalls (
    device_id        INT         NOT NULL,
    inspection_mode  VARCHAR(40) NOT NULL DEFAULT 'Stateful',
    max_rules        INT         NOT NULL,
    CONSTRAINT pk_firewalls PRIMARY KEY (device_id),
    CONSTRAINT chk_firewalls_max_rules CHECK (max_rules > 0),
    CONSTRAINT fk_firewalls_device FOREIGN KEY (device_id)
        REFERENCES devices (device_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE interfaces (
    interface_id    INT AUTO_INCREMENT,
    device_id       INT         NOT NULL,
    interface_name  VARCHAR(32) NOT NULL,
    ip_address      VARCHAR(45) NOT NULL,
    mac_address     VARCHAR(17) NOT NULL,
    bandwidth_mbps  INT         NOT NULL,
    status          VARCHAR(10) NOT NULL DEFAULT 'Up',
    CONSTRAINT pk_interfaces PRIMARY KEY (interface_id),
    CONSTRAINT uq_interfaces_ip UNIQUE (ip_address),
    CONSTRAINT uq_interfaces_mac UNIQUE (mac_address),
    CONSTRAINT uq_interfaces_device_name UNIQUE (device_id, interface_name),
    CONSTRAINT chk_interfaces_bandwidth CHECK (bandwidth_mbps > 0),
    CONSTRAINT chk_interfaces_status CHECK (status IN ('Up', 'Down', 'Degraded')),
    INDEX idx_interfaces_device (device_id),
    CONSTRAINT fk_interfaces_device FOREIGN KEY (device_id)
        REFERENCES devices (device_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE simulation_sessions (
    session_id     INT AUTO_INCREMENT,
    session_name   VARCHAR(120) NOT NULL,
    scenario_type  VARCHAR(20)  NOT NULL,
    started_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ended_at       TIMESTAMP    NULL DEFAULT NULL,
    total_packets  INT          NOT NULL DEFAULT 0,
    status         VARCHAR(12)  NOT NULL DEFAULT 'Running',
    analyst_id     INT          NULL,
    CONSTRAINT pk_simulation_sessions PRIMARY KEY (session_id),
    CONSTRAINT chk_sessions_scenario
        CHECK (scenario_type IN ('Normal', 'Burst_DDoS', 'Port_Scan', 'Packet_Drop', 'Mixed')),
    CONSTRAINT chk_sessions_ended CHECK (ended_at IS NULL OR ended_at >= started_at),
    CONSTRAINT chk_sessions_total CHECK (total_packets >= 0),
    CONSTRAINT chk_sessions_status CHECK (status IN ('Running', 'Completed', 'Aborted')),
    INDEX idx_sessions_analyst (analyst_id),
    CONSTRAINT fk_sessions_analyst FOREIGN KEY (analyst_id)
        REFERENCES analysts (analyst_id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE = InnoDB;

-- M:N bridge between sessions and devices
CREATE TABLE session_devices (
    session_id       INT         NOT NULL,
    device_id        INT         NOT NULL,
    role_in_session  VARCHAR(20) NOT NULL,
    CONSTRAINT pk_session_devices PRIMARY KEY (session_id, device_id),
    CONSTRAINT chk_session_devices_role
        CHECK (role_in_session IN ('Sender', 'Receiver', 'Gateway', 'Target', 'Attacker')),
    INDEX idx_session_devices_session (session_id),
    INDEX idx_session_devices_device (device_id),
    CONSTRAINT fk_session_devices_session FOREIGN KEY (session_id)
        REFERENCES simulation_sessions (session_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_session_devices_device FOREIGN KEY (device_id)
        REFERENCES devices (device_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

-- packet supertype
CREATE TABLE packets (
    packet_id         BIGINT AUTO_INCREMENT,
    session_id        INT            NOT NULL,
    src_interface_id  INT            NOT NULL,
    dst_interface_id  INT            NOT NULL,
    protocol          VARCHAR(4)     NOT NULL,
    size_bytes        INT            NOT NULL,
    ttl               INT            NOT NULL,
    latency_ms        DECIMAL(10, 3) NOT NULL,
    status            VARCHAR(15)    NOT NULL DEFAULT 'Delivered',
    captured_at       TIMESTAMP      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_packets PRIMARY KEY (packet_id),
    CONSTRAINT chk_packets_protocol CHECK (protocol IN ('TCP', 'UDP', 'ICMP')),
    CONSTRAINT chk_packets_size CHECK (size_bytes BETWEEN 20 AND 65535),
    CONSTRAINT chk_packets_ttl CHECK (ttl BETWEEN 1 AND 255),
    CONSTRAINT chk_packets_latency CHECK (latency_ms >= 0),
    CONSTRAINT chk_packets_status CHECK (status IN ('Delivered', 'Dropped', 'Retransmitted')),
    CONSTRAINT chk_packets_src_dst CHECK (src_interface_id <> dst_interface_id),
    INDEX idx_packets_session (session_id),
    INDEX idx_packets_src_interface (src_interface_id),
    INDEX idx_packets_dst_interface (dst_interface_id),
    INDEX idx_packets_captured_at (captured_at),
    CONSTRAINT fk_packets_session FOREIGN KEY (session_id)
        REFERENCES simulation_sessions (session_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    -- RESTRICT on update: these columns are used in a CHECK
    CONSTRAINT fk_packets_src_interface FOREIGN KEY (src_interface_id)
        REFERENCES interfaces (interface_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_packets_dst_interface FOREIGN KEY (dst_interface_id)
        REFERENCES interfaces (interface_id)
        ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE = InnoDB;

-- packet subtypes
CREATE TABLE tcp_packets (
    packet_id   BIGINT      NOT NULL,
    src_port    INT         NOT NULL,
    dst_port    INT         NOT NULL,
    seq_number  BIGINT      NOT NULL,
    ack_number  BIGINT      NOT NULL,
    tcp_flags   VARCHAR(30) NOT NULL,
    CONSTRAINT pk_tcp_packets PRIMARY KEY (packet_id),
    CONSTRAINT chk_tcp_src_port CHECK (src_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_tcp_dst_port CHECK (dst_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_tcp_seq CHECK (seq_number >= 0),
    CONSTRAINT chk_tcp_ack CHECK (ack_number >= 0),
    CONSTRAINT fk_tcp_packets_packet FOREIGN KEY (packet_id)
        REFERENCES packets (packet_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE udp_packets (
    packet_id   BIGINT NOT NULL,
    src_port    INT    NOT NULL,
    dst_port    INT    NOT NULL,
    udp_length  INT    NOT NULL,
    CONSTRAINT pk_udp_packets PRIMARY KEY (packet_id),
    CONSTRAINT chk_udp_src_port CHECK (src_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_udp_dst_port CHECK (dst_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_udp_length CHECK (udp_length >= 8),
    CONSTRAINT fk_udp_packets_packet FOREIGN KEY (packet_id)
        REFERENCES packets (packet_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE icmp_packets (
    packet_id      BIGINT      NOT NULL,
    icmp_type      INT         NOT NULL,
    icmp_code      INT         NOT NULL,
    message_label  VARCHAR(60) NOT NULL,
    CONSTRAINT pk_icmp_packets PRIMARY KEY (packet_id),
    CONSTRAINT chk_icmp_type CHECK (icmp_type BETWEEN 0 AND 255),
    CONSTRAINT chk_icmp_code CHECK (icmp_code BETWEEN 0 AND 255),
    CONSTRAINT fk_icmp_packets_packet FOREIGN KEY (packet_id)
        REFERENCES packets (packet_id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE alert_rules (
    rule_id                 INT AUTO_INCREMENT,
    rule_name               VARCHAR(100) NOT NULL,
    protocol_filter         VARCHAR(4)   NOT NULL DEFAULT 'ALL',
    max_packet_size         INT          NULL,
    restricted_port         INT          NULL,
    rate_threshold_per_sec  INT          NULL,
    severity                VARCHAR(10)  NOT NULL,
    is_enabled              BOOLEAN      NOT NULL DEFAULT TRUE,
    description             VARCHAR(500) NOT NULL DEFAULT '',
    CONSTRAINT pk_alert_rules PRIMARY KEY (rule_id),
    CONSTRAINT uq_alert_rules_name UNIQUE (rule_name),
    CONSTRAINT chk_rules_protocol CHECK (protocol_filter IN ('TCP', 'UDP', 'ICMP', 'ALL')),
    CONSTRAINT chk_rules_max_size CHECK (max_packet_size IS NULL OR max_packet_size > 0),
    CONSTRAINT chk_rules_port
        CHECK (restricted_port IS NULL OR restricted_port BETWEEN 0 AND 65535),
    CONSTRAINT chk_rules_rate
        CHECK (rate_threshold_per_sec IS NULL OR rate_threshold_per_sec > 0),
    CONSTRAINT chk_rules_severity CHECK (severity IN ('Low', 'Medium', 'High', 'Critical'))
) ENGINE = InnoDB;

CREATE TABLE alerts (
    alert_id         BIGINT AUTO_INCREMENT,
    session_id       INT         NOT NULL,
    packet_id        BIGINT      NOT NULL,
    rule_id          INT         NOT NULL,
    severity         VARCHAR(10) NOT NULL,
    details          TEXT        NOT NULL,
    is_acknowledged  BOOLEAN     NOT NULL DEFAULT FALSE,
    triggered_at     TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_alerts PRIMARY KEY (alert_id),
    CONSTRAINT chk_alerts_severity CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    INDEX idx_alerts_session (session_id),
    INDEX idx_alerts_packet (packet_id),
    INDEX idx_alerts_rule (rule_id),
    CONSTRAINT fk_alerts_session FOREIGN KEY (session_id)
        REFERENCES simulation_sessions (session_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_alerts_packet FOREIGN KEY (packet_id)
        REFERENCES packets (packet_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id)
        REFERENCES alert_rules (rule_id)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE = InnoDB;

CREATE TABLE incident_reports (
    report_id          INT AUTO_INCREMENT,
    session_id         INT          NOT NULL,
    analyst_id         INT          NULL,
    title              VARCHAR(150) NOT NULL,
    summary            TEXT         NOT NULL,
    recommendation     TEXT         NOT NULL,
    resolution_status  VARCHAR(15)  NOT NULL DEFAULT 'Open',
    created_at         TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_incident_reports PRIMARY KEY (report_id),
    CONSTRAINT chk_reports_status
        CHECK (resolution_status IN ('Open', 'Investigating', 'Resolved', 'Closed')),
    INDEX idx_reports_session (session_id),
    INDEX idx_reports_analyst (analyst_id),
    CONSTRAINT fk_reports_session FOREIGN KEY (session_id)
        REFERENCES simulation_sessions (session_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_reports_analyst FOREIGN KEY (analyst_id)
        REFERENCES analysts (analyst_id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE = InnoDB;

-- triggers for cross-table rules
DELIMITER //

-- subtype row must match devices.device_type
CREATE TRIGGER trg_hosts_bi BEFORE INSERT ON hosts
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Host' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'hosts row needs a device of type Host';
    END IF;
END//

CREATE TRIGGER trg_hosts_bu BEFORE UPDATE ON hosts
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Host' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'hosts row needs a device of type Host';
    END IF;
END//

CREATE TRIGGER trg_routers_bi BEFORE INSERT ON routers
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Router' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'routers row needs a device of type Router';
    END IF;
END//

CREATE TRIGGER trg_routers_bu BEFORE UPDATE ON routers
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Router' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'routers row needs a device of type Router';
    END IF;
END//

CREATE TRIGGER trg_firewalls_bi BEFORE INSERT ON firewalls
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Firewall' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firewalls row needs a device of type Firewall';
    END IF;
END//

CREATE TRIGGER trg_firewalls_bu BEFORE UPDATE ON firewalls
FOR EACH ROW
BEGIN
    IF (SELECT device_type FROM devices WHERE device_id = NEW.device_id) <> 'Firewall' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'firewalls row needs a device of type Firewall';
    END IF;
END//

-- block type change if a subtype row exists
CREATE TRIGGER trg_devices_bu BEFORE UPDATE ON devices
FOR EACH ROW
BEGIN
    IF NEW.device_type <> OLD.device_type AND (
           EXISTS (SELECT 1 FROM hosts WHERE device_id = OLD.device_id)
        OR EXISTS (SELECT 1 FROM routers WHERE device_id = OLD.device_id)
        OR EXISTS (SELECT 1 FROM firewalls WHERE device_id = OLD.device_id)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'delete the subtype row before changing device_type';
    END IF;
END//

-- subtype row must match packets.protocol
CREATE TRIGGER trg_tcp_packets_bi BEFORE INSERT ON tcp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'TCP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'tcp_packets row needs a TCP packet';
    END IF;
END//

CREATE TRIGGER trg_tcp_packets_bu BEFORE UPDATE ON tcp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'TCP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'tcp_packets row needs a TCP packet';
    END IF;
END//

CREATE TRIGGER trg_udp_packets_bi BEFORE INSERT ON udp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'UDP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'udp_packets row needs a UDP packet';
    END IF;
END//

CREATE TRIGGER trg_udp_packets_bu BEFORE UPDATE ON udp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'UDP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'udp_packets row needs a UDP packet';
    END IF;
END//

CREATE TRIGGER trg_icmp_packets_bi BEFORE INSERT ON icmp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'ICMP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'icmp_packets row needs an ICMP packet';
    END IF;
END//

CREATE TRIGGER trg_icmp_packets_bu BEFORE UPDATE ON icmp_packets
FOR EACH ROW
BEGIN
    IF (SELECT protocol FROM packets WHERE packet_id = NEW.packet_id) <> 'ICMP' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'icmp_packets row needs an ICMP packet';
    END IF;
END//

-- block protocol change if a subtype row exists
CREATE TRIGGER trg_packets_bu BEFORE UPDATE ON packets
FOR EACH ROW
BEGIN
    IF NEW.protocol <> OLD.protocol AND (
           EXISTS (SELECT 1 FROM tcp_packets WHERE packet_id = OLD.packet_id)
        OR EXISTS (SELECT 1 FROM udp_packets WHERE packet_id = OLD.packet_id)
        OR EXISTS (SELECT 1 FROM icmp_packets WHERE packet_id = OLD.packet_id)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'delete the subtype row before changing protocol';
    END IF;
END//

-- alert session must equal its packet session
CREATE TRIGGER trg_alerts_bi BEFORE INSERT ON alerts
FOR EACH ROW
BEGIN
    IF NOT EXISTS (SELECT 1 FROM packets
                   WHERE packet_id = NEW.packet_id AND session_id = NEW.session_id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'alert session_id does not match packet session_id';
    END IF;
END//

CREATE TRIGGER trg_alerts_bu BEFORE UPDATE ON alerts
FOR EACH ROW
BEGIN
    IF NOT EXISTS (SELECT 1 FROM packets
                   WHERE packet_id = NEW.packet_id AND session_id = NEW.session_id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'alert session_id does not match packet session_id';
    END IF;
END//

DELIMITER ;
