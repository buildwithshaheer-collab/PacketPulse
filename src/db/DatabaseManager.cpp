#include "db/DatabaseManager.h"

#include "core/TrafficSimulator.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QElapsedTimer>
#include <QFile>
#include <QHash>
#include <QRegularExpression>
#include <QSettings>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QTextStream>

namespace {

const char* const kTables[] = {"analysts", "subnets", "devices", "hosts", "routers", "firewalls",
                               "interfaces", "simulation_sessions", "session_devices", "packets",
                               "tcp_packets", "udp_packets", "icmp_packets", "alert_rules", "alerts",
                               "incident_reports"};

QDateTime fromUs(qint64 us) { return QDateTime::fromMSecsSinceEpoch(us / 1000); }

// turn a query into string rows
QueryResult collect(QSqlQuery& q) {
    QueryResult r;
    QSqlRecord rec = q.record();
    for (int c = 0; c < rec.count(); ++c) r.headers << rec.fieldName(c);
    while (q.next()) {
        QStringList row;
        for (int c = 0; c < rec.count(); ++c) {
            QVariant v = q.value(c);
            if (v.isNull()) {
                row << QStringLiteral("NULL");
            } else if (v.metaType().id() == QMetaType::QDateTime) {
                row << v.toDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
            } else {
                row << v.toString();
            }
        }
        r.rows.push_back(row);
    }
    r.ok = true;
    return r;
}

} // namespace

DatabaseManager::DatabaseManager() : connectionName_(QStringLiteral("packetpulse_main")) {}

DatabaseManager::~DatabaseManager() { disconnect(); }

QString DatabaseManager::configPath() {
    return QCoreApplication::applicationDirPath() + QStringLiteral("/config.ini");
}

ConnectionSettings DatabaseManager::loadSettings() {
    ConnectionSettings s;
    QSettings ini(configPath(), QSettings::IniFormat);
    ini.beginGroup(QStringLiteral("database"));
    s.driver = ini.value(QStringLiteral("driver"), s.driver).toString();
    s.host = ini.value(QStringLiteral("host"), s.host).toString();
    s.port = ini.value(QStringLiteral("port"), s.port).toInt();
    s.database = ini.value(QStringLiteral("name"), s.database).toString();
    s.user = ini.value(QStringLiteral("user"), s.user).toString();
    s.password = ini.value(QStringLiteral("password"), QString()).toString();
    s.odbcDriver = ini.value(QStringLiteral("odbc_driver"), s.odbcDriver).toString();
    s.savePassword = !s.password.isEmpty();
    ini.endGroup();
    return s;
}

void DatabaseManager::saveSettings(const ConnectionSettings& s) {
    QSettings ini(configPath(), QSettings::IniFormat);
    ini.beginGroup(QStringLiteral("database"));
    ini.setValue(QStringLiteral("driver"), s.driver);
    ini.setValue(QStringLiteral("host"), s.host);
    ini.setValue(QStringLiteral("port"), s.port);
    ini.setValue(QStringLiteral("name"), s.database);
    ini.setValue(QStringLiteral("user"), s.user);
    // only if user ticked remember
    ini.setValue(QStringLiteral("password"), s.savePassword ? s.password : QString());
    ini.setValue(QStringLiteral("odbc_driver"), s.odbcDriver);
    ini.endGroup();
    ini.sync();
}

bool DatabaseManager::driverAvailable(const QString& driver) {
    return QSqlDatabase::isDriverAvailable(driver);
}

QStringList DatabaseManager::availableDrivers() { return QSqlDatabase::drivers(); }

QSqlDatabase DatabaseManager::database() const {
    if (!QSqlDatabase::contains(connectionName_)) return QSqlDatabase();
    return QSqlDatabase::database(connectionName_, false);
}

bool DatabaseManager::connect(const ConnectionSettings& s, QString* error) {
    disconnect();
    if (!QSqlDatabase::isDriverAvailable(s.driver)) {
        lastError_ = QStringLiteral("The %1 driver is not available in this Qt build.\n"
                                    "Available drivers: %2\n\n"
                                    "See README.md: build the QMYSQL plugin, or pick QODBC "
                                    "with MySQL Connector/ODBC installed.")
                         .arg(s.driver, QSqlDatabase::drivers().join(QStringLiteral(", ")));
        if (error) *error = lastError_;
        return false;
    }

    bool opened = false;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(s.driver, connectionName_);
        if (s.driver == QLatin1String("QODBC")) {
            db.setDatabaseName(QStringLiteral("DRIVER={%1};SERVER=%2;PORT=%3;DATABASE=%4;OPTION=3;")
                                   .arg(s.odbcDriver, s.host).arg(s.port).arg(s.database));
        } else {
            db.setHostName(s.host);
            db.setPort(s.port);
            db.setDatabaseName(s.database);
            db.setConnectOptions(QStringLiteral("MYSQL_OPT_CONNECT_TIMEOUT=5"));
        }
        db.setUserName(s.user);
        db.setPassword(s.password);
        opened = db.open();
        if (!opened) {
            lastError_ = QStringLiteral("Could not open MySQL connection:\n%1").arg(db.lastError().text());
        }
    }
    if (!opened) {
        QSqlDatabase::removeDatabase(connectionName_);
        if (error) *error = lastError_;
        return false;
    }

    // make sure the schema is there
    QSqlDatabase db = database();
    QSqlQuery q(db);
    QStringList names;
    for (const char* t : kTables) names << QStringLiteral("'%1'").arg(QLatin1String(t));
    q.exec(QStringLiteral("SELECT COUNT(*) FROM information_schema.tables "
                          "WHERE table_schema = DATABASE() AND table_name IN (%1)")
               .arg(names.join(QLatin1Char(','))));
    int found = q.next() ? q.value(0).toInt() : 0;
    if (found < 16) {
        lastError_ = QStringLiteral("Connected, but only %1 of the 16 PacketPulse tables exist in '%2'.\n"
                                    "Run sql/01_schema.sql and sql/02_seed.sql in MySQL Workbench first.")
                         .arg(found).arg(s.database);
        q = QSqlQuery();
        db = QSqlDatabase();
        disconnect();
        if (error) *error = lastError_;
        return false;
    }
    lastError_.clear();
    return true;
}

void DatabaseManager::disconnect() {
    if (QSqlDatabase::contains(connectionName_)) {
        {
            QSqlDatabase db = QSqlDatabase::database(connectionName_, false);
            if (db.isOpen()) db.close();
        }
        QSqlDatabase::removeDatabase(connectionName_);
    }
}

bool DatabaseManager::isConnected() const {
    QSqlDatabase db = database();
    if (!db.isValid() || !db.isOpen()) return false;
    QSqlQuery q(db);
    return q.exec(QStringLiteral("SELECT 1")) && q.next();
}

QString DatabaseManager::serverInfo() const {
    QSqlDatabase db = database();
    if (!db.isOpen()) return QString();
    QSqlQuery q(db);
    if (q.exec(QStringLiteral("SELECT VERSION()")) && q.next()) {
        return QStringLiteral("MySQL %1 @ %2:%3/%4").arg(q.value(0).toString(), db.hostName())
            .arg(db.port()).arg(db.databaseName());
    }
    return db.databaseName();
}

QString DatabaseManager::friendlyError(const QSqlError& e) {
    const QString code = e.nativeErrorCode();
    QString hint;
    if (code == QLatin1String("1062")) hint = QStringLiteral("Duplicate value (UNIQUE / PRIMARY KEY)");
    else if (code == QLatin1String("1452")) hint = QStringLiteral("Foreign key: referenced row does not exist");
    else if (code == QLatin1String("1451")) hint = QStringLiteral("Foreign key: row is still referenced");
    else if (code == QLatin1String("3819")) hint = QStringLiteral("CHECK constraint violated");
    else if (code == QLatin1String("1048")) hint = QStringLiteral("NOT NULL column got NULL");
    else if (code == QLatin1String("1644")) hint = QStringLiteral("Blocked by trigger");
    else if (code == QLatin1String("2006") || code == QLatin1String("2013")) hint = QStringLiteral("Lost connection to MySQL");
    QString text = e.databaseText().isEmpty() ? e.text() : e.databaseText();
    return hint.isEmpty() ? text : QStringLiteral("%1 [%2]: %3").arg(hint, code, text);
}

bool DatabaseManager::exec(QSqlQuery& q, QString* error) {
    if (!q.exec()) {
        lastError_ = friendlyError(q.lastError());
        if (error) *error = lastError_;
        return false;
    }
    return true;
}

// ODBC may not give lastInsertId
qint64 DatabaseManager::insertId(QSqlQuery& q) {
    QVariant id = q.lastInsertId();
    if (id.isValid() && !id.isNull()) return id.toLongLong();
    QSqlQuery q2(database());
    if (q2.exec(QStringLiteral("SELECT LAST_INSERT_ID()")) && q2.next()) return q2.value(0).toLongLong();
    return -1;
}

QVariant DatabaseManager::nullableInt(int v) {
    return v < 0 ? QVariant(QMetaType(QMetaType::Int)) : QVariant(v);
}

QVector<Analyst> DatabaseManager::loadAnalysts() {
    QVector<Analyst> list;
    QSqlQuery q(database());
    q.prepare(QStringLiteral("SELECT analyst_id, full_name, email, role FROM analysts ORDER BY full_name"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        Analyst a;
        a.id = q.value(0).toInt();
        a.fullName = q.value(1).toString();
        a.email = q.value(2).toString();
        a.role = q.value(3).toString();
        list.push_back(a);
    }
    return list;
}

QVector<Subnet> DatabaseManager::loadSubnets() {
    QVector<Subnet> list;
    QSqlQuery q(database());
    q.prepare(QStringLiteral("SELECT subnet_id, subnet_name, cidr_block, vlan_id, description "
                             "FROM subnets ORDER BY subnet_id"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        Subnet s;
        s.id = q.value(0).toInt();
        s.name = q.value(1).toString();
        s.cidr = q.value(2).toString();
        s.vlanId = q.value(3).toInt();
        s.description = q.value(4).toString();
        list.push_back(s);
    }
    return list;
}

QVector<Device> DatabaseManager::loadDevices() {
    QVector<Device> list;
    QSqlQuery q(database());
    // left join every subtype
    q.prepare(QStringLiteral(
        "SELECT d.device_id, d.hostname, d.device_type, d.os_version, d.is_active, d.subnet_id, s.subnet_name, "
        "       h.owner_department, h.endpoint_type, r.routing_protocol, r.max_routes, "
        "       f.inspection_mode, f.max_rules "
        "FROM devices d "
        "INNER JOIN subnets s ON s.subnet_id = d.subnet_id "
        "LEFT JOIN hosts h ON h.device_id = d.device_id "
        "LEFT JOIN routers r ON r.device_id = d.device_id "
        "LEFT JOIN firewalls f ON f.device_id = d.device_id "
        "ORDER BY d.device_id"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        Device d;
        d.id = q.value(0).toInt();
        d.hostname = q.value(1).toString();
        d.type = q.value(2).toString();
        d.osVersion = q.value(3).toString();
        d.active = q.value(4).toBool();
        d.subnetId = q.value(5).toInt();
        d.subnetName = q.value(6).toString();
        d.ownerDepartment = q.value(7).toString();
        d.endpointType = q.value(8).toString();
        d.routingProtocol = q.value(9).toString();
        d.maxRoutes = q.value(10).toInt();
        d.inspectionMode = q.value(11).toString();
        d.maxRules = q.value(12).toInt();
        list.push_back(d);
    }
    return list;
}

QVector<Interface> DatabaseManager::loadInterfaces() {
    QVector<Interface> list;
    QSqlQuery q(database());
    q.prepare(QStringLiteral(
        "SELECT i.interface_id, i.device_id, d.hostname, d.device_type, i.interface_name, "
        "       i.ip_address, i.mac_address, i.bandwidth_mbps, i.status "
        "FROM interfaces i INNER JOIN devices d ON d.device_id = i.device_id "
        "ORDER BY i.interface_id"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        Interface i;
        i.id = q.value(0).toInt();
        i.deviceId = q.value(1).toInt();
        i.hostname = q.value(2).toString();
        i.deviceType = q.value(3).toString();
        i.name = q.value(4).toString();
        i.ip = q.value(5).toString();
        i.mac = q.value(6).toString();
        i.bandwidthMbps = q.value(7).toInt();
        i.status = q.value(8).toString();
        list.push_back(i);
    }
    return list;
}

QVector<AlertRule> DatabaseManager::loadAlertRules() {
    QVector<AlertRule> list;
    QSqlQuery q(database());
    q.prepare(QStringLiteral(
        "SELECT rule_id, rule_name, protocol_filter, max_packet_size, restricted_port, "
        "       rate_threshold_per_sec, severity, is_enabled, description "
        "FROM alert_rules ORDER BY rule_id"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        AlertRule r;
        r.id = q.value(0).toInt();
        r.name = q.value(1).toString();
        r.protocolFilter = q.value(2).toString();
        r.maxPacketSize = q.value(3).isNull() ? -1 : q.value(3).toInt();
        r.restrictedPort = q.value(4).isNull() ? -1 : q.value(4).toInt();
        r.rateThresholdPerSec = q.value(5).isNull() ? -1 : q.value(5).toInt();
        r.severity = q.value(6).toString();
        r.enabled = q.value(7).toBool();
        r.description = q.value(8).toString();
        list.push_back(r);
    }
    return list;
}

QVector<SessionInfo> DatabaseManager::loadSessions() {
    QVector<SessionInfo> list;
    QSqlQuery q(database());
    q.prepare(QStringLiteral("SELECT session_id, session_name, scenario_type FROM simulation_sessions "
                             "ORDER BY session_id DESC"));
    if (!exec(q, nullptr)) return list;
    while (q.next()) {
        SessionInfo s;
        s.id = q.value(0).toInt();
        s.name = q.value(1).toString();
        s.scenario = q.value(2).toString();
        list.push_back(s);
    }
    return list;
}

bool DatabaseManager::addSubnet(const Subnet& s, QString* error) {
    QSqlQuery q(database());
    q.prepare(QStringLiteral("INSERT INTO subnets (subnet_name, cidr_block, vlan_id, description) "
                             "VALUES (:name, :cidr, :vlan, :descr)"));
    q.bindValue(QStringLiteral(":name"), s.name);
    q.bindValue(QStringLiteral(":cidr"), s.cidr);
    q.bindValue(QStringLiteral(":vlan"), s.vlanId);
    // empty QString binds as NULL
    q.bindValue(QStringLiteral(":descr"), s.description.isNull() ? QStringLiteral("") : s.description);
    return exec(q, error);
}

bool DatabaseManager::addDevice(const Device& d, QString* error) {
    QSqlDatabase db = database();
    if (!db.transaction()) {
        if (error) *error = friendlyError(db.lastError());
        return false;
    }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO devices (hostname, device_type, os_version, is_active, subnet_id) "
                             "VALUES (:host, :type, :os, :active, :subnet)"));
    q.bindValue(QStringLiteral(":host"), d.hostname);
    q.bindValue(QStringLiteral(":type"), d.type);
    q.bindValue(QStringLiteral(":os"), d.osVersion);
    q.bindValue(QStringLiteral(":active"), d.active);
    q.bindValue(QStringLiteral(":subnet"), d.subnetId);
    if (!exec(q, error)) {
        db.rollback();
        return false;
    }
    qint64 id = insertId(q);

    // matching subtype row
    QSqlQuery sub(db);
    if (d.type == QLatin1String("Host")) {
        sub.prepare(QStringLiteral("INSERT INTO hosts (device_id, owner_department, endpoint_type) VALUES (?, ?, ?)"));
        sub.addBindValue(id);
        sub.addBindValue(d.ownerDepartment);
        sub.addBindValue(d.endpointType);
    } else if (d.type == QLatin1String("Router")) {
        sub.prepare(QStringLiteral("INSERT INTO routers (device_id, routing_protocol, max_routes) VALUES (?, ?, ?)"));
        sub.addBindValue(id);
        sub.addBindValue(d.routingProtocol);
        sub.addBindValue(d.maxRoutes);
    } else {
        sub.prepare(QStringLiteral("INSERT INTO firewalls (device_id, inspection_mode, max_rules) VALUES (?, ?, ?)"));
        sub.addBindValue(id);
        sub.addBindValue(d.inspectionMode);
        sub.addBindValue(d.maxRules);
    }
    if (!exec(sub, error)) {
        db.rollback();
        return false;
    }
    if (!db.commit()) {
        if (error) *error = friendlyError(db.lastError());
        db.rollback();
        return false;
    }
    return true;
}

bool DatabaseManager::addInterface(const Interface& i, QString* error) {
    QSqlQuery q(database());
    q.prepare(QStringLiteral("INSERT INTO interfaces (device_id, interface_name, ip_address, mac_address, "
                             "bandwidth_mbps, status) VALUES (?, ?, ?, ?, ?, ?)"));
    q.addBindValue(i.deviceId);
    q.addBindValue(i.name);
    q.addBindValue(i.ip);
    q.addBindValue(i.mac);
    q.addBindValue(i.bandwidthMbps);
    q.addBindValue(i.status);
    return exec(q, error);
}

int DatabaseManager::saveSimulation(const QString& sessionName, const QString& scenario, int analystId,
                                    qint64 startUs, qint64 endUs, TrafficSimulator& sim,
                                    DoublyLinkedList<Alert>& alerts, QString* error) {
    QSqlDatabase db = database();
    if (!db.isValid() || !db.isOpen()) {
        if (error) *error = QStringLiteral("Not connected to MySQL.");
        return -1;
    }
    if (sim.buffer().isEmpty()) {
        if (error) *error = QStringLiteral("Nothing to save, run a simulation first.");
        return -1;
    }
    if (!db.transaction()) {
        if (error) *error = friendlyError(db.lastError());
        return -1;
    }

    // undo local ids on failure
    auto fail = [&](const QString& msg) {
        db.rollback();
        for (auto* n = sim.buffer().head(); n != nullptr; n = n->next) n->data.dbId = -1;
        for (auto* n = alerts.head(); n != nullptr; n = n->next) {
            n->data.dbId = -1;
            n->data.sessionId = -1;
        }
        lastError_ = QStringLiteral("Save rolled back: %1").arg(msg);
        if (error) *error = lastError_;
        return -1;
    };
    QString err;

    // 1. session row
    QSqlQuery qs(db);
    qs.prepare(QStringLiteral("INSERT INTO simulation_sessions (session_name, scenario_type, started_at, "
                              "status, analyst_id) VALUES (?, ?, ?, 'Running', ?)"));
    qs.addBindValue(sessionName);
    qs.addBindValue(scenario);
    qs.addBindValue(fromUs(startUs));
    qs.addBindValue(nullableInt(analystId));
    if (!exec(qs, &err)) return fail(err);
    const qint64 sessionId = insertId(qs);
    if (sessionId <= 0) return fail(QStringLiteral("no session id returned"));

    // 2. session_devices roles
    QHash<int, QString> deviceType;
    QSqlQuery qt(db);
    qt.prepare(QStringLiteral("SELECT device_id, device_type FROM devices"));
    if (!exec(qt, &err)) return fail(err);
    while (qt.next()) deviceType.insert(qt.value(0).toInt(), qt.value(1).toString());

    QHash<int, int> rank;  // higher wins
    auto bump = [&rank](int dev, int r) { if (rank.value(dev, 0) < r) rank.insert(dev, r); };
    for (auto* n = sim.buffer().head(); n != nullptr; n = n->next) {
        const Packet& p = n->data;
        bump(p.srcDeviceId, 2);   // Sender
        bump(p.dstDeviceId, 1);   // Receiver
    }
    const QStringList roleNames = {QString(), QStringLiteral("Receiver"), QStringLiteral("Sender"),
                                   QStringLiteral("Gateway"), QStringLiteral("Target"), QStringLiteral("Attacker")};
    QSqlQuery qd(db);
    qd.prepare(QStringLiteral("INSERT INTO session_devices (session_id, device_id, role_in_session) VALUES (?, ?, ?)"));
    for (auto it = rank.constBegin(); it != rank.constEnd(); ++it) {
        int dev = it.key();
        int r = it.value();
        const QString type = deviceType.value(dev);
        const bool network = type == QLatin1String("Router") || type == QLatin1String("Firewall");
        const bool attack = scenario != QLatin1String("Normal") && scenario != QLatin1String("Packet_Drop");
        if (network) r = 3;                       // Gateway
        if (attack && sim.isAttackerDevice(dev) && !network) r = 5;
        if (attack && sim.isTargetDevice(dev)) r = 4;
        qd.addBindValue(sessionId);
        qd.addBindValue(dev);
        qd.addBindValue(roleNames.at(r));
        if (!exec(qd, &err)) return fail(err);
    }

    // 3. packets then subtype rows
    QSqlQuery qp(db), qtcp(db), qudp(db), qicmp(db);
    qp.prepare(QStringLiteral("INSERT INTO packets (session_id, src_interface_id, dst_interface_id, protocol, "
                              "size_bytes, ttl, latency_ms, status, captured_at) "
                              "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    qtcp.prepare(QStringLiteral("INSERT INTO tcp_packets (packet_id, src_port, dst_port, seq_number, "
                                "ack_number, tcp_flags) VALUES (?, ?, ?, ?, ?, ?)"));
    qudp.prepare(QStringLiteral("INSERT INTO udp_packets (packet_id, src_port, dst_port, udp_length) "
                                "VALUES (?, ?, ?, ?)"));
    qicmp.prepare(QStringLiteral("INSERT INTO icmp_packets (packet_id, icmp_type, icmp_code, message_label) "
                                 "VALUES (?, ?, ?, ?)"));
    for (auto* n = sim.buffer().head(); n != nullptr; n = n->next) {
        Packet& p = n->data;
        qp.addBindValue(sessionId);
        qp.addBindValue(p.srcInterfaceId);
        qp.addBindValue(p.dstInterfaceId);
        qp.addBindValue(protocolToString(p.protocol));
        qp.addBindValue(p.sizeBytes);
        qp.addBindValue(p.ttl);
        qp.addBindValue(QString::number(p.latencyMs, 'f', 3));
        qp.addBindValue(statusToString(p.status));
        qp.addBindValue(fromUs(p.timestampUs));
        if (!exec(qp, &err)) return fail(QStringLiteral("packet %1: %2").arg(p.localId).arg(err));
        p.dbId = insertId(qp);

        QSqlQuery* sub = nullptr;
        if (p.protocol == Protocol::TCP) {
            sub = &qtcp;
            qtcp.addBindValue(p.dbId);
            qtcp.addBindValue(p.tcp.srcPort);
            qtcp.addBindValue(p.tcp.dstPort);
            qtcp.addBindValue(p.tcp.seqNumber);
            qtcp.addBindValue(p.tcp.ackNumber);
            qtcp.addBindValue(p.tcp.flags);
        } else if (p.protocol == Protocol::UDP) {
            sub = &qudp;
            qudp.addBindValue(p.dbId);
            qudp.addBindValue(p.udp.srcPort);
            qudp.addBindValue(p.udp.dstPort);
            qudp.addBindValue(p.udp.length);
        } else {
            sub = &qicmp;
            qicmp.addBindValue(p.dbId);
            qicmp.addBindValue(p.icmp.type);
            qicmp.addBindValue(p.icmp.code);
            qicmp.addBindValue(p.icmp.label);
        }
        if (!exec(*sub, &err)) return fail(QStringLiteral("packet %1 header: %2").arg(p.localId).arg(err));
    }

    // 4. alerts
    QSqlQuery qa(db);
    qa.prepare(QStringLiteral("INSERT INTO alerts (session_id, packet_id, rule_id, severity, details, "
                              "is_acknowledged, triggered_at) VALUES (?, ?, ?, ?, ?, ?, ?)"));
    for (auto* n = alerts.head(); n != nullptr; n = n->next) {
        Alert& a = n->data;
        if (a.packet == nullptr || a.packet->dbId <= 0) return fail(QStringLiteral("alert without saved packet"));
        qa.addBindValue(sessionId);
        qa.addBindValue(a.packet->dbId);
        qa.addBindValue(a.ruleId);
        qa.addBindValue(a.severity);
        qa.addBindValue(a.details);
        qa.addBindValue(a.acknowledged);
        qa.addBindValue(fromUs(a.triggeredAtUs));
        if (!exec(qa, &err)) return fail(QStringLiteral("alert %1: %2").arg(a.localId).arg(err));
        a.dbId = insertId(qa);
        a.sessionId = static_cast<int>(sessionId);
    }

    // 5. close the session
    QSqlQuery qe(db);
    qe.prepare(QStringLiteral("UPDATE simulation_sessions SET ended_at = ?, total_packets = ?, "
                              "status = 'Completed' WHERE session_id = ?"));
    qe.addBindValue(fromUs(qMax(endUs, startUs)));
    qe.addBindValue(static_cast<int>(sim.buffer().size()));
    qe.addBindValue(sessionId);
    if (!exec(qe, &err)) return fail(err);

    if (!db.commit()) return fail(friendlyError(db.lastError()));
    return static_cast<int>(sessionId);
}

QueryResult DatabaseManager::loadAlerts(bool unacknowledgedOnly) {
    QString sql = QStringLiteral(
        "SELECT a.alert_id AS `Alert`, a.session_id AS `Session`, s.session_name AS `Session Name`, "
        "       r.rule_name AS `Rule`, a.severity AS `Severity`, a.packet_id AS `Packet`, "
        "       a.details AS `Details`, IF(a.is_acknowledged, 'Yes', 'No') AS `Acknowledged`, "
        "       a.triggered_at AS `Triggered At` "
        "FROM alerts a "
        "INNER JOIN simulation_sessions s ON s.session_id = a.session_id "
        "INNER JOIN alert_rules r ON r.rule_id = a.rule_id ");
    if (unacknowledgedOnly) sql += QStringLiteral("WHERE a.is_acknowledged = FALSE ");
    sql += QStringLiteral("ORDER BY a.triggered_at DESC, a.alert_id DESC LIMIT 2000");
    return runSelect(sql);
}

bool DatabaseManager::acknowledgeAlert(qint64 alertId, QString* error) {
    QSqlQuery q(database());
    q.prepare(QStringLiteral("UPDATE alerts SET is_acknowledged = TRUE WHERE alert_id = ?"));
    q.addBindValue(alertId);
    if (!exec(q, error)) return false;
    if (q.numRowsAffected() == 0) {
        if (error) *error = QStringLiteral("Alert %1 not found or already acknowledged.").arg(alertId);
        return false;
    }
    return true;
}

bool DatabaseManager::createIncidentReport(int sessionId, int analystId, const QString& title,
                                           const QString& summary, const QString& recommendation,
                                           const QString& status, QString* error) {
    QSqlQuery q(database());
    q.prepare(QStringLiteral("INSERT INTO incident_reports (session_id, analyst_id, title, summary, "
                             "recommendation, resolution_status) VALUES (?, ?, ?, ?, ?, ?)"));
    q.addBindValue(sessionId);
    q.addBindValue(nullableInt(analystId));
    q.addBindValue(title);
    q.addBindValue(summary);
    q.addBindValue(recommendation);
    q.addBindValue(status);
    return exec(q, error);
}

QueryResult DatabaseManager::loadIncidentReports() {
    return runSelect(QStringLiteral(
        "SELECT ir.report_id AS `Report`, ir.session_id AS `Session`, ir.title AS `Title`, "
        "       COALESCE(an.full_name, 'Unassigned') AS `Analyst`, ir.resolution_status AS `Status`, "
        "       ir.created_at AS `Created`, ir.summary AS `Summary` "
        "FROM incident_reports ir LEFT JOIN analysts an ON an.analyst_id = ir.analyst_id "
        "ORDER BY ir.created_at DESC"));
}

QueryResult DatabaseManager::runSelect(const QString& sql, const QVector<QVariant>& params) {
    QueryResult r;
    QSqlDatabase db = database();
    if (!db.isValid() || !db.isOpen()) {
        r.error = QStringLiteral("Not connected to MySQL.");
        return r;
    }
    QElapsedTimer timer;
    timer.start();
    QSqlQuery q(db);
    q.setForwardOnly(true);
    if (!q.prepare(sql)) {
        r.error = friendlyError(q.lastError());
        return r;
    }
    for (const QVariant& v : params) q.addBindValue(v);
    if (!q.exec()) {
        r.error = friendlyError(q.lastError());
        lastError_ = r.error;
        return r;
    }
    r = collect(q);
    r.elapsedMs = timer.elapsed();
    return r;
}

// parse "-- Qnn. Title" blocks
QVector<AuditQuery> DatabaseManager::auditQueries() {
    static QVector<AuditQuery> cache;
    if (!cache.isEmpty()) return cache;

    QFile f(QStringLiteral(":/sql/03_queries.sql"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        f.setFileName(QCoreApplication::applicationDirPath() + QStringLiteral("/sql/03_queries.sql"));
        if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return cache;
    }
    QTextStream in(&f);
    static const QRegularExpression header(QStringLiteral("^--\\s*Q(\\d+)\\.\\s*(.+)$"));
    AuditQuery cur;
    bool inQuery = false;
    QStringList sqlLines;
    auto finish = [&]() {
        if (!inQuery) return;
        QString sql = sqlLines.join(QLatin1Char('\n')).trimmed();
        while (sql.endsWith(QLatin1Char(';'))) sql.chop(1);
        cur.sql = sql;
        cache.push_back(cur);
        inQuery = false;
        sqlLines.clear();
    };
    while (!in.atEnd()) {
        const QString line = in.readLine();
        QRegularExpressionMatch m = header.match(line);
        if (m.hasMatch()) {
            finish();
            cur = AuditQuery();
            cur.number = m.captured(1).toInt();
            cur.title = m.captured(2).trimmed();
            inQuery = true;
            continue;
        }
        if (!inQuery) continue;
        if (line.startsWith(QLatin1String("--"))) {
            if (sqlLines.isEmpty()) {
                QString q = line.mid(2).trimmed();
                cur.question += (cur.question.isEmpty() ? QString() : QStringLiteral(" ")) + q;
            }
            continue;
        }
        if (line.trimmed().isEmpty() && sqlLines.isEmpty()) continue;
        sqlLines << line;
        if (line.trimmed().endsWith(QLatin1Char(';'))) finish();
    }
    finish();
    return cache;
}

QueryResult DatabaseManager::runAuditQuery(int index) {
    const QVector<AuditQuery> all = auditQueries();
    if (index < 0 || index >= all.size()) {
        QueryResult r;
        r.error = QStringLiteral("Unknown audit query.");
        return r;
    }
    return runSelect(all.at(index).sql);
}
