#pragma once

#include "core/Device.h"
#include "core/DoublyLinkedList.h"
#include "core/Packet.h"

#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVector>

class TrafficSimulator;
class QSqlQuery;
class QSqlError;
class QSqlDatabase;

struct ConnectionSettings {
    QString driver = QStringLiteral("QMYSQL");  // or QODBC
    QString host = QStringLiteral("127.0.0.1");
    int port = 3306;
    QString database = QStringLiteral("packetpulse");
    QString user = QStringLiteral("root");
    QString password;
    QString odbcDriver = QStringLiteral("MySQL ODBC 9.4 Unicode Driver");
    bool savePassword = false;
};

// rows for any result table
struct QueryResult {
    bool ok = false;
    QString error;
    QStringList headers;
    QVector<QStringList> rows;
    qint64 elapsedMs = 0;
};

struct AuditQuery {
    int number = 0;
    QString title;
    QString question;
    QString sql;
};

struct SessionInfo {
    int id = 0;
    QString name;
    QString scenario;
};

// All MySQL access goes through here.
// Every query uses bindValue.
class DatabaseManager {
public:
    DatabaseManager();
    ~DatabaseManager();
    DatabaseManager(const DatabaseManager&) = delete;
    DatabaseManager& operator=(const DatabaseManager&) = delete;

    // config.ini next to the exe
    static QString configPath();
    static ConnectionSettings loadSettings();
    static void saveSettings(const ConnectionSettings& s);
    static bool driverAvailable(const QString& driver);
    static QStringList availableDrivers();

    bool connect(const ConnectionSettings& s, QString* error);
    void disconnect();
    bool isConnected() const;          // pings the server
    QString lastError() const { return lastError_; }
    QString serverInfo() const;

    // topology
    QVector<Analyst> loadAnalysts();
    QVector<Subnet> loadSubnets();
    QVector<Device> loadDevices();
    QVector<Interface> loadInterfaces();
    QVector<AlertRule> loadAlertRules();
    QVector<SessionInfo> loadSessions();

    bool addSubnet(const Subnet& s, QString* error);
    bool addDevice(const Device& d, QString* error);   // supertype + subtype
    bool addInterface(const Interface& i, QString* error);

    // whole run in one transaction, returns session id or -1
    int saveSimulation(const QString& sessionName, const QString& scenario, int analystId,
                       qint64 startUs, qint64 endUs, TrafficSimulator& sim,
                       DoublyLinkedList<Alert>& alerts, QString* error);

    // alerts and reports
    QueryResult loadAlerts(bool unacknowledgedOnly);
    bool acknowledgeAlert(qint64 alertId, QString* error);
    bool createIncidentReport(int sessionId, int analystId, const QString& title, const QString& summary,
                              const QString& recommendation, const QString& status, QString* error);
    QueryResult loadIncidentReports();

    // table views for topology tab
    QueryResult runSelect(const QString& sql, const QVector<QVariant>& params = {});

    // the 15 queries from 03_queries.sql
    static QVector<AuditQuery> auditQueries();
    QueryResult runAuditQuery(int index);

    // readable text for MySQL error codes
    static QString friendlyError(const QSqlError& e);

private:
    QSqlDatabase database() const;
    bool exec(QSqlQuery& q, QString* error);
    qint64 insertId(QSqlQuery& q);
    static QVariant nullableInt(int v);

    QString connectionName_;
    QString lastError_;
};
