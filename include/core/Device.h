#pragma once

#include <QString>
#include <QtGlobal>

struct Analyst {
    int id = 0;
    QString fullName;
    QString email;
    QString role;
};

struct Subnet {
    int id = 0;
    QString name;
    QString cidr;
    int vlanId = 1;
    QString description;
};

// supertype plus subtype fields
struct Device {
    int id = 0;
    QString hostname;
    QString type;           // Host / Router / Firewall
    QString osVersion;
    bool active = true;
    int subnetId = 0;
    QString subnetName;

    // Host
    QString ownerDepartment;
    QString endpointType = QStringLiteral("Workstation");
    // Router
    QString routingProtocol = QStringLiteral("OSPF");
    int maxRoutes = 1000;
    // Firewall
    QString inspectionMode = QStringLiteral("Stateful");
    int maxRules = 1000;
};

struct Interface {
    int id = 0;
    int deviceId = 0;
    QString hostname;
    QString deviceType;
    QString name;
    QString ip;
    QString mac;
    int bandwidthMbps = 1000;
    QString status = QStringLiteral("Up");
};

struct AlertRule {
    int id = 0;
    QString name;
    QString protocolFilter = QStringLiteral("ALL");
    int maxPacketSize = -1;     // -1 means NULL
    int restrictedPort = -1;
    int rateThresholdPerSec = -1;
    QString severity = QStringLiteral("Medium");
    bool enabled = true;
    QString description;
};

struct Packet;

struct Alert {
    qint64 localId = 0;
    qint64 dbId = -1;
    int sessionId = -1;
    Packet* packet = nullptr;   // points into the buffer
    qint64 packetLocalId = 0;
    int ruleId = 0;
    QString ruleName;
    QString severity;
    QString details;
    bool acknowledged = false;
    qint64 triggeredAtUs = 0;
};
