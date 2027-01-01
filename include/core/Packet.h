#pragma once

#include <QString>
#include <QtGlobal>

enum class Protocol { TCP, UDP, ICMP };
enum class PacketStatus { Delivered, Dropped, Retransmitted };

struct TcpHeader {
    int srcPort = 0;
    int dstPort = 0;
    qint64 seqNumber = 0;
    qint64 ackNumber = 0;
    QString flags;          // e.g. "SYN,ACK"
};

struct UdpHeader {
    int srcPort = 0;
    int dstPort = 0;
    int length = 8;         // header + payload
};

struct IcmpHeader {
    int type = 8;
    int code = 0;
    QString label;
};

// one simulated packet
struct Packet {
    qint64 localId = 0;     // id inside this run
    qint64 dbId = -1;       // set after saving

    int srcInterfaceId = 0;
    int dstInterfaceId = 0;
    int srcDeviceId = 0;
    int dstDeviceId = 0;
    QString srcIp;
    QString dstIp;

    Protocol protocol = Protocol::TCP;
    int sizeBytes = 64;
    int ttl = 64;
    double latencyMs = 0.0;
    PacketStatus status = PacketStatus::Delivered;
    qint64 timestampUs = 0; // epoch micros

    TcpHeader tcp;
    UdpHeader udp;
    IcmpHeader icmp;

    bool attackTraffic = false; // scan/flood packet
    int alertCount = 0;

    int srcPort() const {
        if (protocol == Protocol::TCP) return tcp.srcPort;
        if (protocol == Protocol::UDP) return udp.srcPort;
        return -1;
    }
    int dstPort() const {
        if (protocol == Protocol::TCP) return tcp.dstPort;
        if (protocol == Protocol::UDP) return udp.dstPort;
        return -1;
    }
};

inline QString protocolToString(Protocol p) {
    switch (p) {
    case Protocol::TCP: return QStringLiteral("TCP");
    case Protocol::UDP: return QStringLiteral("UDP");
    case Protocol::ICMP: return QStringLiteral("ICMP");
    }
    return QStringLiteral("TCP");
}

inline QString statusToString(PacketStatus s) {
    switch (s) {
    case PacketStatus::Delivered: return QStringLiteral("Delivered");
    case PacketStatus::Dropped: return QStringLiteral("Dropped");
    case PacketStatus::Retransmitted: return QStringLiteral("Retransmitted");
    }
    return QStringLiteral("Delivered");
}

// short text for the live feed
inline QString packetInfo(const Packet& p) {
    switch (p.protocol) {
    case Protocol::TCP:
        return QStringLiteral("[%1] seq=%2 ack=%3").arg(p.tcp.flags).arg(p.tcp.seqNumber).arg(p.tcp.ackNumber);
    case Protocol::UDP:
        return QStringLiteral("len=%1").arg(p.udp.length);
    case Protocol::ICMP:
        return QStringLiteral("%1 (type %2 code %3)").arg(p.icmp.label).arg(p.icmp.type).arg(p.icmp.code);
    }
    return QString();
}
