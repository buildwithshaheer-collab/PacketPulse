#include "core/RuleEngine.h"

namespace {
const qint64 kWindowUs = 1000000; // one second
}

// same rules as 02_seed.sql
QVector<AlertRule> RuleEngine::defaultRules() {
    QVector<AlertRule> list;
    auto add = [&list](int id, const char* name, const char* proto, int maxSize, int port,
                       int rate, const char* sev) {
        AlertRule r;
        r.id = id;
        r.name = QString::fromLatin1(name);
        r.protocolFilter = QString::fromLatin1(proto);
        r.maxPacketSize = maxSize;
        r.restrictedPort = port;
        r.rateThresholdPerSec = rate;
        r.severity = QString::fromLatin1(sev);
        r.enabled = true;
        list.push_back(r);
    };
    add(1, "Oversized Packet", "ALL", 1500, -1, -1, "High");
    add(2, "Restricted Port SSH (22)", "TCP", -1, 22, -1, "High");
    add(3, "Restricted Port Telnet (23)", "TCP", -1, 23, -1, "Critical");
    add(4, "Restricted Port RDP (3389)", "TCP", -1, 3389, -1, "High");
    add(5, "SYN Flood Burst", "TCP", -1, -1, 50, "Critical");
    add(6, "ICMP Ping Spike", "ICMP", -1, -1, 20, "Medium");
    add(7, "Dropped Packet Threshold", "ALL", -1, -1, 10, "Medium");
    return list;
}

void RuleEngine::setRules(const QVector<AlertRule>& rules) {
    rules_.clear();
    for (const AlertRule& r : rules) {
        if (!r.enabled) continue;
        RuleState state;
        state.rule = r;
        rules_.pushBack(std::move(state));
    }
}

void RuleEngine::reset() {
    for (auto* n = rules_.head(); n != nullptr; n = n->next) {
        n->data.window.clear();
        n->data.lastFiredUs = -1;
    }
    alerts_.clear();
    nextAlertId_ = 1;
}

bool RuleEngine::protocolMatches(const AlertRule& rule, const Packet& p) {
    if (rule.protocolFilter == QLatin1String("ALL")) return true;
    return rule.protocolFilter == protocolToString(p.protocol);
}

bool RuleEngine::countsForRate(const AlertRule& rule, const Packet& p) {
    if (rule.protocolFilter == QLatin1String("ALL")) {
        return p.status == PacketStatus::Dropped;
    }
    if (!protocolMatches(rule, p)) return false;
    if (p.protocol == Protocol::TCP) {
        // bare SYN, no ACK
        return p.tcp.flags.contains(QLatin1String("SYN")) && !p.tcp.flags.contains(QLatin1String("ACK"));
    }
    if (p.protocol == Protocol::ICMP) {
        return p.icmp.type == 8;
    }
    return true;
}

int RuleEngine::evaluate(Packet* packet, int sessionId) {
    if (packet == nullptr) return 0;
    int made = 0;

    for (auto* n = rules_.head(); n != nullptr; n = n->next) {
        RuleState& st = n->data;
        const AlertRule& r = st.rule;

        // size check
        if (r.maxPacketSize > 0 && protocolMatches(r, *packet) && packet->sizeBytes > r.maxPacketSize) {
            raise(st, packet, sessionId,
                  QStringLiteral("Oversized packet: %1 bytes > %2 byte limit (%3 -> %4)")
                      .arg(packet->sizeBytes).arg(r.maxPacketSize).arg(packet->srcIp, packet->dstIp));
            ++made;
        }

        // port check, TCP/UDP only
        if (r.restrictedPort >= 0 && protocolMatches(r, *packet) && packet->protocol != Protocol::ICMP
            && packet->dstPort() == r.restrictedPort) {
            raise(st, packet, sessionId,
                  QStringLiteral("Restricted port %1 contacted by %2 (%3 flags %4)")
                      .arg(r.restrictedPort).arg(packet->srcIp, protocolToString(packet->protocol),
                           packet->protocol == Protocol::TCP ? packet->tcp.flags : QStringLiteral("-")));
            ++made;
        }

        // rate check
        if (r.rateThresholdPerSec > 0 && countsForRate(r, *packet)) {
            st.window.pushBack(packet->timestampUs);
            // drop old timestamps
            while (!st.window.isEmpty() && st.window.front() <= packet->timestampUs - kWindowUs) {
                st.window.popFront();
            }
            const int inWindow = static_cast<int>(st.window.size());
            const bool cooled = st.lastFiredUs < 0 || packet->timestampUs - st.lastFiredUs >= kWindowUs;
            if (inWindow >= r.rateThresholdPerSec && cooled) {
                QString what = r.protocolFilter == QLatin1String("ALL") ? QStringLiteral("dropped packets")
                             : r.protocolFilter == QLatin1String("TCP") ? QStringLiteral("bare SYN packets")
                             : r.protocolFilter == QLatin1String("ICMP") ? QStringLiteral("ICMP echo requests")
                             : QStringLiteral("UDP packets");
                raise(st, packet, sessionId,
                      QStringLiteral("%1 %2 in the last second (threshold %3/s), latest %4 -> %5")
                          .arg(inWindow).arg(what).arg(r.rateThresholdPerSec).arg(packet->srcIp, packet->dstIp));
                st.lastFiredUs = packet->timestampUs;
                ++made;
            }
        }
    }
    packet->alertCount += made;
    return made;
}

void RuleEngine::raise(RuleState& state, Packet* p, int sessionId, const QString& details) {
    Alert a;
    a.localId = nextAlertId_++;
    a.sessionId = sessionId;
    a.packet = p;
    a.packetLocalId = p->localId;
    a.ruleId = state.rule.id;
    a.ruleName = state.rule.name;
    a.severity = state.rule.severity;
    a.details = details;
    a.triggeredAtUs = p->timestampUs;
    alerts_.pushBack(std::move(a));
}
