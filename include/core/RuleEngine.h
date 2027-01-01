#pragma once

#include "core/Device.h"
#include "core/DoublyLinkedList.h"
#include "core/Packet.h"

#include <QVector>

// Checks packets against enabled rules.
// Rate rules use a 1 second sliding
// window kept in a DoublyLinkedList.
//   TCP rate  -> bare SYN packets/sec
//   ICMP rate -> echo requests/sec
//   UDP rate  -> UDP packets/sec
//   ALL rate  -> dropped packets/sec
class RuleEngine {
public:
    static QVector<AlertRule> defaultRules();

    void setRules(const QVector<AlertRule>& rules);
    void reset();   // clears windows and alerts

    // returns alerts made for this packet
    int evaluate(Packet* packet, int sessionId = -1);

    const DoublyLinkedList<Alert>& alerts() const { return alerts_; }
    DoublyLinkedList<Alert>& alerts() { return alerts_; }
    int ruleCount() const { return static_cast<int>(rules_.size()); }
    int alertCount() const { return static_cast<int>(alerts_.size()); }

private:
    struct RuleState {
        AlertRule rule;
        DoublyLinkedList<qint64> window;  // timestamps
        qint64 lastFiredUs = -1;
    };

    static bool protocolMatches(const AlertRule& rule, const Packet& p);
    static bool countsForRate(const AlertRule& rule, const Packet& p);
    void raise(RuleState& state, Packet* p, int sessionId, const QString& details);

    DoublyLinkedList<RuleState> rules_;
    DoublyLinkedList<Alert> alerts_;
    qint64 nextAlertId_ = 1;
};
