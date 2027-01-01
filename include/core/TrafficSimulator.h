#pragma once

#include "core/AVLTree.h"
#include "core/Device.h"
#include "core/DoublyLinkedList.h"
#include "core/Packet.h"
#include "core/SimulationConfig.h"

#include <QRandomGenerator>
#include <QString>
#include <QStringList>
#include <QVector>

// Makes packets for one scenario.
// Each packet goes into the list
// and into both AVL indexes.
class TrafficSimulator {
public:
    TrafficSimulator() = default;
    TrafficSimulator(const TrafficSimulator&) = delete;
    TrafficSimulator& operator=(const TrafficSimulator&) = delete;

    static QStringList scenarioNames();
    static QVector<Interface> demoInterfaces();

    // prepare a new run
    bool begin(const QString& scenario, int packetCount, const SimulationConfig& config,
               const QVector<Interface>& interfaces, qint64 startUs, QString* error);

    // make one packet, nullptr when done
    Packet* generateNext();

    // make every remaining packet
    void runAll();

    void reset();

    bool isRunning() const { return running_; }
    bool isFinished() const { return generated_ >= target_; }
    int generated() const { return generated_; }
    int target() const { return target_; }

    const DoublyLinkedList<Packet>& buffer() const { return buffer_; }
    DoublyLinkedList<Packet>& buffer() { return buffer_; }
    const AVLTree<qint64, Packet*>& timeIndex() const { return byTime_; }
    const AVLTree<int, Packet*>& sizeIndex() const { return bySize_; }

    QString scenario() const { return scenario_; }
    qint64 startUs() const { return startUs_; }
    qint64 lastUs() const { return clockUs_; }

    int tcpCount() const { return tcpCount_; }
    int udpCount() const { return udpCount_; }
    int icmpCount() const { return icmpCount_; }
    int droppedCount() const { return droppedCount_; }

    // devices seen in attack roles
    bool isAttackerDevice(int deviceId) const;
    bool isTargetDevice(int deviceId) const { return deviceId == targetDeviceId_; }

private:
    enum class Phase { Normal, Burst, Scan, Drop };

    Phase phaseFor(int index) const;
    void makeNormal(Packet& p);
    void makeBurst(Packet& p);
    void makeScan(Packet& p);
    void applyCommon(Packet& p, Phase phase);
    void setEndpoints(Packet& p, int srcIdx, int dstIdx);
    void pickPair(int& srcIdx, int& dstIdx);
    qint64 nextGapUs(Phase phase);

    int randInt(int lo, int hi);          // inclusive
    double randDouble(double lo, double hi);
    bool chance(double percent);

    QRandomGenerator rng_;
    SimulationConfig config_;
    QVector<Interface> interfaces_;
    QString scenario_;

    DoublyLinkedList<Packet> buffer_;
    AVLTree<qint64, Packet*> byTime_;
    AVLTree<int, Packet*> bySize_;

    bool running_ = false;
    int target_ = 0;
    int generated_ = 0;
    qint64 startUs_ = 0;
    qint64 clockUs_ = 0;
    qint64 nextLocalId_ = 1;

    int targetIdx_ = -1;
    int attackerIdx_ = -1;
    int targetDeviceId_ = -1;
    int attackerDeviceId_ = -1;
    QVector<int> floodSources_;           // device ids
    int scanStep_ = 0;
    int lastScanPort_ = 0;
    int lastScanSrcPort_ = 0;

    int tcpCount_ = 0;
    int udpCount_ = 0;
    int icmpCount_ = 0;
    int droppedCount_ = 0;
};
