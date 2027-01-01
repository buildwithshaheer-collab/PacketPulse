#include "core/TrafficSimulator.h"

namespace {

const int kCommonPorts[] = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                            993, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443};
const int kCommonPortCount = sizeof(kCommonPorts) / sizeof(kCommonPorts[0]);

const int kRestrictedPorts[] = {22, 23, 3389};

const int kUdpPorts[] = {53, 123, 161, 514, 1900, 5353};

int clampInt(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

} // namespace

QStringList TrafficSimulator::scenarioNames() {
    return {QStringLiteral("Normal"), QStringLiteral("Burst_DDoS"), QStringLiteral("Port_Scan"),
            QStringLiteral("Packet_Drop"), QStringLiteral("Mixed")};
}

// same topology as 02_seed.sql
QVector<Interface> TrafficSimulator::demoInterfaces() {
    struct Row { int id; int dev; const char* host; const char* type; const char* name; const char* ip; const char* status; };
    const Row rows[] = {
        {1, 1, "core-rtr-01", "Router", "Gi0/0", "10.0.0.1", "Up"},
        {2, 1, "core-rtr-01", "Router", "Gi0/1", "10.10.0.1", "Up"},
        {3, 2, "edge-rtr-01", "Router", "ge-0/0/0", "10.0.0.2", "Up"},
        {4, 2, "edge-rtr-01", "Router", "ge-0/0/1", "192.168.50.1", "Up"},
        {5, 3, "dist-rtr-02", "Router", "ether1", "10.10.0.2", "Up"},
        {6, 3, "dist-rtr-02", "Router", "ether2", "10.0.0.3", "Degraded"},
        {7, 4, "perimeter-fw-01", "Firewall", "ethernet1/1", "172.16.0.1", "Up"},
        {8, 4, "perimeter-fw-01", "Firewall", "ethernet1/2", "10.0.0.4", "Up"},
        {9, 5, "internal-fw-02", "Firewall", "port1", "10.10.0.3", "Up"},
        {10, 5, "internal-fw-02", "Firewall", "port2", "10.0.0.5", "Up"},
        {11, 6, "hr-ws-014", "Host", "eth0", "10.10.0.14", "Up"},
        {12, 7, "dev-laptop-22", "Host", "wlan0", "10.10.0.22", "Up"},
        {13, 8, "web-srv-01", "Host", "eth0", "172.16.0.10", "Up"},
        {14, 9, "db-srv-01", "Host", "eth0", "172.16.0.20", "Up"},
        {15, 10, "guest-tab-07", "Host", "wlan0", "192.168.50.107", "Down"},
    };
    QVector<Interface> list;
    for (const Row& r : rows) {
        Interface i;
        i.id = r.id;
        i.deviceId = r.dev;
        i.hostname = QString::fromLatin1(r.host);
        i.deviceType = QString::fromLatin1(r.type);
        i.name = QString::fromLatin1(r.name);
        i.ip = QString::fromLatin1(r.ip);
        i.status = QString::fromLatin1(r.status);
        list.push_back(i);
    }
    return list;
}

void TrafficSimulator::reset() {
    buffer_.clear();
    byTime_.clear();
    bySize_.clear();
    running_ = false;
    target_ = 0;
    generated_ = 0;
    startUs_ = 0;
    clockUs_ = 0;
    nextLocalId_ = 1;
    targetIdx_ = attackerIdx_ = -1;
    targetDeviceId_ = attackerDeviceId_ = -1;
    floodSources_.clear();
    scanStep_ = 0;
    lastScanPort_ = 0;
    lastScanSrcPort_ = 0;
    tcpCount_ = udpCount_ = icmpCount_ = droppedCount_ = 0;
}

bool TrafficSimulator::begin(const QString& scenario, int packetCount, const SimulationConfig& config,
                             const QVector<Interface>& interfaces, qint64 startUs, QString* error) {
    reset();
    if (!scenarioNames().contains(scenario)) {
        if (error) *error = QStringLiteral("Unknown scenario: %1").arg(scenario);
        return false;
    }
    if (interfaces.size() < 2) {
        if (error) *error = QStringLiteral("Need at least 2 interfaces to simulate traffic.");
        return false;
    }
    if (packetCount <= 0) {
        if (error) *error = QStringLiteral("Packet count must be positive.");
        return false;
    }
    if (config.minLatencyMs < 0 || config.maxLatencyMs < config.minLatencyMs) {
        if (error) *error = QStringLiteral("Latency range is invalid.");
        return false;
    }

    config_ = config;
    interfaces_ = interfaces;
    scenario_ = scenario;
    target_ = packetCount;
    startUs_ = startUs;
    clockUs_ = startUs;

    // fixed seed gives repeatable runs
    if (config_.repeatable) {
        rng_.seed(config_.seed);
    } else {
        rng_.seed(QRandomGenerator::global()->generate());
    }

    // pick target, prefer a server host
    QVector<int> hostIdx;
    for (int i = 0; i < interfaces_.size(); ++i) {
        if (interfaces_[i].deviceType == QLatin1String("Host")) hostIdx.push_back(i);
    }
    for (int i : hostIdx) {
        if (interfaces_[i].hostname.contains(QLatin1String("srv"))) { targetIdx_ = i; break; }
    }
    if (targetIdx_ < 0) {
        targetIdx_ = hostIdx.isEmpty() ? randInt(0, interfaces_.size() - 1)
                                       : hostIdx[randInt(0, hostIdx.size() - 1)];
    }
    // attacker on another device
    for (int tries = 0; tries < 50 && attackerIdx_ < 0; ++tries) {
        int i = hostIdx.size() > 1 ? hostIdx[randInt(0, hostIdx.size() - 1)]
                                   : randInt(0, interfaces_.size() - 1);
        bool usable = interfaces_[i].status != QLatin1String("Down") || tries > 40;
        if (usable && interfaces_[i].deviceId != interfaces_[targetIdx_].deviceId) attackerIdx_ = i;
    }
    if (attackerIdx_ < 0) {
        attackerIdx_ = (targetIdx_ + 1) % interfaces_.size();
    }
    targetDeviceId_ = interfaces_[targetIdx_].deviceId;
    attackerDeviceId_ = interfaces_[attackerIdx_].deviceId;

    running_ = true;
    return true;
}

bool TrafficSimulator::isAttackerDevice(int deviceId) const {
    if (deviceId == attackerDeviceId_ && (scenario_ == QLatin1String("Port_Scan") || scenario_ == QLatin1String("Mixed"))) {
        return true;
    }
    return floodSources_.contains(deviceId);
}

TrafficSimulator::Phase TrafficSimulator::phaseFor(int index) const {
    if (scenario_ == QLatin1String("Burst_DDoS")) return Phase::Burst;
    if (scenario_ == QLatin1String("Port_Scan")) return Phase::Scan;
    if (scenario_ == QLatin1String("Packet_Drop")) return Phase::Drop;
    if (scenario_ == QLatin1String("Mixed")) {
        double f = static_cast<double>(index) / target_;
        if (f < 0.40) return Phase::Normal;
        if (f < 0.60) return Phase::Scan;
        if (f < 0.85) return Phase::Burst;
        return Phase::Drop;
    }
    return Phase::Normal;
}

Packet* TrafficSimulator::generateNext() {
    if (!running_ || generated_ >= target_) {
        running_ = false;
        return nullptr;
    }

    Phase phase = phaseFor(generated_);
    Packet p;
    p.localId = nextLocalId_++;
    clockUs_ += nextGapUs(phase);
    p.timestampUs = clockUs_;

    switch (phase) {
    case Phase::Burst: makeBurst(p); break;
    case Phase::Scan: makeScan(p); break;
    case Phase::Normal:
    case Phase::Drop: makeNormal(p); break;
    }
    applyCommon(p, phase);

    // src and dst must differ
    if (p.srcInterfaceId == p.dstInterfaceId) {
        int s = 0, d = 0;
        pickPair(s, d);
        setEndpoints(p, s, d);
    }

    // store in list, index by pointer
    DoublyLinkedList<Packet>::Node* node = buffer_.pushBack(std::move(p));
    Packet* stored = &node->data;
    byTime_.insert(stored->timestampUs, stored);
    bySize_.insert(stored->sizeBytes, stored);

    switch (stored->protocol) {
    case Protocol::TCP: ++tcpCount_; break;
    case Protocol::UDP: ++udpCount_; break;
    case Protocol::ICMP: ++icmpCount_; break;
    }
    if (stored->status == PacketStatus::Dropped) ++droppedCount_;

    ++generated_;
    if (generated_ >= target_) running_ = false;
    return stored;
}

void TrafficSimulator::runAll() {
    while (generateNext() != nullptr) {
    }
}

void TrafficSimulator::setEndpoints(Packet& p, int srcIdx, int dstIdx) {
    const Interface& s = interfaces_[srcIdx];
    const Interface& d = interfaces_[dstIdx];
    p.srcInterfaceId = s.id;
    p.dstInterfaceId = d.id;
    p.srcDeviceId = s.deviceId;
    p.dstDeviceId = d.deviceId;
    p.srcIp = s.ip;
    p.dstIp = d.ip;
}

// two interfaces, different devices if possible
void TrafficSimulator::pickPair(int& srcIdx, int& dstIdx) {
    const int n = interfaces_.size();
    // down links rarely carry traffic
    auto pick = [this, n]() {
        int c = randInt(0, n - 1);
        for (int t = 0; t < 10 && interfaces_[c].status == QLatin1String("Down") && !chance(10); ++t) {
            c = randInt(0, n - 1);
        }
        return c;
    };
    srcIdx = pick();
    dstIdx = srcIdx;
    for (int tries = 0; tries < 20; ++tries) {
        int c = pick();
        if (c != srcIdx && interfaces_[c].deviceId != interfaces_[srcIdx].deviceId) {
            dstIdx = c;
            return;
        }
    }
    dstIdx = (srcIdx + 1) % n;
}

qint64 TrafficSimulator::nextGapUs(Phase phase) {
    switch (phase) {
    case Phase::Burst: return randInt(300, 2500);
    case Phase::Scan: return randInt(1500, 6000);
    case Phase::Drop: return randInt(5000, 30000);
    case Phase::Normal: break;
    }
    return randInt(8000, 40000);
}

void TrafficSimulator::makeNormal(Packet& p) {
    int s = 0, d = 0;
    pickPair(s, d);
    setEndpoints(p, s, d);

    int roll = randInt(1, 100);
    if (roll <= 62) {
        p.protocol = Protocol::TCP;
        p.tcp.srcPort = randInt(49152, 65535);
        const int svc[] = {443, 443, 443, 80, 8080, 3306};
        p.tcp.dstPort = svc[randInt(0, 5)];
        int f = randInt(1, 100);
        if (f <= 8) p.tcp.flags = QStringLiteral("SYN");
        else if (f <= 16) p.tcp.flags = QStringLiteral("SYN,ACK");
        else if (f <= 45) p.tcp.flags = QStringLiteral("ACK");
        else if (f <= 92) p.tcp.flags = QStringLiteral("PSH,ACK");
        else if (f <= 98) p.tcp.flags = QStringLiteral("FIN,ACK");
        else p.tcp.flags = QStringLiteral("RST");
        p.tcp.seqNumber = rng_.generate();
        p.tcp.ackNumber = p.tcp.flags == QLatin1String("SYN") ? 0 : static_cast<qint64>(rng_.generate());
        p.sizeBytes = p.tcp.flags.contains(QLatin1String("PSH")) ? randInt(120, 1500) : randInt(40, 66);
    } else if (roll <= 90) {
        p.protocol = Protocol::UDP;
        p.udp.srcPort = randInt(49152, 65535);
        p.udp.dstPort = kUdpPorts[randInt(0, 5)];
        p.sizeBytes = randInt(60, 512);
    } else {
        p.protocol = Protocol::ICMP;
        int k = randInt(1, 100);
        if (k <= 45) { p.icmp.type = 8; p.icmp.code = 0; p.icmp.label = QStringLiteral("Echo Request"); }
        else if (k <= 90) { p.icmp.type = 0; p.icmp.code = 0; p.icmp.label = QStringLiteral("Echo Reply"); }
        else if (k <= 96) { p.icmp.type = 3; p.icmp.code = 1; p.icmp.label = QStringLiteral("Destination Host Unreachable"); }
        else { p.icmp.type = 11; p.icmp.code = 0; p.icmp.label = QStringLiteral("Time Exceeded"); }
        p.sizeBytes = randInt(64, 128);
    }
    const int bases[] = {64, 128, 255};
    p.ttl = bases[randInt(0, 2)] - randInt(1, 12);
}

// many sources flood one target
void TrafficSimulator::makeBurst(Packet& p) {
    // flood comes from end hosts
    int src = randInt(0, interfaces_.size() - 1);
    for (int tries = 0; tries < 30; ++tries) {
        const Interface& c = interfaces_[src];
        bool hostOk = (c.deviceType == QLatin1String("Host") && c.status != QLatin1String("Down")) || tries > 25;
        if (hostOk && c.deviceId != targetDeviceId_) break;
        src = randInt(0, interfaces_.size() - 1);
    }
    if (src == targetIdx_) src = (targetIdx_ + 1) % interfaces_.size();
    setEndpoints(p, src, targetIdx_);
    p.attackTraffic = true;
    if (!floodSources_.contains(p.srcDeviceId)) floodSources_.push_back(p.srcDeviceId);

    if (randInt(1, 100) <= 80) {
        p.protocol = Protocol::TCP;
        p.tcp.srcPort = randInt(1024, 65535);
        p.tcp.dstPort = randInt(0, 1) ? 80 : 443;
        p.tcp.flags = QStringLiteral("SYN");
        p.tcp.seqNumber = rng_.generate();
        p.tcp.ackNumber = 0;
        p.sizeBytes = randInt(40, 74);
    } else {
        p.protocol = Protocol::ICMP;
        p.icmp.type = 8;
        p.icmp.code = 0;
        p.icmp.label = QStringLiteral("Echo Request");
        p.sizeBytes = randInt(64, 1024);
    }
    p.ttl = randInt(40, 64);
}

// attacker walks target ports
void TrafficSimulator::makeScan(Packet& p) {
    p.protocol = Protocol::TCP;
    bool reply = lastScanPort_ > 0 && randInt(1, 100) <= 25;
    if (reply) {
        // target answers last probe
        setEndpoints(p, targetIdx_, attackerIdx_);
        p.tcp.srcPort = lastScanPort_;
        p.tcp.dstPort = lastScanSrcPort_;
        bool open = lastScanPort_ == 22 || lastScanPort_ == 80 || lastScanPort_ == 443;
        p.tcp.flags = open ? QStringLiteral("SYN,ACK") : QStringLiteral("RST,ACK");
        p.tcp.seqNumber = open ? static_cast<qint64>(rng_.generate()) : 0;
        p.tcp.ackNumber = 1;
        p.sizeBytes = open ? 44 : 40;
        p.ttl = 64 - randInt(1, 3);
        lastScanPort_ = 0;
        return;
    }
    setEndpoints(p, attackerIdx_, targetIdx_);
    p.attackTraffic = true;
    int port = scanStep_ < kCommonPortCount ? kCommonPorts[scanStep_]
                                             : 1024 + (scanStep_ - kCommonPortCount) % 64511;
    ++scanStep_;
    p.tcp.srcPort = 40000 + (scanStep_ % 20000);
    p.tcp.dstPort = port;
    p.tcp.flags = QStringLiteral("SYN");
    p.tcp.seqNumber = rng_.generate();
    p.tcp.ackNumber = 0;
    p.sizeBytes = randInt(40, 60);
    p.ttl = randInt(40, 60);
    lastScanPort_ = port;
    lastScanSrcPort_ = p.tcp.srcPort;
}

// unsafe, oversized, drops, latency
void TrafficSimulator::applyCommon(Packet& p, Phase phase) {
    // malicious packet injection
    if (phase == Phase::Normal || phase == Phase::Drop) {
        if (chance(config_.unsafePacketPercent)) {
            p.protocol = Protocol::TCP;
            p.tcp.srcPort = randInt(49152, 65535);
            p.tcp.dstPort = kRestrictedPorts[randInt(0, 2)];
            p.tcp.flags = QStringLiteral("SYN");
            p.tcp.seqNumber = rng_.generate();
            p.tcp.ackNumber = 0;
            p.sizeBytes = randInt(40, 66);
            p.attackTraffic = true;
        }
    }

    // oversized packet
    if (chance(config_.oversizedPercent)) {
        p.sizeBytes = p.protocol == Protocol::ICMP ? randInt(1501, 4000) : randInt(1501, 9000);
    }

    // header fields that depend on size
    if (p.protocol == Protocol::TCP && p.sizeBytes < 40) p.sizeBytes = 40;
    if (p.protocol != Protocol::TCP && p.sizeBytes < 28) p.sizeBytes = 28;
    p.sizeBytes = clampInt(p.sizeBytes, 20, 65535);
    if (p.protocol == Protocol::UDP) p.udp.length = p.sizeBytes - 20;

    // latency
    double lat = randDouble(config_.minLatencyMs, config_.maxLatencyMs);
    if (phase == Phase::Burst) lat *= randDouble(1.5, 3.0);
    if (phase == Phase::Drop) lat *= randDouble(1.2, 2.0);
    p.latencyMs = lat < 0 ? 0 : lat;

    // drop / retransmit
    double dropPct = config_.dropPercent;
    if (phase == Phase::Burst) dropPct += 15;
    if (phase == Phase::Drop) dropPct = dropPct * 5 > 25 ? dropPct * 5 : 25;
    if (dropPct > 100) dropPct = 100;

    bool linkDown = false;
    for (const Interface& i : interfaces_) {
        if ((i.id == p.srcInterfaceId || i.id == p.dstInterfaceId) && i.status == QLatin1String("Down")) {
            linkDown = true;
        }
    }

    if (linkDown || chance(dropPct)) {
        p.status = PacketStatus::Dropped;
    } else if (p.protocol == Protocol::TCP && chance(phase == Phase::Drop ? 12 : 3)) {
        p.status = PacketStatus::Retransmitted;
    } else {
        p.status = PacketStatus::Delivered;
    }

    p.ttl = clampInt(p.ttl, 1, 255);
    if (p.tcp.seqNumber < 0) p.tcp.seqNumber = 0;
    if (p.tcp.ackNumber < 0) p.tcp.ackNumber = 0;
}

int TrafficSimulator::randInt(int lo, int hi) {
    if (hi <= lo) return lo;
    return lo + static_cast<int>(rng_.bounded(static_cast<quint32>(hi - lo + 1)));
}

double TrafficSimulator::randDouble(double lo, double hi) {
    if (hi <= lo) return lo;
    return lo + rng_.generateDouble() * (hi - lo);
}

bool TrafficSimulator::chance(double percent) {
    if (percent <= 0) return false;
    if (percent >= 100) return true;
    return rng_.generateDouble() * 100.0 < percent;
}
