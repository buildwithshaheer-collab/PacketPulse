#pragma once

// settings tab writes these
struct SimulationConfig {
    int unsafePacketPercent = 8;    // restricted port / bad flags
    int dropPercent = 3;
    int oversizedPercent = 4;
    double minLatencyMs = 0.5;
    double maxLatencyMs = 25.0;
    int defaultPacketCount = 300;
    bool repeatable = true;         // same seed, same run
    unsigned int seed = 2027;
};
