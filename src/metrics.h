#ifndef METRICS_H
#define METRICS_H

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include "source.h"

// Process-wide, cheap counters. Modules increment window counters without
// knowing about the reporter; Metrics::Go() swaps the map, serializes one
// sample and posts it to Alertflex.
void metricsAdd(const char* name, long long delta = 1);
void metricsSetGauge(const char* name, long long value);

class Metrics : public Source {
public:
    bool Open() override;
    bool Go() override;
    void Close() override;

private:
    bool send(const std::string& body);
    std::string snapshotJson();
    std::chrono::steady_clock::time_point started_{std::chrono::steady_clock::now()};
};

extern Metrics metrics;

#endif
