#pragma once
// Behaviour analytics: per-host traffic baselines, anomaly scoring and
// periodic-connection (beaconing) detection.
#include "core/Config.h"
#include "core/Types.h"

#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace nsx {

struct BehaviorAnomaly {
    TimePoint ts{};
    std::string host;
    std::string kind;      // "traffic_spike", "beaconing", "new_destination"
    std::string detail;
    double score{0.0};
};

struct HostBehavior {
    std::string host;
    std::string mac;
    double baselineBytesPerSec{0.0};
    double currentBytesPerSec{0.0};
    double peakBytesPerSec{0.0};
    double lastAnomalyScore{0.0};
    double networkBaselineBytesPerSec{0.0};
    double baselineRatio{0.0};   // host baseline / network baseline
    uint64_t observedSeconds{0};
    uint64_t totalBytes{0};
    uint64_t totalPackets{0};
    TimePoint firstSeen{};
    TimePoint lastSeen{};
    std::map<std::string, uint64_t> protocols;
    std::string topDestination;
};

// Compact numbers for comparing the current session with the previous one.
struct BehaviorSummary {
    uint64_t hosts{0};
    uint64_t totalBytes{0};
    uint64_t totalPackets{0};
    uint64_t anomalies{0};
    double meanBytesPerSec{0.0};
};

class BehaviorEngine {
public:
    BehaviorEngine() = default;

    // Thresholds come from Settings > Detection.
    void configure(const DetectionSettings& settings);

    void observe(const ParsedPacket& pkt);
    // Marks the new second for all hosts; called by the pipeline tick.
    void advance(const TimePoint& now);

    std::vector<BehaviorAnomaly> anomalies(size_t maxItems = 200) const;
    std::vector<BehaviorAnomaly> takeNewAnomalies();
    std::vector<HostBehavior> hosts(size_t maxHosts = 200) const;
    size_t hostCount() const;
    // Summary of the session that was active before the last reset().
    BehaviorSummary previousSession() const;
    BehaviorSummary currentSummary() const;
    void reset();

private:
    struct HostState {
        HostBehavior info;
        int64_t secondKey{0};
        double currentBytes{0};
        double mean{0};
        double m2{0};
        uint64_t samples{0};
        std::map<std::string, std::deque<TimePoint>> connectionTimes;
        std::map<std::string, uint64_t> destinationCounts;
    };

    static int64_t secondOf(const TimePoint& tp);
    void finishSecond(HostState& h, const TimePoint& now, std::vector<BehaviorAnomaly>& newAnomalies);
    void pushAnomaly(BehaviorAnomaly anomaly);
    // Cooldown check: true when host and category may raise an alert again.
    bool allowAlert(const std::string& host, const std::string& kind, const TimePoint& ts);
    BehaviorSummary summaryLocked() const;

    mutable std::mutex mu_;
    DetectionSettings settings_{};
    std::map<std::string, HostState> hosts_;
    std::map<std::string, TimePoint> lastAlert_;
    std::vector<BehaviorAnomaly> anomalies_;
    size_t anomaliesReported_{0};
    BehaviorSummary previous_{};
};

}  // namespace nsx
