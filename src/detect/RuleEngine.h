#pragma once
// Deterministic, explainable detection rules. Every rule keeps its own bounded
// windowed counters, so the engine is testable without a live network.
#include "core/Config.h"
#include "core/Types.h"
#include "detect/Alert.h"

#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace nsx {

class RuleEngine {
public:
    explicit RuleEngine(DetectionSettings settings = {});

    void setSettings(const DetectionSettings& s);
    DetectionSettings settings() const;

    // Returns zero or more alert drafts for this packet. Thread safe.
    std::vector<AlertDraft> inspect(const ParsedPacket& pkt, const TimePoint& now);

    void reset();

private:
    struct WindowEntry {
        TimePoint when;
        uint16_t value{0};
    };
    struct Counter {
        std::deque<WindowEntry> events;
        TimePoint cooldownUntil{};
    };

    bool onCooldown(const std::string& key, const TimePoint& now, int cooldownSec);
    void prune(Counter& c, const TimePoint& now, int windowSec, size_t maxEvents);

    mutable std::mutex mu_;
    DetectionSettings settings_;
    std::map<std::string, Counter> counters_;
    std::map<std::string, std::string> arpBindings_;  // ip -> mac
    std::map<std::string, TimePoint> cooldowns_;
    std::map<std::string, int> dnsLongQueries_;  // src -> count of long/high-entropy queries

    struct Cidr {
        IpAddress net;
        uint8_t prefix{0};
        bool valid{false};
    };
    std::vector<Cidr> blocklist_;
    void rebuildBlocklist(const std::vector<std::string>& cidrs);
    bool isBlocked(const IpAddress& ip) const;
    std::vector<uint16_t> riskyPorts_;
    void rebuildRiskyPorts(const std::vector<std::string>& ports);
};

// Helpers shared with tests.
double shannonEntropy(const std::string& s);
bool looksLikeDgaDomain(const std::string& name);
bool looksLikeDnsTunnel(const std::string& name);

}  // namespace nsx
