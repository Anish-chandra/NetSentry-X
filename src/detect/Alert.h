#pragma once
#include "core/Types.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace nsx {

enum class Severity : uint8_t { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

const char* severityName(Severity s);

struct Alert {
    uint64_t id{0};
    TimePoint ts{};
    Severity severity{Severity::Low};
    std::string ruleId;
    std::string title;
    std::string detail;
    std::string srcIp;
    std::string dstIp;
    std::string evidence;
    uint32_t occurrences{1};
    bool acknowledged{false};
};

// A detection result before it is assigned an id and stored.
struct AlertDraft {
    Severity severity{Severity::Low};
    std::string ruleId;
    std::string title;
    std::string detail;
    std::string srcIp;
    std::string dstIp;
    std::string evidence;
};

class AlertStore {
public:
    uint64_t add(const AlertDraft& draft, const TimePoint& ts);
    // Reads one alert by its id. Use this instead of snapshot(1) after add():
    // live parsing runs on several threads, so the newest alert is not
    // necessarily the one that was just written.
    bool get(uint64_t id, Alert& out) const;
    std::vector<Alert> snapshot(size_t maxAlerts = 2000, int minSeverity = 0) const;
    bool acknowledge(uint64_t id);
    void clear();
    size_t size() const;
    size_t countBySeverity(Severity s) const;
    uint64_t unacknowledged() const;

private:
    mutable std::mutex mu_;
    std::vector<Alert> alerts_;
    uint64_t nextId_{1};
};

}  // namespace nsx
