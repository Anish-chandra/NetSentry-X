#include "detect/Alert.h"

#include <algorithm>

namespace nsx {

const char* severityName(Severity s) {
    switch (s) {
        case Severity::Info: return "Info";
        case Severity::Low: return "Low";
        case Severity::Medium: return "Medium";
        case Severity::High: return "High";
        case Severity::Critical: return "Critical";
    }
    return "Low";
}

uint64_t AlertStore::add(const AlertDraft& draft, const TimePoint& ts) {
    std::lock_guard<std::mutex> lk(mu_);
    Alert a;
    a.id = nextId_++;
    a.ts = ts;
    a.severity = draft.severity;
    a.ruleId = draft.ruleId;
    a.title = draft.title;
    a.detail = draft.detail;
    a.srcIp = draft.srcIp;
    a.dstIp = draft.dstIp;
    a.evidence = draft.evidence;
    alerts_.push_back(std::move(a));
    constexpr size_t kMaxAlerts = 5000;
    if (alerts_.size() > kMaxAlerts) alerts_.erase(alerts_.begin(), alerts_.begin() + (alerts_.size() - kMaxAlerts));
    return alerts_.back().id;
}

bool AlertStore::get(uint64_t id, Alert& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& a : alerts_) {
        if (a.id == id) {
            out = a;
            return true;
        }
    }
    return false;
}

std::vector<Alert> AlertStore::snapshot(size_t maxAlerts, int minSeverity) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Alert> out;
    out.reserve(std::min(alerts_.size(), maxAlerts));
    for (auto it = alerts_.rbegin(); it != alerts_.rend(); ++it) {
        if (static_cast<int>(it->severity) < minSeverity) continue;
        out.push_back(*it);
        if (out.size() >= maxAlerts) break;
    }
    return out;
}

bool AlertStore::acknowledge(uint64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& a : alerts_) {
        if (a.id == id) {
            a.acknowledged = true;
            return true;
        }
    }
    return false;
}

void AlertStore::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    alerts_.clear();
}

size_t AlertStore::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return alerts_.size();
}

size_t AlertStore::countBySeverity(Severity s) const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<size_t>(std::count_if(alerts_.begin(), alerts_.end(),
                                             [&](const Alert& a) { return a.severity == s; }));
}

uint64_t AlertStore::unacknowledged() const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<uint64_t>(std::count_if(alerts_.begin(), alerts_.end(),
                                               [](const Alert& a) { return !a.acknowledged; }));
}

}  // namespace nsx
