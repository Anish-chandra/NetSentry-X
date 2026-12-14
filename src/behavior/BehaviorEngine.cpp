#include "behavior/BehaviorEngine.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdio>

namespace nsx {
namespace {
constexpr size_t kMaxHosts = 4096;
constexpr size_t kMaxAnomalies = 1000;

std::string formatDouble(double v, int digits = 2) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", digits, v);
    return buf;
}
}  // namespace

void BehaviorEngine::configure(const DetectionSettings& settings) {
    std::lock_guard<std::mutex> lk(mu_);
    settings_ = settings;
}

int64_t BehaviorEngine::secondOf(const TimePoint& tp) {
    return std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
}

void BehaviorEngine::pushAnomaly(BehaviorAnomaly anomaly) {
    anomalies_.push_back(std::move(anomaly));
    if (anomalies_.size() > kMaxAnomalies) {
        const size_t removed = anomalies_.size() - kMaxAnomalies;
        anomalies_.erase(anomalies_.begin(), anomalies_.begin() + static_cast<std::ptrdiff_t>(removed));
        // The read cursor counts positions, so it moves back with the erased
        // prefix. Without this the newest anomaly is skipped and never becomes
        // an alert.
        anomaliesReported_ = anomaliesReported_ > removed ? anomaliesReported_ - removed : 0;
    }
}

bool BehaviorEngine::allowAlert(const std::string& host, const std::string& kind, const TimePoint& ts) {
    const std::string key = host + "|" + kind;
    auto it = lastAlert_.find(key);
    if (it != lastAlert_.end() && settings_.anomalyCooldownSec > 0 &&
        ts - it->second < std::chrono::seconds(settings_.anomalyCooldownSec)) {
        return false;
    }
    lastAlert_[key] = ts;
    if (lastAlert_.size() > 8192) lastAlert_.clear();
    return true;
}

void BehaviorEngine::observe(const ParsedPacket& pkt) {
    if (!pkt.src_ip.valid || !pkt.raw) return;
    const std::string host = pkt.src_ip.str();
    const bool usableHost = !host.empty() && host != "-" && host != "0.0.0.0" &&
                            host != "255.255.255.255" && host != "::";
    if (!usableHost) return;

    std::lock_guard<std::mutex> lk(mu_);
    if (hosts_.size() > kMaxHosts) hosts_.clear();
    auto it = hosts_.find(host);
    if (it == hosts_.end()) {
        HostState st;
        st.info.host = host;
        st.info.mac = pkt.src_mac.str();
        st.info.firstSeen = pkt.ts();
        st.secondKey = secondOf(pkt.ts());
        it = hosts_.emplace(host, std::move(st)).first;
    }
    HostState& h = it->second;
    h.info.lastSeen = pkt.ts();
    h.info.totalBytes += pkt.raw->origlen ? pkt.raw->origlen : pkt.raw->caplen;
    h.info.totalPackets += 1;
    if (pkt.app.proto != AppProto::Unknown) h.info.protocols[appProtoName(pkt.app.proto)] += 1;

    int64_t sec = secondOf(pkt.ts());
    if (sec != h.secondKey) {
        std::vector<BehaviorAnomaly> fresh;
        finishSecond(h, pkt.ts(), fresh);
        for (auto& a : fresh) pushAnomaly(std::move(a));
        h.secondKey = sec;
    }
    h.currentBytes += static_cast<double>(pkt.raw->origlen ? pkt.raw->origlen : pkt.raw->caplen);

    if (pkt.dst_ip.valid) {
        const std::string dest = pkt.dst_ip.str();
        h.destinationCounts[dest] += 1;
        if (h.destinationCounts[dest] == 1 && h.info.totalPackets > settings_.newDestinationAfterPackets &&
            allowAlert(host, "new_destination", pkt.ts())) {
            BehaviorAnomaly a;
            a.ts = pkt.ts();
            a.host = host;
            a.kind = "new_destination";
            a.detail = "First contact with " + dest + ":" + std::to_string(pkt.dst_port) + " after " +
                       std::to_string(h.info.totalPackets) + " packets (threshold " +
                       std::to_string(settings_.newDestinationAfterPackets) + ").";
            a.score = 1.0;
            pushAnomaly(std::move(a));
        }
        // Beaconing: record connection starts (SYN only) per destination.
        if (pkt.ip_proto == 6 && pkt.isSynOnly()) {
            std::string key = dest + ":" + std::to_string(pkt.dst_port);
            auto& times = h.connectionTimes[key];
            times.push_back(pkt.ts());
            if (times.size() > 64) times.pop_front();
            if (times.size() >= static_cast<size_t>(settings_.beaconMinSamples)) {
                std::vector<double> intervals;
                for (size_t i = 1; i < times.size(); ++i) {
                    intervals.push_back(std::chrono::duration<double>(times[i] - times[i - 1]).count());
                }
                double mean = 0;
                for (double v : intervals) mean += v;
                mean /= static_cast<double>(intervals.size());
                if (mean > 2.0 && mean < 3600.0) {
                    double var = 0;
                    for (double v : intervals) var += (v - mean) * (v - mean);
                    var /= static_cast<double>(intervals.size());
                    double cv = std::sqrt(var) / mean;
                    if (cv * 100.0 < settings_.beaconMaxJitterPercent &&
                        allowAlert(host, "beaconing", pkt.ts())) {
                        BehaviorAnomaly a;
                        a.ts = pkt.ts();
                        a.host = host;
                        a.kind = "beaconing";
                        a.detail = "Periodic connections to " + key + " every " + formatDouble(mean, 1) +
                                   " s (jitter " + formatDouble(cv * 100, 1) + "%, limit " +
                                   formatDouble(settings_.beaconMaxJitterPercent, 1) + "%) over " +
                                   std::to_string(times.size()) + " connections. Possible C2 beacon.";
                        a.score = 3.0 + (1.0 - cv);
                        pushAnomaly(std::move(a));
                        times.clear();
                    }
                }
            }
        }
        if (h.connectionTimes.size() > 256) h.connectionTimes.erase(h.connectionTimes.begin());
        if (h.destinationCounts.size() > 512) {
            bool removedTop = false;
            while (h.destinationCounts.size() > 512) {
                auto heaviest = std::max_element(h.destinationCounts.begin(), h.destinationCounts.end(),
                                                 [](const auto& a, const auto& b) { return a.second < b.second; });
                if (heaviest == h.destinationCounts.end()) break;
                if (!removedTop) {
                    h.info.topDestination = heaviest->first;
                    removedTop = true;
                }
                h.destinationCounts.erase(heaviest);
            }
        }
    }
}

void BehaviorEngine::finishSecond(HostState& h, const TimePoint& now, std::vector<BehaviorAnomaly>& fresh) {
    h.info.currentBytesPerSec = h.currentBytes;
    h.info.observedSeconds += 1;
    h.info.peakBytesPerSec = std::max(h.info.peakBytesPerSec, h.currentBytes);
    if (h.currentBytes > 0) {
        // Welford update keeps a stable standard deviation.
        h.samples += 1;
        double delta = h.currentBytes - h.mean;
        h.mean += delta / static_cast<double>(h.samples);
        h.m2 += delta * (h.currentBytes - h.mean);
        h.info.baselineBytesPerSec = h.mean;
        double stddev = h.samples > 2 ? std::sqrt(h.m2 / static_cast<double>(h.samples - 1)) : 0.0;
        double score = 0.0;
        const bool warmedUp = h.samples >= static_cast<uint64_t>(settings_.baselineWarmupSamples);
        if (stddev > 1.0) {
            score = (h.currentBytes - h.mean) / stddev;
        } else if (h.currentBytes > h.mean * 4 && h.currentBytes > settings_.anomalyMinBytes) {
            score = 4.0;
        }
        h.info.lastAnomalyScore = warmedUp ? score : 0.0;
        if (warmedUp && score > settings_.anomalySigma &&
            h.currentBytes > static_cast<double>(settings_.anomalyMinBytes) &&
            allowAlert(h.info.host, "traffic_spike", now)) {
            BehaviorAnomaly a;
            a.ts = now;
            a.host = h.info.host;
            a.kind = "traffic_spike";
            a.detail = "Traffic " + formatDouble(h.currentBytes, 0) + " B/s is " + formatDouble(score, 1) +
                       " sigma above the baseline of " + formatDouble(h.mean, 0) + " B/s (threshold " +
                       formatDouble(settings_.anomalySigma, 1) + " sigma, " + std::to_string(h.samples) +
                       " baseline samples, minimum " + std::to_string(settings_.anomalyMinBytes) + " B/s).";
            a.score = score;
            fresh.push_back(a);
        }
    }
    h.currentBytes = 0;
}

void BehaviorEngine::advance(const TimePoint& now) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<BehaviorAnomaly> fresh;
    for (auto& [key, h] : hosts_) {
        if (secondOf(now) != h.secondKey) {
            finishSecond(h, now, fresh);
            h.secondKey = secondOf(now);
        }
    }
    for (auto& a : fresh) pushAnomaly(std::move(a));
}

std::vector<BehaviorAnomaly> BehaviorEngine::anomalies(size_t maxItems) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<BehaviorAnomaly> out;
    for (auto it = anomalies_.rbegin(); it != anomalies_.rend() && out.size() < maxItems; ++it) out.push_back(*it);
    return out;
}

std::vector<BehaviorAnomaly> BehaviorEngine::takeNewAnomalies() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<BehaviorAnomaly> out;
    for (size_t i = anomaliesReported_; i < anomalies_.size(); ++i) out.push_back(anomalies_[i]);
    anomaliesReported_ = anomalies_.size();
    return out;
}

std::vector<HostBehavior> BehaviorEngine::hosts(size_t maxHosts) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<HostBehavior> out;
    double networkMean = 0.0;
    size_t contributors = 0;
    for (const auto& [key, h] : hosts_) {
        if (h.samples > 0) {
            networkMean += h.info.baselineBytesPerSec;
            ++contributors;
        }
    }
    if (contributors) networkMean /= static_cast<double>(contributors);
    for (const auto& [key, h] : hosts_) {
        HostBehavior info = h.info;
        if (!h.destinationCounts.empty()) {
            auto top = std::max_element(h.destinationCounts.begin(), h.destinationCounts.end(),
                                        [](const auto& a, const auto& b) { return a.second < b.second; });
            if (top != h.destinationCounts.end()) info.topDestination = top->first;
        }
        info.networkBaselineBytesPerSec = networkMean;
        info.baselineRatio = networkMean > 0.0 ? info.baselineBytesPerSec / networkMean : 0.0;
        out.push_back(std::move(info));
    }
    std::sort(out.begin(), out.end(),
              [](const HostBehavior& a, const HostBehavior& b) { return a.totalBytes > b.totalBytes; });
    if (out.size() > maxHosts) out.resize(maxHosts);
    return out;
}

size_t BehaviorEngine::hostCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    return hosts_.size();
}

BehaviorSummary BehaviorEngine::summaryLocked() const {
    BehaviorSummary s;
    s.hosts = hosts_.size();
    s.anomalies = anomalies_.size();
    double mean = 0.0;
    size_t contributors = 0;
    for (const auto& [key, h] : hosts_) {
        s.totalBytes += h.info.totalBytes;
        s.totalPackets += h.info.totalPackets;
        if (h.samples > 0) {
            mean += h.info.baselineBytesPerSec;
            ++contributors;
        }
    }
    if (contributors) mean /= static_cast<double>(contributors);
    s.meanBytesPerSec = mean;
    return s;
}

BehaviorSummary BehaviorEngine::previousSession() const {
    std::lock_guard<std::mutex> lk(mu_);
    return previous_;
}

BehaviorSummary BehaviorEngine::currentSummary() const {
    std::lock_guard<std::mutex> lk(mu_);
    return summaryLocked();
}

void BehaviorEngine::reset() {
    std::lock_guard<std::mutex> lk(mu_);
    previous_ = summaryLocked();
    hosts_.clear();
    anomalies_.clear();
    lastAlert_.clear();
    anomaliesReported_ = 0;
}

}  // namespace nsx
