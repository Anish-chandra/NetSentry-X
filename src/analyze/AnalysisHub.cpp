#include "analyze/AnalysisHub.h"

#include "core/Log.h"
#include "net/Interfaces.h"
#include "proto/Parsers.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <cstdlib>

namespace nsx {
namespace {

bool containsNoCase(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) ==
                                                      std::tolower(static_cast<unsigned char>(b)); });
    return it != haystack.end();
}

int64_t toSecond(const TimePoint& tp) {
    return std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
}

std::string stampNow() {
    std::string s = formatTimeLocal(Clock::now());
    for (char& c : s) {
        if (c == ':' || c == ' ' || c == '.') c = '-';
    }
    return s;
}

}  // namespace

AnalysisHub::AnalysisHub(Database* db, Settings settings)
    : db_(db),
      dbWriter_(db && db->isOpen() ? db : nullptr),
      settings_(std::move(settings)),
      devices_(localMacAddresses()),
      rules_(settings_.detection) {
    // The dummy database keeps the writer valid in tests without persistence.
    if (db_ && db_->isOpen()) dbWriter_.start();
    ai_.configure(settings_.ai);
    behavior_.configure(settings_.detection);
    recordDir_ = (std::filesystem::path(settings_.dataDir) / "captures").string();
    startedAt_ = Clock::now();
}

AnalysisHub::~AnalysisHub() {
    stopLive();
    cancelFileAnalysis();
    if (fileThread_.joinable()) fileThread_.join();
    closeSession();
    dbWriter_.stop();
}

void AnalysisHub::applySettings(const Settings& s) {
    {
        std::lock_guard<std::mutex> lk(settingsMu_);
        settings_ = s;
    }
    rules_.setSettings(s.detection);
    behavior_.configure(s.detection);
    ai_.configure(s.ai);
}

Settings AnalysisHub::settings() const {
    std::lock_guard<std::mutex> lk(settingsMu_);
    return settings_;
}

void AnalysisHub::setRecording(bool enabled, const std::string& dir) {
    recording_.store(enabled);
    if (!dir.empty()) recordDir_ = dir;
}

void AnalysisHub::resetSession() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        packets_.clear();
        storedBytes_ = 0;
        rates_.clear();
        appProtoCounts_.clear();
        l4Counts_.clear();
        sourceCounts_.clear();
        destCounts_.clear();
        totalPackets_ = 0;
        totalBytes_ = 0;
        malformed_ = 0;
        alertTotal_ = 0;
        startedAt_ = Clock::now();
        lastPersist_ = TimePoint{};
    }
    rules_.reset();
    behavior_.reset();
    connections_.clear();
    devices_.clear();
    // Alerts belong to the session. Persisted copies stay in SQLite.
    alerts_.clear();
}

bool AnalysisHub::startLive(const CaptureSettings& cfg, std::string& error) {
    if (liveRunning_.load()) {
        error = "Capture already running";
        return false;
    }
    if (fileRunning_.load()) {
        error = "Stop PCAP analysis before starting a live capture";
        return false;
    }
    resetSession();
    captureError_.clear();
    stopWorkers_.store(false);
    queue_ = std::make_unique<BoundedQueue<RawPacket>>(static_cast<size_t>(cfg.queueCapacity));
    const int workerCount = std::clamp(cfg.parseWorkers, 1, 8);
    for (int i = 0; i < workerCount; ++i) workers_.emplace_back(&AnalysisHub::parseLoop, this);

    std::string startError;
    if (!capture_.start(cfg, *queue_, startError)) {
        stopWorkers_.store(true);
        queue_->close();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
        workers_.clear();
        queue_.reset();
        error = startError;
        NSX_ERROR("Live capture failed: {}", startError);
        return false;
    }
    liveRunning_.store(true);
    {
        std::lock_guard<std::mutex> lk(mu_);
        startedAt_ = Clock::now();
    }
    // Persist the session and optionally record the packets.
    if (db_ && db_->isOpen()) {
        sessionId_.store(db_->startSession("live", cfg.interfaceDevice, cfg.bpfFilter));
    }
    if (recording_.load()) {
        std::error_code ec;
        std::filesystem::create_directories(recordDir_, ec);
        std::lock_guard<std::mutex> lk(recordMu_);
        recordPath_ = (std::filesystem::path(recordDir_) / ("capture-" + stampNow() + ".pcap")).string();
        std::string recErr;
        if (!recorder_.open(recordPath_, LinkType::Ethernet, recErr)) {
            recordPath_.clear();
            NSX_WARN("Cannot start packet recording: {}", recErr);
        } else {
            NSX_INFO("Recording capture to {}", recordPath_);
        }
    }
    NSX_INFO("Live analysis session started ({} parse workers)", workerCount);
    error.clear();
    return true;
}

void AnalysisHub::parseLoop() {
    while (!stopWorkers_.load()) {
        auto raw = queue_ ? queue_->popFor(std::chrono::milliseconds(200)) : std::nullopt;
        if (!raw) continue;
        ParsedPacket parsed = parsePacket(std::make_shared<const RawPacket>(std::move(*raw)));
        consume(std::move(parsed));
    }
    // Drain what is left so no captured packet is silently lost.
    if (queue_) {
        while (auto raw = queue_->popFor(std::chrono::milliseconds(0))) {
            ParsedPacket parsed = parsePacket(std::make_shared<const RawPacket>(std::move(*raw)));
            consume(std::move(parsed));
        }
    }
}

void AnalysisHub::stopLive() {
    if (!liveRunning_.load() && workers_.empty()) return;
    capture_.stop();
    stopWorkers_.store(true);
    if (queue_) queue_->close();
    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();
    liveRunning_.store(false);
    {
        std::lock_guard<std::mutex> lk(recordMu_);
        recorder_.close();
        recordPath_.clear();
    }
    persistDevices(true);
    persistFlows();
    closeSession();
    NSX_INFO("Live analysis session stopped");
}

void AnalysisHub::closeSession() {
    int64_t id = sessionId_.exchange(0);
    if (db_ && db_->isOpen() && id > 0) {
        uint64_t packets = 0, bytes = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            packets = totalPackets_;
            bytes = totalBytes_;
        }
        db_->finishSession(id, packets, bytes);
    }
}

void AnalysisHub::consume(ParsedPacket pkt) {
    TimePoint ts = pkt.ts();
    if (ts.time_since_epoch().count() <= 0) ts = Clock::now();
    if (!pkt.raw) return;

    uint64_t len = pkt.raw->caplen;
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++totalPackets_;
        totalBytes_ += len;
        if (!pkt.error.empty()) ++malformed_;
        // Rate buckets
        int64_t sec = toSecond(ts);
        if (rates_.empty() || rates_.back().second != sec) {
            if (!rates_.empty() && sec < rates_.back().second) sec = rates_.back().second;  // out of order
            if (!rates_.empty() && sec > rates_.back().second + 1) {
                // Insert at most 120 empty buckets to keep memory bounded.
                int64_t gap = std::min<int64_t>(sec - rates_.back().second - 1, 120);
                for (int64_t g = 0; g < gap; ++g) rates_.push_back({rates_.back().second + 1, 0, 0});
            }
            rates_.push_back({sec, 0, 0});
        }
        rates_.back().bytes += len;
        rates_.back().packets += 1;
        while (rates_.size() > 3600) rates_.pop_front();

        // Protocol counters
        if (pkt.app.proto != AppProto::Unknown) {
            auto& e = appProtoCounts_[appProtoName(pkt.app.proto)];
            ++e;
        }
        if (pkt.l4) {
            const char* l4 = pkt.ip_proto == 6 ? "TCP" : pkt.ip_proto == 17 ? "UDP" : (pkt.ip_proto == 1 || pkt.ip_proto == 58) ? "ICMP" : "Other";
            ++l4Counts_[l4];
        }
        if (pkt.src_ip.valid) ++sourceCounts_[pkt.src_ip.str()];
        if (pkt.dst_ip.valid) ++destCounts_[pkt.dst_ip.str()];
        if (sourceCounts_.size() > 4096) sourceCounts_.clear();
        if (destCounts_.size() > 4096) destCounts_.clear();

        // Packet ring
        size_t cap = 4000;
        {
            std::lock_guard<std::mutex> slk(settingsMu_);
            cap = static_cast<size_t>(settings_.ui.maxStoredPackets);
        }
        storedBytes_ += pkt.raw->caplen;
        packets_.push_back(pkt);
        const uint64_t kMaxStoredBytes = 64ull * 1024 * 1024;
        while (!packets_.empty() && (packets_.size() > cap || storedBytes_ > kMaxStoredBytes)) {
            storedBytes_ -= packets_.front().raw ? packets_.front().raw->caplen : 0;
            packets_.pop_front();
        }
    }

    // Recording (optional, user enabled)
    if (recording_.load() && pkt.raw) {
        std::lock_guard<std::mutex> lk(recordMu_);
        if (recorder_.isOpen()) recorder_.write(*pkt.raw);
    }

    // Device intelligence
    DeviceObservation obs = devices_.observe(pkt);
    if (obs.macChangedForKnownIp) {
        DetectionSettings ds;
        {
            std::lock_guard<std::mutex> lk(settingsMu_);
            ds = settings_.detection;
        }
        if (ds.arpSpoof) {
            AlertDraft d;
            d.severity = Severity::High;
            d.ruleId = "MAC_CHANGE";
            d.title = "An IP address moved to a new MAC address";
            d.detail = "The device table saw a known IP address answered by a different hardware address.";
            d.srcIp = pkt.src_ip.str();
            d.evidence = "previous " + obs.previousMac + " now " + pkt.src_mac.str();
            emitAlert(d, ts);
        }
    }
    if (pkt.app.proto == AppProto::DHCP) {
        // DHCP carries the client hardware address and the address it was offered.
        // Use them even when the frame comes from the DHCP server.
        std::string clientMac = pkt.app.dhcp_client_mac;
        if (clientMac.empty() && pkt.src_mac.valid) clientMac = pkt.src_mac.str();
        if (!clientMac.empty())
            devices_.noteDhcp(clientMac, pkt.app.dhcp_yiaddr, pkt.app.dhcp_hostname, pkt.app.dhcp_vendor);
    }
    if (pkt.app.proto == AppProto::DNS && pkt.app.dns_response && !pkt.app.dns_query.empty() &&
        pkt.dst_ip.valid) {
        // The client that asked the question is the destination of the answer.
        devices_.noteHostname(pkt.dst_ip.str(), pkt.app.dns_query, "dns");
    }

    // Connection + behaviour intelligence
    connections_.observe(pkt);
    behavior_.observe(pkt);

    // Detection rules
    auto drafts = rules_.inspect(pkt, ts);
    for (const auto& d : drafts) emitAlert(d, ts);
}

void AnalysisHub::emitAlert(const AlertDraft& draft, const TimePoint& ts) {
    Alert a;
    a.ts = ts;
    a.severity = draft.severity;
    a.ruleId = draft.ruleId;
    a.title = draft.title;
    a.detail = draft.detail;
    a.srcIp = draft.srcIp;
    a.dstIp = draft.dstIp;
    a.evidence = draft.evidence;
    const uint64_t id = alerts_.add(draft, ts);
    if (id == 0) return;
    // Read back the stored alert by id. Parse workers run in parallel, so the
    // newest alert in the store may belong to another thread.
    if (!alerts_.get(id, a)) a = Alert{};
    a.id = id;
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++alertTotal_;
    }
    if (db_ && db_->isOpen()) dbWriter_.enqueueAlert(a);
    NSX_WARN("[{}] {} ({}) {} -> {}", severityName(a.severity), a.ruleId, a.title, a.srcIp, a.dstIp);
}

void AnalysisHub::collectBehaviorAlerts() {
    for (const auto& anomaly : behavior_.takeNewAnomalies()) {
        AlertDraft d;
        d.severity = anomaly.kind == "beaconing" ? Severity::High
                     : anomaly.kind == "traffic_spike" ? Severity::Medium
                                                       : Severity::Low;
        d.ruleId = anomaly.kind == "beaconing" ? "BEACONING"
                   : anomaly.kind == "traffic_spike" ? "TRAFFIC_ANOMALY"
                                                     : "NEW_DESTINATION";
        d.title = anomaly.kind == "beaconing" ? "Periodic connection pattern (possible C2 beacon)"
                  : anomaly.kind == "traffic_spike" ? "Traffic volume anomaly"
                                                    : "Host contacted a new destination";
        d.detail = anomaly.detail;
        d.srcIp = anomaly.host;
        d.evidence = "behaviour score " + std::to_string(anomaly.score).substr(0, 5);
        emitAlert(d, anomaly.ts);
    }
}

void AnalysisHub::tick(const TimePoint& now) {
    behavior_.advance(now);
    collectBehaviorAlerts();
    persistDevices(false);
    // Expire only while a live capture runs. A finished session keeps its flows
    // for the UI and the report, and its flows are already persisted.
    if (liveRunning_.load()) {
        connections_.expire(now);
        for (const auto& f : connections_.drainClosed()) {
            if (db_ && db_->isOpen()) dbWriter_.enqueueFlow(f);
        }
    }
}

void AnalysisHub::persistDevices(bool force) {
    if (!db_ || !db_->isOpen()) return;
    TimePoint now = Clock::now();
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!force && now - lastPersist_ < std::chrono::seconds(30)) return;
        lastPersist_ = now;
    }
    for (const auto& d : devices_.snapshot(2000)) {
        if (d.packets >= 2 || force) dbWriter_.enqueueDevice(d);
    }
}

std::vector<ParsedPacket> AnalysisHub::recentPackets(size_t max, const PacketFilter& filter) const {
    std::vector<ParsedPacket> out;
    std::lock_guard<std::mutex> lk(mu_);
    out.reserve(std::min(max, packets_.size()));
    for (auto it = packets_.rbegin(); it != packets_.rend(); ++it) {
        const ParsedPacket& p = *it;
        if (filter.ipProto >= 0 && p.ip_proto != filter.ipProto) continue;
        if (filter.appProto >= 0 && static_cast<int>(p.app.proto) != filter.appProto) continue;
        if (filter.onlyMalformed && p.error.empty()) continue;
        if (!filter.ip.empty() && !containsNoCase(p.src_ip.str(), filter.ip) &&
            !containsNoCase(p.dst_ip.str(), filter.ip))
            continue;
        if (!filter.text.empty()) {
            std::string hay = p.summary() + " " + p.app.http_host + " " + p.app.tls_sni + " " + p.app.dns_query +
                              " " + p.app.dhcp_hostname + " " + p.app.http_uri + " " + p.app.http_agent;
            if (!containsNoCase(hay, filter.text)) continue;
        }
        out.push_back(p);
        if (out.size() >= max) break;
    }
    return out;
}

std::vector<Device> AnalysisHub::devices(size_t max) const { return devices_.snapshot(max); }
std::vector<Flow> AnalysisHub::flows(size_t max) const { return connections_.snapshot(max); }
std::vector<Alert> AnalysisHub::alerts(size_t max, int minSeverity) const { return alerts_.snapshot(max, minSeverity); }
std::vector<BehaviorAnomaly> AnalysisHub::anomalies(size_t max) const { return behavior_.anomalies(max); }
std::vector<HostBehavior> AnalysisHub::hosts(size_t max) const { return behavior_.hosts(max); }

std::vector<RateBucket> AnalysisHub::rateHistory(size_t seconds) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<RateBucket> out(rates_.begin(), rates_.end());
    if (out.size() > seconds) out.erase(out.begin(), out.end() - static_cast<std::ptrdiff_t>(seconds));
    return out;
}

std::vector<ProtocolStat> AnalysisHub::protocolStats() const {
    std::vector<ProtocolStat> out;
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [name, count] : appProtoCounts_) out.push_back({name, count, 0});
    std::sort(out.begin(), out.end(), [](const ProtocolStat& a, const ProtocolStat& b) { return a.packets > b.packets; });
    if (out.empty()) {
        for (const auto& [name, count] : l4Counts_) out.push_back({name, count, 0});
        std::sort(out.begin(), out.end(),
                  [](const ProtocolStat& a, const ProtocolStat& b) { return a.packets > b.packets; });
    }
    return out;
}

std::vector<std::pair<std::string, uint64_t>> AnalysisHub::topTalkers(bool sources, size_t max) const {
    std::vector<std::pair<std::string, uint64_t>> out;
    std::lock_guard<std::mutex> lk(mu_);
    const auto& src = sources ? sourceCounts_ : destCounts_;
    out.assign(src.begin(), src.end());
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (out.size() > max) out.resize(max);
    return out;
}

// Writes every flow once: the ones expired during the session, then the ones
// that are still open. The active list is kept so the UI and reports still
// show the connections of a finished capture.
void AnalysisHub::persistFlows() {
    if (!db_ || !db_->isOpen()) return;
    for (const auto& f : connections_.drainClosed()) {
        dbWriter_.enqueueFlow(f);
    }
    for (const auto& f : connections_.activeSnapshot(200000)) {
        if (f.packets > 0) dbWriter_.enqueueFlow(f);
    }
}

bool AnalysisHub::acknowledgeAlert(uint64_t id) { return alerts_.acknowledge(id); }
uint64_t AnalysisHub::alertCount() const { return alerts_.size(); }
size_t AnalysisHub::deviceCount() const { return devices_.size(); }
size_t AnalysisHub::flowCount() const { return connections_.totalCount(); }

LiveStatus AnalysisHub::status() const {
    LiveStatus s;
    s.capturing = liveRunning_.load();
    s.analyzingFile = fileRunning_.load();
    CaptureStats cs = capture_.stats();
    {
        std::lock_guard<std::mutex> lk(mu_);
        s.packets = totalPackets_;
        s.bytes = totalBytes_;
        s.malformed = malformed_;
        s.alertCount = alertTotal_;
        s.startedAt = startedAt_;
        if (rates_.size() >= 2) {
            const auto& last = rates_.back();
            const auto& prev = rates_[rates_.size() - 2];
            double dt = std::max<double>(1.0, double(last.second - prev.second));
            s.packetsPerSec = double(last.packets) / dt;
            s.bytesPerSec = double(last.bytes) / dt;
        }
    }
    if (queue_) {
        s.queueDepth = queue_->size();
        s.queueDrops = queue_->dropped();
    }
    s.queueCapacity = static_cast<size_t>(settings().capture.queueCapacity);
    s.deviceCount = devices_.size();
    s.flowCount = connections_.totalCount();
    s.error = cs.error;
    s.source = settings().capture.interfaceDevice;
    if (liveRunning_.load() && cs.running == false && !cs.error.empty()) s.capturing = false;
    std::lock_guard<std::mutex> lk(recordMu_);
    s.recordingPath = recordPath_;
    return s;
}

FileAnalysisState AnalysisHub::fileState() const {
    std::lock_guard<std::mutex> lk(fileMu_);
    return fileState_;
}

bool AnalysisHub::startFileAnalysis(const std::string& path, std::string& error) {
    if (liveRunning_.load()) {
        error = "Stop live capture before analysing a capture file";
        return false;
    }
    if (fileRunning_.load()) {
        error = "A capture file is already being analysed";
        return false;
    }
    {
        std::error_code ec;
        if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
            error = "File does not exist: " + path;
            return false;
        }
    }
    resetSession();
    fileCancel_.store(false);
    fileRunning_.store(true);
    {
        std::lock_guard<std::mutex> lk(fileMu_);
        fileState_ = FileAnalysisState{};
        fileState_.running = true;
        fileState_.path = path;
    }
    if (db_ && db_->isOpen()) {
        sessionId_.store(db_->startSession("pcap", path, ""));
    }
    if (fileThread_.joinable()) fileThread_.join();
    fileThread_ = std::thread(&AnalysisHub::fileParseLoop, this, path);
    error.clear();
    return true;
}

void AnalysisHub::fileParseLoop(std::string path) {
    PcapReader reader;
    std::string err;
    if (!reader.open(path, err)) {
        std::lock_guard<std::mutex> lk(fileMu_);
        fileState_.running = false;
        fileState_.done = true;
        fileState_.error = err;
        fileRunning_.store(false);
        NSX_ERROR("PCAP open failed: {}", err);
        return;
    }
    NSX_INFO("Analysing {} ({})", path, reader.format());
    TimePoint first{}, last{};
    uint64_t count = 0, bytes = 0;
    while (!fileCancel_.load()) {
        RawPacket raw;
        std::string readErr;
        if (!reader.next(raw, readErr)) {
            if (!readErr.empty()) {
                std::lock_guard<std::mutex> lk(fileMu_);
                fileState_.error = readErr;
                NSX_WARN("PCAP read stopped: {}", readErr);
            }
            break;
        }
        if (raw.link == LinkType::Unknown || raw.caplen == 0 || raw.data.empty()) continue;
        ParsedPacket parsed = parsePacket(std::make_shared<const RawPacket>(std::move(raw)));
        if (parsed.raw) {
            TimePoint ts = parsed.ts();
            if (count == 0) first = ts;
            last = ts;
            bytes += parsed.raw->caplen;
        }
        ++count;
        consume(std::move(parsed));
        if ((count & 0x3FF) == 0) {
            std::lock_guard<std::mutex> lk(fileMu_);
            fileState_.progress = static_cast<float>(reader.progress());
            fileState_.packets = count;
            fileState_.bytes = bytes;
        }
        // Yield so the UI thread stays responsive.
        if ((count & 0xFFF) == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    // Close the last behaviour second with the packet clock, then persist.
    if (last.time_since_epoch().count() > 0) {
        behavior_.advance(last + std::chrono::seconds(1));
        collectBehaviorAlerts();
    }
    persistDevices(true);
    persistFlows();
    closeSession();
    {
        std::lock_guard<std::mutex> lk(fileMu_);
        fileState_.running = false;
        fileState_.done = true;
        fileState_.cancelled = fileCancel_.load();
        fileState_.packets = count;
        fileState_.bytes = bytes;
        fileState_.progress = 1.0f;
        fileState_.firstPacket = first;
        fileState_.lastPacket = last;
    }
    fileRunning_.store(false);
    NSX_INFO("PCAP analysis finished: {} packets, {} alerts, format {}", count, alerts_.size(), reader.format());
}

void AnalysisHub::cancelFileAnalysis() {
    fileCancel_.store(true);
    if (fileThread_.joinable()) fileThread_.join();
}

bool AnalysisHub::exportPackets(const std::string& path, const PacketFilter& filter, std::string& error) {
    PcapWriter writer;
    std::string err;
    LinkType link = LinkType::Ethernet;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!packets_.empty() && packets_.back().raw) link = packets_.back().raw->link;
    }
    if (!writer.open(path, link, err)) {
        error = err;
        return false;
    }
    auto packets = recentPackets(static_cast<size_t>(1) << 20, filter);
    // recentPackets() returns the newest packet first; a capture file must keep
    // the original chronological order.
    std::reverse(packets.begin(), packets.end());
    uint64_t written = 0;
    for (auto& p : packets) {
        if (p.raw && writer.write(*p.raw)) ++written;
    }
    writer.close();
    if (written == 0) {
        // Do not leave an empty capture behind.
        std::error_code ec;
        std::filesystem::remove(path, ec);
        error = "No packet matched the filter. Nothing written.";
        return false;
    }
    NSX_INFO("Exported {} packets to {}", written, path);
    error.clear();
    return true;
}

ReportSnapshot AnalysisHub::buildReportSnapshot() const {
    ReportSnapshot s;
    s.generated = Clock::now();
    s.mode = liveRunning_.load() ? "live" : (fileRunning_.load() ? "pcap" : "session");
    {
        std::lock_guard<std::mutex> lk(mu_);
        s.packets = totalPackets_;
        s.bytes = totalBytes_;
        s.appProtocols = appProtoCounts_;
        s.l4Protocols = l4Counts_;
        for (const auto& [name, count] : sourceCounts_) s.topSources.emplace_back(name, count);
        for (const auto& [name, count] : destCounts_) s.topDestinations.emplace_back(name, count);
    }
    std::sort(s.topSources.begin(), s.topSources.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    std::sort(s.topDestinations.begin(), s.topDestinations.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    if (s.topSources.size() > 10) s.topSources.resize(10);
    if (s.topDestinations.size() > 10) s.topDestinations.resize(10);
    auto st = status();
    s.sourceLabel = st.capturing ? st.source : (fileState().path.empty() ? "current session" : fileState().path);
    s.alerts = alerts_.snapshot(200);
    s.devices = devices_.snapshot(500);
    s.topFlows = connections_.snapshot(200);
    s.anomalies = behavior_.anomalies(100);
    s.deviceCount = devices_.size();
    s.flowCount = connections_.totalCount();
    s.alertCount = alerts_.size();
    return s;
}

bool AnalysisHub::writeReport(const std::string& dir, std::vector<std::string>& files, std::string& error) {
    return writeReports(dir, buildReportSnapshot(), files, error);
}

void AnalysisHub::clearSessionData() {
    if (liveRunning_.load()) stopLive();
    cancelFileAnalysis();
    resetSession();
    alerts_.clear();
    {
        std::lock_guard<std::mutex> lk(fileMu_);
        fileState_ = FileAnalysisState{};
    }
    NSX_INFO("Session data cleared");
}

}  // namespace nsx
