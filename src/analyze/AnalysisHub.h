#pragma once
// Central pipeline: capture/PCAP -> bounded queue -> parse workers -> analysis
// stores + SQLite. The UI only reads thread-safe snapshots from here.
#include "ai/AiAssistant.h"
#include "analytics/Report.h"
#include "behavior/BehaviorEngine.h"
#include "core/Config.h"
#include "core/Threads.h"
#include "core/Types.h"
#include "db/Database.h"
#include "db/DatabaseWriter.h"
#include "detect/Alert.h"
#include "detect/RuleEngine.h"
#include "intel/ConnectionTracker.h"
#include "intel/DeviceTable.h"
#include "net/CaptureEngine.h"
#include "net/PcapFile.h"

#include <atomic>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace nsx {

struct PacketFilter {
    std::string text;
    std::string ip;
    int ipProto{-1};
    int appProto{-1};
    bool onlyMalformed{false};
};

struct RateBucket {
    int64_t second{0};
    uint64_t bytes{0};
    uint64_t packets{0};
};

struct ProtocolStat {
    std::string name;
    uint64_t packets{0};
    uint64_t bytes{0};
};

struct LiveStatus {
    bool capturing{false};
    bool analyzingFile{false};
    std::string source;
    std::string error;
    uint64_t packets{0};
    uint64_t bytes{0};
    uint64_t malformed{0};
    uint64_t queueDrops{0};
    size_t queueDepth{0};
    size_t queueCapacity{0};
    double packetsPerSec{0.0};
    double bytesPerSec{0.0};
    uint64_t alertCount{0};
    size_t deviceCount{0};
    size_t flowCount{0};
    TimePoint startedAt{};
    std::string recordingPath;
};

struct FileAnalysisState {
    bool running{false};
    bool done{false};
    bool cancelled{false};
    float progress{0.0f};
    std::string path;
    std::string error;
    uint64_t packets{0};
    uint64_t bytes{0};
    size_t alerts{0};
    TimePoint firstPacket{};
    TimePoint lastPacket{};
};

class AnalysisHub {
public:
    AnalysisHub(Database* db, Settings settings);
    ~AnalysisHub();

    AnalysisHub(const AnalysisHub&) = delete;
    AnalysisHub& operator=(const AnalysisHub&) = delete;

    void applySettings(const Settings& s);
    Settings settings() const;

    // Live capture -----------------------------------------------------
    bool startLive(const CaptureSettings& cfg, std::string& error);
    void stopLive();
    bool liveRunning() const { return liveRunning_.load(); }

    // Offline investigation -------------------------------------------
    bool startFileAnalysis(const std::string& path, std::string& error);
    void cancelFileAnalysis();
    bool fileAnalysisRunning() const { return fileRunning_.load(); }

    void setRecording(bool enabled, const std::string& dir);

    // Pipeline consumer (called by parse workers) ----------------------
    void consume(ParsedPacket pkt);
    void tick(const TimePoint& now);

    // UI snapshots -----------------------------------------------------
    LiveStatus status() const;
    FileAnalysisState fileState() const;
    std::vector<ParsedPacket> recentPackets(size_t max, const PacketFilter& filter) const;
    std::vector<Device> devices(size_t max = 1000) const;
    std::vector<Flow> flows(size_t max = 1000) const;
    std::vector<Alert> alerts(size_t max = 1000, int minSeverity = 0) const;
    std::vector<BehaviorAnomaly> anomalies(size_t max = 200) const;
    std::vector<HostBehavior> hosts(size_t max = 200) const;
    BehaviorSummary behaviourHistory() const { return behavior_.previousSession(); }
    BehaviorSummary behaviourCurrent() const { return behavior_.currentSummary(); }
    std::vector<RateBucket> rateHistory(size_t seconds) const;
    std::vector<ProtocolStat> protocolStats() const;
    std::vector<std::pair<std::string, uint64_t>> topTalkers(bool sources, size_t max = 10) const;
    bool acknowledgeAlert(uint64_t id);
    uint64_t alertCount() const;
    size_t deviceCount() const;
    size_t flowCount() const;

    // Exports ----------------------------------------------------------
    bool exportPackets(const std::string& path, const PacketFilter& filter, std::string& error);
    bool writeReport(const std::string& dir, std::vector<std::string>& files, std::string& error);
    ReportSnapshot buildReportSnapshot() const;

    void clearSessionData();
    void clearAlerts() {
        alerts_.clear();
        std::lock_guard<std::mutex> lk(mu_);
        alertTotal_ = 0;
    }
    AiAssistant& ai() { return ai_; }
    const AiAssistant& ai() const { return ai_; }

private:
    void parseLoop();
    void fileParseLoop(std::string path);
    void resetSession();
    void emitAlert(const AlertDraft& draft, const TimePoint& ts);
    void persistDevices(bool force);
    void persistFlows();
    void collectBehaviorAlerts();
    void closeSession();
    void updateRates(const TimePoint& now);

    Database* db_{nullptr};
    DatabaseWriter dbWriter_;
    mutable std::mutex settingsMu_;
    Settings settings_;

    // Components
    DeviceTable devices_;
    ConnectionTracker connections_;
    AlertStore alerts_;
    RuleEngine rules_;
    BehaviorEngine behavior_;
    AiAssistant ai_;

    // Live capture
    std::unique_ptr<BoundedQueue<RawPacket>> queue_;
    CaptureEngine capture_;
    std::vector<std::thread> workers_;
    std::atomic<bool> liveRunning_{false};
    std::atomic<bool> stopWorkers_{false};
    std::string captureError_;

    // File analysis
    std::thread fileThread_;
    std::atomic<bool> fileRunning_{false};
    std::atomic<bool> fileCancel_{false};
    mutable std::mutex fileMu_;
    FileAnalysisState fileState_;

    // Session state
    mutable std::mutex mu_;  // protects counters, packet ring, rate history, maps
    std::deque<ParsedPacket> packets_;
    uint64_t storedBytes_{0};
    std::deque<RateBucket> rates_;
    std::map<std::string, uint64_t> appProtoCounts_;
    std::map<std::string, uint64_t> l4Counts_;
    std::map<std::string, uint64_t> sourceCounts_;
    std::map<std::string, uint64_t> destCounts_;
    uint64_t totalPackets_{0};
    uint64_t totalBytes_{0};
    uint64_t malformed_{0};
    uint64_t alertTotal_{0};
    // AlertStore keeps its own lock; this counter exists for the UI.
    TimePoint startedAt_{};
    TimePoint lastPersist_{};
    std::atomic<int64_t> sessionId_{0};

    // Recording
    mutable std::mutex recordMu_;
    PcapWriter recorder_;
    std::atomic<bool> recording_{false};
    std::string recordDir_;
    std::string recordPath_;
};

}  // namespace nsx
