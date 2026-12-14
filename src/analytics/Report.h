#pragma once
// Security analytics report generation (HTML, JSON, CSV).
#include "behavior/BehaviorEngine.h"
#include "core/Types.h"
#include "detect/Alert.h"
#include "intel/ConnectionTracker.h"
#include "intel/DeviceTable.h"

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace nsx {

struct ReportSnapshot {
    TimePoint generated{};
    std::string mode{"live"};
    std::string sourceLabel;
    uint64_t packets{0};
    uint64_t bytes{0};
    size_t deviceCount{0};
    size_t flowCount{0};
    size_t alertCount{0};
    std::map<std::string, uint64_t> appProtocols;
    std::map<std::string, uint64_t> l4Protocols;
    std::vector<std::pair<std::string, uint64_t>> topSources;
    std::vector<std::pair<std::string, uint64_t>> topDestinations;
    std::vector<Alert> alerts;
    std::vector<Device> devices;
    std::vector<Flow> topFlows;
    std::vector<BehaviorAnomaly> anomalies;
};

std::string reportHtml(const ReportSnapshot& s);
std::string reportJson(const ReportSnapshot& s);
std::string reportCsv(const ReportSnapshot& s);

// Writes <timestamp>-report.html/.json/.csv into dir. Returns the created paths.
bool writeReports(const std::string& dir, const ReportSnapshot& s, std::vector<std::string>& files,
                  std::string& error);

}  // namespace nsx
