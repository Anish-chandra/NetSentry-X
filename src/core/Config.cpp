#include "core/Config.h"

#include "core/Log.h"
#include <winsock2.h>
#include <windows.h>
#include <shlobj.h>

#include <fstream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace nsx {
namespace {

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n);
    return out;
}

}  // namespace

std::filesystem::path Config::defaultDataDir() {
    // QA and portable runs can keep their database and settings separate.
    // The buffer lives on the heap: a 32 KB stack frame is needless here.
    constexpr DWORD kMaxPath = 32768;
    std::wstring overrideDir(kMaxPath, L'\0');
    const DWORD overrideLen = GetEnvironmentVariableW(L"NSX_DATA_DIR", overrideDir.data(), kMaxPath);
    if (overrideLen > 0 && overrideLen < kMaxPath) {
        overrideDir.resize(overrideLen);
        return std::filesystem::path(overrideDir);
    }

    PWSTR known = nullptr;
    std::filesystem::path base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &known))) {
        base = std::filesystem::path(known);
        CoTaskMemFree(known);
    } else {
        base = std::filesystem::temp_directory_path();
    }
    return base / "NetSentryX";
}

std::filesystem::path Config::defaultPath() {
    return defaultDataDir() / "config.json";
}

Config::Config(std::filesystem::path file) : path_(std::move(file)) {
    settings_.dataDir = defaultDataDir().string();
    settings_.dbPath = (defaultDataDir() / "netsentry.db").string();
}

void Config::normalize() {
    auto& c = settings_.capture;
    if (c.snaplen < 64) c.snaplen = 64;
    if (c.snaplen > 262144) c.snaplen = 262144;
    if (c.readTimeoutMs < 10) c.readTimeoutMs = 10;
    if (c.readTimeoutMs > 5000) c.readTimeoutMs = 5000;
    if (c.parseWorkers < 1) c.parseWorkers = 1;
    if (c.parseWorkers > 8) c.parseWorkers = 8;
    if (c.queueCapacity < 256) c.queueCapacity = 256;
    if (c.queueCapacity > 262144) c.queueCapacity = 262144;
    if (c.bpfFilter.empty()) c.bpfFilter = "ip or ip6 or arp";

    auto& d = settings_.detection;
    if (d.portScanThreshold < 3) d.portScanThreshold = 3;
    if (d.portScanThreshold > 5000) d.portScanThreshold = 5000;
    if (d.portScanWindowSec < 1) d.portScanWindowSec = 1;
    if (d.portScanWindowSec > 600) d.portScanWindowSec = 600;
    if (d.anomalySigma < 1.5) d.anomalySigma = 1.5;
    if (d.anomalySigma > 12.0) d.anomalySigma = 12.0;
    if (d.anomalyMinBytes < 1024) d.anomalyMinBytes = 1024;
    if (d.anomalyMinBytes > 100 * 1024 * 1024) d.anomalyMinBytes = 100 * 1024 * 1024;
    if (d.baselineWarmupSamples < 3) d.baselineWarmupSamples = 3;
    if (d.baselineWarmupSamples > 600) d.baselineWarmupSamples = 600;
    if (d.newDestinationAfterPackets < 1) d.newDestinationAfterPackets = 1;
    if (d.newDestinationAfterPackets > 100000) d.newDestinationAfterPackets = 100000;
    if (d.beaconMinSamples < 4) d.beaconMinSamples = 4;
    if (d.beaconMinSamples > 64) d.beaconMinSamples = 64;
    if (d.beaconMaxJitterPercent < 1.0) d.beaconMaxJitterPercent = 1.0;
    if (d.beaconMaxJitterPercent > 100.0) d.beaconMaxJitterPercent = 100.0;
    if (d.anomalyCooldownSec < 0) d.anomalyCooldownSec = 0;
    if (d.anomalyCooldownSec > 3600) d.anomalyCooldownSec = 3600;

    if (settings_.ui.maxStoredPackets < 100) settings_.ui.maxStoredPackets = 100;
    if (settings_.ui.maxStoredPackets > 50000) settings_.ui.maxStoredPackets = 50000;
    if (settings_.ui.graphWindowSec < 10.f) settings_.ui.graphWindowSec = 10.f;
    if (settings_.ui.graphWindowSec > 3600.f) settings_.ui.graphWindowSec = 3600.f;
    if (settings_.ui.uiScale < 0.75f) settings_.ui.uiScale = 0.75f;
    if (settings_.ui.uiScale > 2.5f) settings_.ui.uiScale = 2.5f;

    if (settings_.dataDir.empty()) settings_.dataDir = defaultDataDir().string();
    if (settings_.dbPath.empty()) settings_.dbPath = (std::filesystem::path(settings_.dataDir) / "netsentry.db").string();
    if (settings_.retentionDays < 1) settings_.retentionDays = 1;
    if (settings_.retentionDays > 3650) settings_.retentionDays = 3650;

    if (settings_.ai.timeoutSec < 5) settings_.ai.timeoutSec = 5;
    if (settings_.ai.timeoutSec > 120) settings_.ai.timeoutSec = 120;
}

bool Config::load() {
    std::error_code ec;
    if (!std::filesystem::exists(path_, ec)) {
        normalize();
        return false;
    }
    std::ifstream in(path_);
    if (!in) {
        NSX_WARN("Cannot open config file: {}", path_.string());
        normalize();
        return false;
    }
    json j;
    try {
        in >> j;
    } catch (const std::exception& e) {
        NSX_ERROR("Config file is not valid JSON ({}). Using defaults.", e.what());
        normalize();
        return false;
    }
    try {
        auto& s = settings_;
        if (j.contains("dataDir")) s.dataDir = j.value("dataDir", s.dataDir);
        if (j.contains("dbPath")) s.dbPath = j.value("dbPath", s.dbPath);
        s.retentionDays = j.value("retentionDays", s.retentionDays);

        if (j.contains("capture")) {
            const auto& c = j["capture"];
            s.capture.interfaceDevice = c.value("interfaceDevice", s.capture.interfaceDevice);
            s.capture.bpfFilter = c.value("bpfFilter", s.capture.bpfFilter);
            s.capture.snaplen = c.value("snaplen", s.capture.snaplen);
            s.capture.promiscuous = c.value("promiscuous", s.capture.promiscuous);
            s.capture.readTimeoutMs = c.value("readTimeoutMs", s.capture.readTimeoutMs);
            s.capture.parseWorkers = c.value("parseWorkers", s.capture.parseWorkers);
            s.capture.queueCapacity = c.value("queueCapacity", s.capture.queueCapacity);
        }
        if (j.contains("detection")) {
            const auto& d = j["detection"];
            auto& o = s.detection;
            o.portScan = d.value("portScan", o.portScan);
            o.synFlood = d.value("synFlood", o.synFlood);
            o.icmpFlood = d.value("icmpFlood", o.icmpFlood);
            o.arpSpoof = d.value("arpSpoof", o.arpSpoof);
            o.dnsTunnel = d.value("dnsTunnel", o.dnsTunnel);
            o.cleartextCredentials = d.value("cleartextCredentials", o.cleartextCredentials);
            o.weakTls = d.value("weakTls", o.weakTls);
            o.dhcpAnomaly = d.value("dhcpAnomaly", o.dhcpAnomaly);
            o.riskyPorts = d.value("riskyPorts", o.riskyPorts);
            o.dgaDomains = d.value("dgaDomains", o.dgaDomains);
            o.blacklist = d.value("blacklist", o.blacklist);
            o.portScanThreshold = d.value("portScanThreshold", o.portScanThreshold);
            o.portScanWindowSec = d.value("portScanWindowSec", o.portScanWindowSec);
            o.anomalySigma = d.value("anomalySigma", o.anomalySigma);
            o.anomalyMinBytes = d.value("anomalyMinBytes", o.anomalyMinBytes);
            o.baselineWarmupSamples = d.value("baselineWarmupSamples", o.baselineWarmupSamples);
            o.newDestinationAfterPackets =
                d.value("newDestinationAfterPackets", o.newDestinationAfterPackets);
            o.beaconMinSamples = d.value("beaconMinSamples", o.beaconMinSamples);
            o.beaconMaxJitterPercent = d.value("beaconMaxJitterPercent", o.beaconMaxJitterPercent);
            o.anomalyCooldownSec = d.value("anomalyCooldownSec", o.anomalyCooldownSec);
            if (d.contains("blocklistCidrs") && d["blocklistCidrs"].is_array())
                o.blocklistCidrs = d["blocklistCidrs"].get<std::vector<std::string>>();
            if (d.contains("riskyPortsList") && d["riskyPortsList"].is_array())
                o.riskyPortsList = d["riskyPortsList"].get<std::vector<std::string>>();
        }
        if (j.contains("ai")) {
            const auto& a = j["ai"];
            s.ai.enabled = a.value("enabled", s.ai.enabled);
            s.ai.provider = a.value("provider", s.ai.provider);
            s.ai.endpoint = a.value("endpoint", s.ai.endpoint);
            s.ai.model = a.value("model", s.ai.model);
            s.ai.apiKeyProtected = a.value("apiKeyProtected", s.ai.apiKeyProtected);
            s.ai.timeoutSec = a.value("timeoutSec", s.ai.timeoutSec);
        }
        if (j.contains("ui")) {
            const auto& u = j["ui"];
            s.ui.darkTheme = u.value("darkTheme", s.ui.darkTheme);
            s.ui.uiScale = u.value("uiScale", s.ui.uiScale);
            s.ui.showAllPackets = u.value("showAllPackets", s.ui.showAllPackets);
            s.ui.maxStoredPackets = u.value("maxStoredPackets", s.ui.maxStoredPackets);
            s.ui.graphWindowSec = u.value("graphWindowSec", s.ui.graphWindowSec);
        }
    } catch (const std::exception& e) {
        NSX_ERROR("Config field error: {}. Kept loaded values.", e.what());
        normalize();
        return false;
    }
    normalize();
    return true;
}

bool Config::save() const {
    json j;
    const auto& s = settings_;
    j["dataDir"] = s.dataDir;
    j["dbPath"] = s.dbPath;
    j["retentionDays"] = s.retentionDays;

    j["capture"] = {
        {"interfaceDevice", s.capture.interfaceDevice},
        {"bpfFilter", s.capture.bpfFilter},
        {"snaplen", s.capture.snaplen},
        {"promiscuous", s.capture.promiscuous},
        {"readTimeoutMs", s.capture.readTimeoutMs},
        {"parseWorkers", s.capture.parseWorkers},
        {"queueCapacity", s.capture.queueCapacity},
    };
    j["detection"] = {
        {"portScan", s.detection.portScan},
        {"synFlood", s.detection.synFlood},
        {"icmpFlood", s.detection.icmpFlood},
        {"arpSpoof", s.detection.arpSpoof},
        {"dnsTunnel", s.detection.dnsTunnel},
        {"cleartextCredentials", s.detection.cleartextCredentials},
        {"weakTls", s.detection.weakTls},
        {"dhcpAnomaly", s.detection.dhcpAnomaly},
        {"riskyPorts", s.detection.riskyPorts},
        {"dgaDomains", s.detection.dgaDomains},
        {"blacklist", s.detection.blacklist},
        {"portScanThreshold", s.detection.portScanThreshold},
        {"portScanWindowSec", s.detection.portScanWindowSec},
        {"anomalySigma", s.detection.anomalySigma},
        {"anomalyMinBytes", s.detection.anomalyMinBytes},
        {"baselineWarmupSamples", s.detection.baselineWarmupSamples},
        {"newDestinationAfterPackets", s.detection.newDestinationAfterPackets},
        {"beaconMinSamples", s.detection.beaconMinSamples},
        {"beaconMaxJitterPercent", s.detection.beaconMaxJitterPercent},
        {"anomalyCooldownSec", s.detection.anomalyCooldownSec},
        {"blocklistCidrs", s.detection.blocklistCidrs},
        {"riskyPortsList", s.detection.riskyPortsList},
    };
    j["ai"] = {
        {"enabled", s.ai.enabled},
        {"provider", s.ai.provider},
        {"endpoint", s.ai.endpoint},
        {"model", s.ai.model},
        {"apiKeyProtected", s.ai.apiKeyProtected},
        {"timeoutSec", s.ai.timeoutSec},
    };
    j["ui"] = {
        {"darkTheme", s.ui.darkTheme},
        {"uiScale", s.ui.uiScale},
        {"showAllPackets", s.ui.showAllPackets},
        {"maxStoredPackets", s.ui.maxStoredPackets},
        {"graphWindowSec", s.ui.graphWindowSec},
    };

    std::error_code ec;
    std::filesystem::create_directories(path_.parent_path(), ec);
    // Write a temporary file and replace the old one. A crash or a full disk
    // then leaves the previous settings intact instead of a half-written file.
    std::filesystem::path tmp = path_;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            NSX_ERROR("Cannot write config: {}", tmp.string());
            return false;
        }
        out << j.dump(2);
        out.flush();
        if (!out.good()) {
            out.close();
            std::filesystem::remove(tmp, ec);
            NSX_ERROR("Cannot write config: {}", tmp.string());
            return false;
        }
    }
    if (!MoveFileExW(tmp.wstring().c_str(), path_.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        std::filesystem::remove(tmp, ec);
        NSX_ERROR("Cannot replace config: {}", path_.string());
        return false;
    }
    return true;
}

}  // namespace nsx
