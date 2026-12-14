#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace nsx {

struct CaptureSettings {
    std::string interfaceDevice;   // Npcap device name, e.g. \Device\NPF_{...}
    std::string bpfFilter = "ip or ip6 or arp";
    int snaplen = 65535;
    bool promiscuous = true;
    int readTimeoutMs = 100;
    int parseWorkers = 2;
    int queueCapacity = 16384;
};

struct DetectionSettings {
    bool portScan = true;
    bool synFlood = true;
    bool icmpFlood = true;
    bool arpSpoof = true;
    bool dnsTunnel = true;
    bool cleartextCredentials = true;
    bool weakTls = true;
    bool dhcpAnomaly = true;
    bool riskyPorts = true;
    bool dgaDomains = true;
    bool blacklist = true;
    int portScanThreshold = 20;   // distinct ports in window
    int portScanWindowSec = 10;

    // Behaviour analytics thresholds. All are user visible in Settings.
    double anomalySigma = 4.0;              // standard deviations above baseline
    int anomalyMinBytes = 65536;            // ignore small per-second volumes
    int baselineWarmupSamples = 10;         // seconds of baseline before scoring
    int newDestinationAfterPackets = 200;   // host packets before first-contact alerts
    int beaconMinSamples = 6;               // connection starts needed for beaconing
    double beaconMaxJitterPercent = 15.0;   // allowed variation between beacons
    int anomalyCooldownSec = 60;            // one alert per host and category
    std::vector<std::string> blocklistCidrs;
    std::vector<std::string> riskyPortsList{"23", "21", "69", "513", "514", "1433", "3306", "5900"};
};

struct AiSettings {
    bool enabled = false;
    std::string provider = "openai";   // openai-compatible endpoint
    std::string endpoint = "https://api.openai.com/v1/chat/completions";
    std::string model = "gpt-4o-mini";
    std::string apiKeyProtected;       // DPAPI blob, never plain text on disk
    int timeoutSec = 20;
};

struct UiSettings {
    bool darkTheme = true;
    float uiScale = 1.0f;
    bool showAllPackets = true;
    int maxStoredPackets = 4000;
    float graphWindowSec = 120.0f;
};

struct Settings {
    CaptureSettings capture;
    DetectionSettings detection;
    AiSettings ai;
    UiSettings ui;
    std::string dataDir;   // %LOCALAPPDATA%\NetSentryX
    std::string dbPath;
    int retentionDays = 30;
};

// Loads and saves settings as JSON. Sensitive values stay DPAPI-protected.
class Config {
public:
    explicit Config(std::filesystem::path file);

    static std::filesystem::path defaultPath();
    static std::filesystem::path defaultDataDir();

    bool load();
    bool save() const;

    Settings& settings() { return settings_; }
    const Settings& settings() const { return settings_; }
    const std::filesystem::path& path() const { return path_; }

    // Validates ranges and fills defaults for empty paths.
    void normalize();

private:
    std::filesystem::path path_;
    Settings settings_;
};

}  // namespace nsx
