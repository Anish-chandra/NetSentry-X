#pragma once
// Optional explainable-AI assistant. The local explanation engine always works
// and sends no data anywhere. The remote path is opt-in and only sends the
// alert metadata that is already visible in the UI (never packet payloads).
#include "core/Config.h"
#include "detect/Alert.h"
#include "behavior/BehaviorEngine.h"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

namespace nsx {

struct AiResult {
    bool ok{false};
    std::string text;
    std::string error;
    std::string source;  // "local" or "remote:<model>"
    TimePoint ts{};
};

class AiAssistant {
public:
    AiAssistant() = default;
    ~AiAssistant();
    AiAssistant(const AiAssistant&) = delete;
    AiAssistant& operator=(const AiAssistant&) = delete;

    // Decrypts the API key from the configuration (DPAPI).
    void configure(const AiSettings& settings);
    bool remoteConfigured() const;
    std::string modelName() const;

    // Deterministic, offline explanation of an alert.
    std::string localExplain(const Alert& alert) const;
    std::string localExplain(const BehaviorAnomaly& anomaly) const;

    // Sends alert metadata to the configured OpenAI-compatible endpoint.
    void explainAsync(const Alert& alert);
    void explainAnomalyAsync(const BehaviorAnomaly& anomaly);
    void cancel();

    bool busy() const { return busy_.load(); }
    AiResult lastResult() const;

private:
    void runRemote(std::string subject, std::string context);
    AiResult postOpenAi(const std::string& userContent, std::string& error);

    mutable std::mutex mu_;
    AiSettings settings_;
    std::string apiKey_;  // plain text only in memory
    std::thread worker_;
    std::atomic<bool> busy_{false};
    std::atomic<bool> cancelRequested_{false};
    AiResult last_;
};

}  // namespace nsx
