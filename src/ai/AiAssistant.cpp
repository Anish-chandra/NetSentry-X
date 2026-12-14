#include "ai/AiAssistant.h"

#include "core/Log.h"
#include "core/Secrets.h"

#include <windows.h>
#include <winhttp.h>

#include <nlohmann/json.hpp>
#include <sstream>

namespace nsx {
namespace {

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n);
    return out;
}

// Minimal WinHTTP POST. Returns the response body.
bool httpPostJson(const std::string& url, const std::wstring& extraHeaders, const std::string& body, int timeoutSec,
                  std::string& response, std::string& error) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {0};
    wchar_t path[2048] = {0};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2047;
    std::wstring wurl = widen(url);
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) {
        error = "Invalid AI endpoint URL";
        return false;
    }
    bool secure = uc.nScheme == INTERNET_SCHEME_HTTPS;
    HINTERNET session = WinHttpOpen(L"NetSentryX/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        error = "WinHttpOpen failed";
        return false;
    }
    int timeoutMs = timeoutSec * 1000;
    WinHttpSetTimeouts(session, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
    HINTERNET conn = WinHttpConnect(session, host, uc.nPort, 0);
    if (!conn) {
        error = "Cannot connect to AI endpoint";
        WinHttpCloseHandle(session);
        return false;
    }
    DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET req = WinHttpOpenRequest(conn, L"POST", path, nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!req) {
        error = "Cannot create HTTP request";
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return false;
    }
    std::wstring headers = L"Content-Type: application/json\r\nConnection: close\r\n";
    headers += extraHeaders;
    BOOL ok = WinHttpSendRequest(req, headers.c_str(), static_cast<DWORD>(-1L),
                                 const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                                 static_cast<DWORD>(body.size()), 0);
    if (!ok) {
        error = "Cannot send request to AI endpoint (error " + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return false;
    }
    if (!WinHttpReceiveResponse(req, nullptr)) {
        error = "No response from AI endpoint";
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return false;
    }
    DWORD status = 0;
    DWORD len = sizeof(status);
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &status, &len, WINHTTP_NO_HEADER_INDEX);
    response.clear();
    char buffer[8192];
    DWORD read = 0;
    while (WinHttpReadData(req, buffer, sizeof(buffer), &read) && read > 0) {
        response.append(buffer, read);
        if (response.size() > 1u << 20) break;  // 1 MiB cap
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    if (status < 200 || status >= 300) {
        error = "AI endpoint returned HTTP " + std::to_string(status);
        return false;
    }
    return true;
}

std::string severityAdvice(Severity s) {
    switch (s) {
        case Severity::Critical: return "Treat as an active incident. Isolate the host if the evidence confirms it.";
        case Severity::High: return "Investigate soon and check whether the traffic is expected for this host.";
        case Severity::Medium: return "Review when convenient. Confirm the application and its configuration.";
        case Severity::Low: default: return "Low priority. Record the finding and continue monitoring.";
    }
}

}  // namespace

AiAssistant::~AiAssistant() {
    cancel();
    if (worker_.joinable()) worker_.join();
}

void AiAssistant::configure(const AiSettings& settings) {
    std::lock_guard<std::mutex> lk(mu_);
    settings_ = settings;
    if (!settings.apiKeyProtected.empty()) {
        apiKey_ = secrets::unprotect(settings.apiKeyProtected);
    } else {
        apiKey_.clear();
    }
}

bool AiAssistant::remoteConfigured() const {
    std::lock_guard<std::mutex> lk(mu_);
    return settings_.enabled && !apiKey_.empty() && !settings_.endpoint.empty() && !settings_.model.empty();
}

std::string AiAssistant::modelName() const {
    std::lock_guard<std::mutex> lk(mu_);
    return settings_.model;
}

std::string AiAssistant::localExplain(const Alert& a) const {
    std::ostringstream os;
    os << "What happened: " << a.title << "\n\n";
    os << "Why it was flagged: " << (a.detail.empty() ? "The detection rule matched observed traffic." : a.detail)
       << "\n\n";
    os << "Observed evidence: " << (a.evidence.empty() ? "-" : a.evidence) << "\n";
    if (!a.srcIp.empty()) os << "Source: " << a.srcIp << "\n";
    if (!a.dstIp.empty()) os << "Destination: " << a.dstIp << "\n";
    os << "Rule: " << a.ruleId << " | Severity: " << severityName(a.severity) << "\n\n";
    os << "Recommended next step: " << severityAdvice(a.severity) << "\n\n";
    if (a.ruleId == "ARP_SPOOF") {
        os << "Checks: compare the MAC vendor with the device you expect, inspect the switch MAC table, and look for "
              "duplicate IP addresses.\n";
    } else if (a.ruleId == "PORT_SCAN") {
        os << "Checks: confirm whether the source is an authorised scanner, then review what the destination exposes.\n";
    } else if (a.ruleId == "DNS_TUNNEL") {
        os << "Checks: inspect the queried domain, its parent zone, and whether the host normally resolves such names.\n";
    } else if (a.ruleId == "WEAK_TLS") {
        os << "Checks: disable TLS 1.0/1.1 on the client and server, then confirm the change with a new capture.\n";
    } else if (a.ruleId == "CLEARTEXT_CREDENTIALS") {
        os << "Checks: replace the plain-text protocol with an encrypted equivalent and rotate the exposed password.\n";
    }
    os << "\nThis explanation comes from local rules. No data left this computer.";
    return os.str();
}

std::string AiAssistant::localExplain(const BehaviorAnomaly& b) const {
    std::ostringstream os;
    os << "Behaviour anomaly on " << b.host << "\n\n";
    os << "Observation: " << b.detail << "\n";
    os << "Category: " << b.kind << " | Score: " << b.score << "\n\n";
    if (b.kind == "beaconing") {
        os << "Why it matters: regular connections at a fixed interval are typical of command-and-control check-ins.\n"
              "Checks: identify the process that owns the connection, verify the destination reputation, and compare "
              "the interval with known update agents.\n";
    } else if (b.kind == "traffic_spike") {
        os << "Why it matters: a sudden volume change can be a backup, an update, or data staging for exfiltration.\n"
              "Checks: confirm scheduled jobs, then compare the destination with the host's usual peers.\n";
    } else {
        os << "Why it matters: first contact with a new peer can be normal or can be lateral movement.\n"
              "Checks: confirm the host's role and whether the new peer is an approved service.\n";
    }
    os << "\nThis explanation comes from local rules. No data left this computer.";
    return os.str();
}

void AiAssistant::cancel() {
    cancelRequested_.store(true);
}

AiResult AiAssistant::lastResult() const {
    std::lock_guard<std::mutex> lk(mu_);
    return last_;
}

void AiAssistant::explainAsync(const Alert& alert) {
    if (!remoteConfigured()) {
        std::lock_guard<std::mutex> lk(mu_);
        last_ = AiResult{true, localExplain(alert), {}, "local", Clock::now()};
        return;
    }
    nlohmann::json ctx = {
        {"rule", alert.ruleId},
        {"title", alert.title},
        {"severity", severityName(alert.severity)},
        {"detail", alert.detail},
        {"evidence", alert.evidence},
        {"source_ip", alert.srcIp},
        {"destination_ip", alert.dstIp},
        {"time", formatTimeLocal(alert.ts)},
    };
    if (worker_.joinable()) worker_.join();
    cancelRequested_.store(false);
    worker_ = std::thread(&AiAssistant::runRemote, this, "alert: " + alert.title, ctx.dump(2));
}

void AiAssistant::explainAnomalyAsync(const BehaviorAnomaly& anomaly) {
    if (!remoteConfigured()) {
        std::lock_guard<std::mutex> lk(mu_);
        last_ = AiResult{true, localExplain(anomaly), {}, "local", Clock::now()};
        return;
    }
    nlohmann::json ctx = {
        {"category", anomaly.kind},
        {"host", anomaly.host},
        {"detail", anomaly.detail},
        {"score", anomaly.score},
        {"time", formatTimeLocal(anomaly.ts)},
    };
    if (worker_.joinable()) worker_.join();
    cancelRequested_.store(false);
    worker_ = std::thread(&AiAssistant::runRemote, this, "behaviour anomaly on " + anomaly.host, ctx.dump(2));
}

void AiAssistant::runRemote(std::string subject, std::string context) {
    busy_.store(true);
    std::string error;
    std::string userContent =
        "Explained finding (subject): " + subject + "\nObserved fields (JSON):\n" + context +
        "\nExplain what this means and what to check next. Use only the fields above. Do not invent traffic, hosts "
        "or packet contents. Keep it under 220 words.";
    AiResult r = postOpenAi(userContent, error);
    if (cancelRequested_.load()) {
        busy_.store(false);
        return;
    }
    // Store failures too, so the window can show the error instead of a stale
    // successful answer.
    {
        std::lock_guard<std::mutex> lk(mu_);
        last_ = std::move(r);
    }
    busy_.store(false);
}

AiResult AiAssistant::postOpenAi(const std::string& userContent, std::string& error) {
    AiSettings cfg;
    std::string key;
    {
        std::lock_guard<std::mutex> lk(mu_);
        cfg = settings_;
        key = apiKey_;
    }
    if (key.empty()) {
        error = "No API key configured";
        AiResult r;
        r.error = error;
        r.source = "remote";
        r.ts = Clock::now();
        std::lock_guard<std::mutex> lk(mu_);
        last_ = r;
        return r;
    }
    nlohmann::json body = {
        {"model", cfg.model},
        {"temperature", 0.2},
        {"max_tokens", 450},
        {"messages",
         nlohmann::json::array({
             {{"role", "system"},
              {"content",
               "You are a network security analyst inside a desktop packet analysis tool. Explain findings using "
               "only the supplied fields. Never claim to see packet payloads. Give concrete checks, then a short "
               "priority recommendation."}},
             {{"role", "user"}, {"content", userContent}},
         })},
    };
    std::string payload = body.dump();
    std::string response;
    std::wstring header = L"Authorization: Bearer " + widen(key) + L"\r\n";
    NSX_INFO("AI request to {} (model {})", cfg.endpoint, cfg.model);
    bool ok = httpPostJson(cfg.endpoint, header, payload, cfg.timeoutSec, response, error);
    AiResult r;
    r.ts = Clock::now();
    r.source = "remote:" + cfg.model;
    if (!ok) {
        r.error = error;
        NSX_WARN("AI request failed: {}", error);
        return r;
    }
    r.error.clear();
    r.ok = false;
    try {
        auto j = nlohmann::json::parse(response);
        if (j.contains("choices") && j["choices"].is_array() && !j["choices"].empty()) {
            const auto& msg = j["choices"][0]["message"];
            r.text = msg.value("content", "");
            r.ok = !r.text.empty();
            if (!r.ok) r.error = "Empty response from model";
        } else if (j.contains("error")) {
            r.error = j["error"].value("message", "AI endpoint error");
        } else {
            r.error = "Unexpected AI response format";
        }
    } catch (const std::exception& e) {
        r.error = std::string("Cannot parse AI response: ") + e.what();
    }
    return r;
}

}  // namespace nsx
