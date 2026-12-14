#include "ui/App.h"

#include "analytics/Report.h"
#include "core/Secrets.h"
#include "net/PcapApi.h"
#include "ui/Dialogs.h"
#include "ui/Theme.h"

#include <imgui.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <cfloat>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace nsx::ui {
namespace {

const char* pageTitle(Page p) {
    switch (p) {
        case Page::Dashboard: return "Dashboard";
        case Page::Capture: return "Capture";
        case Page::Packets: return "Packet Inspector";
        case Page::Devices: return "Device Explorer";
        case Page::Connections: return "Connections";
        case Page::Topology: return "Network Topology";
        case Page::Alerts: return "Threat Alerts";
        case Page::Behavior: return "Behaviour Intelligence";
        case Page::Forensics: return "Forensics & PCAP";
        case Page::Analytics: return "Analytics & Reports";
        case Page::Settings: return "Settings";
        case Page::Logs: return "Logs";
        default: return "";
    }
}

const char* pageSubtitle(Page p) {
    switch (p) {
        case Page::Dashboard: return "Real-time network health, traffic volume and plain-English threat status.";
        case Page::Capture: return "Choose an adapter, set a capture filter and start live monitoring.";
        case Page::Packets: return "Inspect protocol layers, payload bytes and the meaning of each frame.";
        case Page::Devices: return "Every host learned from observed traffic, with vendor and OS hints.";
        case Page::Connections: return "Bidirectional flows with state, direction and volume.";
        case Page::Topology: return "How the observed devices talk to each other.";
        case Page::Alerts: return "Evidence-backed detections with explanations and next steps.";
        case Page::Behavior: return "Per-host baselines and the activity that departs from them.";
        case Page::Forensics: return "Offline capture analysis: validate, filter, reconstruct and export.";
        case Page::Analytics: return "Reports built from the stored session, device and alert data.";
        case Page::Settings: return "Capture, detection, storage, appearance and AI options.";
        case Page::Logs: return "Application log records and dependency diagnostics.";
        default: return "";
    }
}

const char* protoLabel(int ipProto) {
    switch (ipProto) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        case 58: return "ICMPv6";
        case 0: return "ARP/Other";
        default: return "-";
    }
}

std::string joinLines(const std::vector<std::string>& lines) {
    std::string out;
    for (const auto& l : lines) {
        if (!out.empty()) out += "\n";
        out += l;
    }
    return out;
}

std::vector<std::string> splitLines(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream is(text);
    std::string line;
    while (std::getline(is, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        out.push_back(line.substr(start));
    }
    return out;
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

ImVec4 hexColor(ImU32 c) { return ImGui::ColorConvertU32ToFloat4(c); }

bool pageFromName(std::string name, Page& page) {
    for (auto& ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (name == "dashboard") page = Page::Dashboard;
    else if (name == "capture") page = Page::Capture;
    else if (name == "packets") page = Page::Packets;
    else if (name == "devices") page = Page::Devices;
    else if (name == "connections") page = Page::Connections;
    else if (name == "topology") page = Page::Topology;
    else if (name == "alerts") page = Page::Alerts;
    else if (name == "behaviour" || name == "behavior") page = Page::Behavior;
    else if (name == "forensics") page = Page::Forensics;
    else if (name == "analytics") page = Page::Analytics;
    else if (name == "settings") page = Page::Settings;
    else if (name == "logs") page = Page::Logs;
    else return false;
    return true;
}

std::string toUtf8(const wchar_t* wide) {
    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string text(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, text.data(), len, nullptr, nullptr);
    if (!text.empty() && text.back() == '\0') text.pop_back();
    return text;
}

const char* pageKey(Page p) {
    switch (p) {
        case Page::Dashboard: return "dashboard";
        case Page::Capture: return "capture";
        case Page::Packets: return "packets";
        case Page::Devices: return "devices";
        case Page::Connections: return "connections";
        case Page::Topology: return "topology";
        case Page::Alerts: return "alerts";
        case Page::Behavior: return "behaviour";
        case Page::Forensics: return "forensics";
        case Page::Analytics: return "analytics";
        case Page::Settings: return "settings";
        case Page::Logs: return "logs";
        default: return "";
    }
}

std::string ipsOf(const Device& d) {
    std::string ips;
    size_t shown = 0;
    for (const auto& ip : d.ipAddresses) {
        if (shown == 2) break;
        if (!ips.empty()) ips += ", ";
        ips += ip;
        ++shown;
    }
    if (d.ipAddresses.size() > shown) ips += " +" + std::to_string(d.ipAddresses.size() - shown) + " more";
    return ips.empty() ? "-" : ips;
}

}  // namespace

Application::Application() = default;

Application::~Application() { shutdown(); }

bool Application::initialize(HINSTANCE instance) {
    (void)instance;
    std::error_code ec;
    auto dataDir = Config::defaultDataDir();
    std::filesystem::create_directories(dataDir, ec);
    logging::init(dataDir / "logs");
    NSX_INFO("NetSentry X {} starting", NSX_VERSION);

    if (!config_.load()) NSX_INFO("Configuration file not found or invalid; defaults in use");
    config_.normalize();

    std::string windowError;
    if (!window_.create(L"NetSentry X - Network Security & Intelligence Platform", 1500, 950, windowError)) {
        MessageBoxA(nullptr, windowError.c_str(), "NetSentry X", MB_ICONERROR);
        return false;
    }
    theme::loadFonts(1.0f);
    theme::apply(config_.settings().ui.darkTheme, config_.settings().ui.uiScale);
    appliedDark_ = config_.settings().ui.darkTheme;
    appliedScale_ = config_.settings().ui.uiScale;

    std::string dbError;
    if (!db_.open(config_.settings().dbPath, dbError)) {
        notify("Database unavailable: " + dbError, true);
    }
    hub_ = std::make_unique<AnalysisHub>(&db_, config_.settings());
    hub_->setRecording(recordCapture_, (std::filesystem::path(config_.settings().dataDir) / "captures").string());

    refreshInterfaces();
    std::strncpy(bpfFilter_, config_.settings().capture.bpfFilter.c_str(), sizeof(bpfFilter_) - 1);
    refreshCaches(true);
    notify("Ready. Start a capture or open a PCAP file to begin analysis.");

    // Optional command-line capture and start page:
    //   NetSentryX.exe <file.pcap> [--page=capture]
    Page requestedPage = page_;
    bool haveRequestedPage = false;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            std::string arg = toUtf8(argv[i]);
            if (arg.rfind("--shot=", 0) == 0) {
                shotPath_ = arg.substr(7);
                continue;
            }
            if (arg.rfind("--page=", 0) == 0) {
                Page parsed = page_;
                if (pageFromName(arg.substr(7), parsed)) {
                    requestedPage = parsed;
                    haveRequestedPage = true;
                } else {
                    notify("Unknown page name: " + arg.substr(7), true);
                }
                continue;
            }
            if (arg.rfind("--ui-script=", 0) == 0) {
                std::ifstream in(arg.substr(12));
                std::string line;
                while (std::getline(in, line)) {
                    size_t start = line.find_first_not_of(" \t\r");
                    if (start == std::string::npos || line[start] == '#') continue;
                    line = line.substr(start);
                    size_t sp = line.find(' ');
                    QaStep step;
                    step.kind = line.substr(0, sp);
                    if (sp != std::string::npos) {
                        step.value = line.substr(sp + 1);
                        while (!step.value.empty() && (step.value.back() == '\r' || step.value.back() == ' '))
                            step.value.pop_back();
                    }
                    qaSteps_.push_back(std::move(step));
                }
                if (qaSteps_.empty()) {
                    qaInvalidScript_ = true;
                    notify("QA script is empty or cannot be read: " + arg.substr(12), true);
                }
                continue;
            }
            if (arg.rfind("--ui-result=", 0) == 0) {
                qaResultPath_ = arg.substr(12);
                continue;
            }
            std::error_code argEc;
            if (!std::filesystem::is_regular_file(arg, argEc)) {
                notify("Not a capture file: " + arg, true);
                continue;
            }
            std::string analysisError;
            if (hub_->startFileAnalysis(arg, analysisError)) {
                page_ = Page::Forensics;
                notify("Analysing capture file from the command line: " + arg);
            } else {
                notify("Cannot open the capture file: " + analysisError, true);
            }
        }
        LocalFree(argv);
    }
    if (haveRequestedPage) page_ = requestedPage;
    if (!qaSteps_.empty()) {
        window_.setPreFrameHook([this] { qaInjectInput(); });
        NSX_INFO("QA script loaded: {} steps", qaSteps_.size());
    }
    return true;
}

void Application::shutdown() {
    if (hub_) {
        hub_->stopLive();
        hub_.reset();
    }
    if (db_.isOpen()) db_.close();
    if (window_.hwnd()) window_.destroy();
    config_.save();
    NSX_INFO("NetSentry X stopped");
    logging::shutdown();
}

void Application::notify(const std::string& text, bool error) {
    notifications_.push_back({text, error, Clock::now()});
    if (notifications_.size() > 6) notifications_.erase(notifications_.begin());
    if (error)
        NSX_WARN("{}", text);
    else
        NSX_INFO("{}", text);
}

int Application::run(HINSTANCE instance) {
    if (!initialize(instance)) return 1;
    if (qaInvalidScript_) {
        // A script mode run must never hang because the file was missing.
        if (!qaResultPath_.empty()) {
            nlohmann::json j;
            j["ok"] = false;
            j["error"] = "QA script is empty or cannot be read";
            std::ofstream out(qaResultPath_);
            out << j.dump(2);
        }
        shutdown();
        return 4;
    }
    // A documentation screenshot waits for the startup toasts to expire so the
    // capture shows the page, not a transient message.
    shotAt_ = Clock::now() + std::chrono::seconds(shotPath_.empty() ? 4 : 10);
    while (window_.pump()) {
        if (hub_) hub_->tick(Clock::now());
        if (!qaSteps_.empty()) qaTick();
        window_.beginFrame();
        frame();
        window_.present(true);
        if (!shotPath_.empty()) {
            if (!shotRequested_ && Clock::now() >= shotAt_) {
                window_.requestCapture(shotPath_);
                shotRequested_ = true;
            }
            if (shotRequested_ && window_.captureDone()) {
                if (!window_.captureOk()) exitCode_ = 3;
                PostMessageW(window_.hwnd(), WM_CLOSE, 0, 0);
            }
        }
    }
    shutdown();
    return exitCode_;
}

void Application::refreshInterfaces() {
    interfaces_ = enumerateInterfaces(interfaceWarning_);
    ifaceIndex_ = 0;
    for (size_t i = 0; i < interfaces_.size(); ++i) {
        if (interfaces_[i].pcapName == config_.settings().capture.interfaceDevice) {
            ifaceIndex_ = static_cast<int>(i);
            break;
        }
    }
    NSX_INFO("Found {} network interfaces", interfaces_.size());
}

PacketFilter Application::currentPacketFilter() const {
    PacketFilter filter;
    filter.text = filterText_;
    filter.ip = filterIp_;
    // Combo index to IP protocol: 0 = all, 1 = TCP, 2 = UDP, 3 = ICMP.
    static const int protoMap[] = {0, 6, 17, 1};
    filter.ipProto = filterProto_ > 0 && filterProto_ < 4 ? protoMap[filterProto_] : -1;
    // The app-protocol combo is in AppProto order with 0 meaning "all".
    filter.appProto = filterApp_ > 0 ? filterApp_ : -1;
    filter.onlyMalformed = filterMalformed_;
    return filter;
}

void Application::applyUiFilters() { packetCache_ = hub_->recentPackets(500, currentPacketFilter()); }

void Application::refreshCaches(bool force) {
    TimePoint now = Clock::now();
    status_ = hub_->status();
    fileStateCache_ = hub_->fileState();
    if (!force && now - lastRefresh_ < std::chrono::milliseconds(500)) return;
    lastRefresh_ = now;

    applyUiFilters();
    deviceCache_ = hub_->devices(1000);
    flowCache_ = hub_->flows(1000);
    alertCache_ = hub_->alerts(500, 0);
    anomalyCache_ = hub_->anomalies(200);
    hostCache_ = hub_->hosts(200);
    rateCache_ = hub_->rateHistory(600);
    protocolCache_ = hub_->protocolStats();
    topSourceCache_ = hub_->topTalkers(true, 8);
    topDestCache_ = hub_->topTalkers(false, 8);
    logCache_ = logging::recent(400);
    if (db_.isOpen() && now - lastSessionRefresh_ > std::chrono::seconds(5)) {
        lastSessionRefresh_ = now;
        sessionCache_ = db_.loadRecentSessions(25);
    }
    auto result = hub_->ai().lastResult();
    if (result.ts > explanationTs_) {
        if (result.ok) {
            explanation_ = result.text;
            explanationSource_ = result.source == "local" ? "local rules (offline)" : ("remote model: " + result.source);
        } else if (!result.error.empty()) {
            // A failed remote request must not leave "Waiting..." on screen or
            // keep an older answer that looks current.
            explanation_ = "AI request failed: " + result.error +
                           "\n\nThe local explanation is still available. Clear the API key or disable AI to use it.";
            explanationSource_ = "remote (failed)";
        }
        explanationTs_ = result.ts;
    }
}

void Application::handleShortcuts() {
    ImGuiIO& io = ImGui::GetIO();
    if (io.WantTextInput) return;
    if (ImGui::IsKeyPressed(ImGuiKey_F5, false)) {
        if (status_.capturing)
            stopCapture();
        else
            startCapture();
    }
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_O, false)) openPcapFile();
}

void Application::frame() {
    ImGuiIO& io = ImGui::GetIO();
    auto& ui = config_.settings().ui;
    io.FontGlobalScale = ui.uiScale;
    if (ui.uiScale != appliedScale_ || ui.darkTheme != appliedDark_) {
        theme::apply(ui.darkTheme, ui.uiScale);
        appliedScale_ = ui.uiScale;
        appliedDark_ = ui.darkTheme;
    }
    refreshCaches();
    handleShortcuts();

    const float s = ui.uiScale;
    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, hexColor(theme::Palette::Bg));
    ImGui::Begin("##root", nullptr,
                 ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                     ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus |
                     ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoScrollbar);

    // Left navigation rail.
    ImGui::PushStyleColor(ImGuiCol_ChildBg, hexColor(theme::Palette::Panel));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12 * s, 14 * s));
    ImGui::BeginChild("##sidebar", ImVec2(236 * s, 0), ImGuiChildFlags_None);
    const ImVec2 railPos = ImGui::GetWindowPos();
    const ImVec2 railSize = ImGui::GetWindowSize();
    renderSidebar();
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
    ImGui::GetWindowDrawList()->AddLine(ImVec2(railPos.x + railSize.x - 0.5f, railPos.y),
                                        ImVec2(railPos.x + railSize.x - 0.5f, railPos.y + railSize.y),
                                        theme::Palette::Border);

    ImGui::SameLine(0, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::BeginChild("##content", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    renderHeader();
    renderPage();
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::End();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar();
    renderToasts();
    qaRectsPrev_ = qaRects_;
    qaRects_.clear();
}

void Application::renderHeader() {
    auto& ui = config_.settings().ui;
    const float s = ui.uiScale;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, hexColor(theme::Palette::Panel));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20 * s, 12 * s));
    ImGui::BeginChild("##topbar", ImVec2(0, 82 * s), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    if (ImGui::BeginTable("##topbar-table", 2, ImGuiTableFlags_SizingFixedFit)) {
        ImGui::TableSetupColumn("title", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("actions", ImGuiTableColumnFlags_WidthFixed);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        theme::h1(pageTitle(page_));
        theme::subtitle(pageSubtitle(page_));

        ImGui::TableNextColumn();
        const bool capturing = status_.capturing;
        const char* stateText = capturing ? "Capture active"
                                : status_.analyzingFile ? "File analysis"
                                                        : "Capture idle";
        theme::pillIcon(capturing ? theme::Glyph::Pulse : theme::Glyph::Clock, stateText,
                        capturing ? theme::Palette::GoodSoft : theme::Palette::PanelAlt,
                        capturing ? theme::Palette::Good : theme::Palette::Muted);
        ImGui::SameLine(0, 8 * s);
        if (capturing) {
            if (theme::toolbarButton("Stop capture")) stopCapture();
        } else {
            ImGui::BeginDisabled(status_.analyzingFile);
            if (theme::toolbarButton("Start capture", true)) startCapture();
            ImGui::EndDisabled();
        }
        ImGui::SameLine(0, 8 * s);
        if (theme::toolbarButton("Open PCAP")) openPcapFile();
        ImGui::SameLine(0, 8 * s);
        if (theme::toolbarButton(ui.darkTheme ? "Light theme" : "Dark theme")) {
            ui.darkTheme = !ui.darkTheme;
            config_.save();
        }
        ImGui::EndTable();
    }
    // Hairline under the command bar.
    const ImVec2 wp = ImGui::GetWindowPos();
    const ImVec2 ws = ImGui::GetWindowSize();
    ImGui::GetWindowDrawList()->AddLine(ImVec2(wp.x, wp.y + ws.y - 0.5f), ImVec2(wp.x + ws.x, wp.y + ws.y - 0.5f),
                                        theme::Palette::Border);
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

bool Application::navItem(const char* label, Page page, const std::string& badge, theme::Glyph icon,
                          ImU32 badgeBg, ImU32 badgeFg) {
    const std::string id = std::string("nav.") + pageKey(page);
    bool clicked = theme::navButton(label, icon, page_ == page, badge.empty() ? nullptr : badge.c_str(), badgeBg,
                                    badgeFg);
    qaMark(id.c_str());
    if (clicked) page_ = page;
    return clicked;
}

void Application::renderSidebar() {
    const float s = config_.settings().ui.uiScale;

    // Brand mark.
    {
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float mark = 32 * s;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(p, ImVec2(p.x + mark, p.y + mark), theme::Palette::Accent, 7.0f);
        theme::glyph(theme::Glyph::Shield, ImVec2(p.x + mark * 0.22f, p.y + mark * 0.20f), mark * 0.56f,
                     IM_COL32(255, 255, 255, 255));
        ImGui::Dummy(ImVec2(mark, mark));
        ImGui::SameLine(0, 10 * s);
        ImGui::BeginGroup();
        ImGui::PushFont(theme::bold());
        ImGui::TextUnformatted("NetSentry X");
        ImGui::PopFont();
        ImGui::PushFont(theme::mono());
        theme::mutedText("v%s - Win32", NSX_VERSION);
        ImGui::PopFont();
        ImGui::EndGroup();
    }
    ImGui::Dummy(ImVec2(0, 6 * s));

    uint64_t unack = 0, critical = 0;
    for (const auto& a : alertCache_) {
        if (a.acknowledged) continue;
        ++unack;
        if (a.severity == Severity::Critical) ++critical;
    }

    theme::overline("CORE MODULES");
    navItem("Dashboard", Page::Dashboard);
    navItem("Live Monitor", Page::Capture, {}, theme::Glyph::Pulse);
    navItem("Packet Inspector", Page::Packets, {}, theme::Glyph::Packet);
    navItem("Devices", Page::Devices, std::to_string(status_.deviceCount), theme::Glyph::Devices);
    navItem("Connections", Page::Connections, std::to_string(status_.flowCount), theme::Glyph::Link);
    navItem("Topology", Page::Topology, {}, theme::Glyph::Topology);

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::overline("THREAT & BEHAVIOUR");
    navItem("Threat Alerts", Page::Alerts, unack ? std::to_string(unack) : std::string(), theme::Glyph::Shield,
            theme::Palette::Bad, theme::dark() ? IM_COL32(69, 10, 10, 255) : IM_COL32(255, 255, 255, 255));
    navItem("Behaviour Intelligence", Page::Behavior, {}, theme::Glyph::Bars);

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::overline("FORENSICS & ENGINE");
    navItem("PCAP Forensics", Page::Forensics, {}, theme::Glyph::Folder);
    navItem("Analytics", Page::Analytics, {}, theme::Glyph::Chart);

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::overline("SYSTEM");
    navItem("Settings", Page::Settings, {}, theme::Glyph::Gear);
    navItem("Logs", Page::Logs, {}, theme::Glyph::Logs);

    // Adapter footer.
    const float footerH = 52 * s;
    const float remain = ImGui::GetContentRegionAvail().y - footerH;
    if (remain > 0) ImGui::Dummy(ImVec2(0, remain));
    theme::divider();
    ImGui::Dummy(ImVec2(0, 4 * s));
    auto& api = PcapApi::instance();
    const bool npcap = api.available();
    {
        const ImVec2 p = ImGui::GetCursorScreenPos();
        ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(p.x + 5, p.y + ImGui::GetTextLineHeight() * 0.5f), 4.0f,
                                                    npcap ? theme::Palette::Good : theme::Palette::Warn);
        ImGui::Dummy(ImVec2(14, ImGui::GetTextLineHeight()));
        ImGui::SameLine(0, 2);
        ImGui::BeginGroup();
        ImGui::PushFont(theme::bold());
        ImGui::TextUnformatted(npcap ? "Npcap ready" : "Npcap missing");
        ImGui::PopFont();
        ImGui::PushFont(theme::mono());
        theme::mutedText("%s", formatCount(status_.packets).c_str());
        ImGui::PopFont();
        ImGui::EndGroup();
    }
    if (critical) {
        theme::pillIcon(theme::Glyph::Alert, (std::to_string(critical) + " critical").c_str(),
                        theme::Palette::BadSoft, theme::Palette::Bad);
    }
}

void Application::card(const char* label, const std::string& value, const std::string& hint, ImU32 accent,
                       theme::Glyph icon) {
    ImGui::PushID(label);
    const float s = config_.settings().ui.uiScale;
    theme::panelBegin("##card", ImVec2(0, 124 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    {
        const ImVec2 wp = ImGui::GetWindowPos();
        const float ww = ImGui::GetWindowWidth();
        theme::glyph(icon, ImVec2(wp.x + ww - 16 * s - 17 * s, wp.y + 14 * s), 17 * s, accent);
    }
    theme::overline(label);
    ImGui::Dummy(ImVec2(0, 3 * s));
    theme::numLarge(value.c_str(), theme::Palette::Text);
    if (!hint.empty()) theme::mutedTextWrapped("%s", hint.c_str());
    theme::panelEnd();
    ImGui::PopID();
}

void Application::renderPage() {
    const float s = config_.settings().ui.uiScale;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20 * s, 16 * s));
    ImGui::BeginChild("##pagebody", ImVec2(0, 0), ImGuiChildFlags_None);
    switch (page_) {
        case Page::Dashboard: renderDashboard(); break;
        case Page::Capture: renderCapturePage(); break;
        case Page::Packets: renderPacketsPage(); break;
        case Page::Devices: renderDevicesPage(); break;
        case Page::Connections: renderConnectionsPage(); break;
        case Page::Topology: renderTopologyPage(); break;
        case Page::Alerts: renderAlertsPage(); break;
        case Page::Behavior: renderBehaviorPage(); break;
        case Page::Forensics: renderForensicsPage(); break;
        case Page::Analytics: renderAnalyticsPage(); break;
        case Page::Settings: renderSettingsPage(); break;
        case Page::Logs: renderLogsPage(); break;
        default: break;
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
}

void Application::renderToasts() {
    TimePoint now = Clock::now();
    notifications_.erase(std::remove_if(notifications_.begin(), notifications_.end(),
                                        [&](const Notification& n) {
                                            return now - n.when > std::chrono::seconds(8);
                                        }),
                         notifications_.end());
    if (notifications_.empty()) return;
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x - 460, vp->WorkPos.y + vp->WorkSize.y - 30),
                            ImGuiCond_Always, ImVec2(0.0f, 1.0f));
    ImGui::SetNextWindowBgAlpha(0.94f);
    ImGui::Begin("##toasts", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_AlwaysAutoResize |
                     ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoNav);
    size_t first = notifications_.size() > 3 ? notifications_.size() - 3 : 0;
    ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + 420.0f);
    for (size_t i = first; i < notifications_.size(); ++i) {
        const auto& n = notifications_[i];
        ImGui::TextColored(hexColor(n.error ? theme::Palette::Bad : theme::Palette::Text), "%s", n.text.c_str());
    }
    ImGui::PopTextWrapPos();
    ImGui::End();
}

// ---------------------------------------------------------------- actions
void Application::startCapture() {
    if (!hub_) return;
    auto& cfg = config_.settings().capture;
    if (interfaces_.empty()) {
        notify("No network interface found.", true);
        return;
    }
    if (ifaceIndex_ < 0 || ifaceIndex_ >= static_cast<int>(interfaces_.size())) ifaceIndex_ = 0;
    const auto& iface = interfaces_[ifaceIndex_];
    if (!iface.hasPcap) {
        notify("This adapter has no Npcap device. Install Npcap to capture live traffic.", true);
        return;
    }
    cfg.interfaceDevice = iface.pcapName;
    cfg.bpfFilter = bpfFilter_[0] ? bpfFilter_ : "ip or ip6 or arp";
    std::string error;
    hub_->setRecording(recordCapture_, (std::filesystem::path(config_.settings().dataDir) / "captures").string());
    if (!hub_->startLive(cfg, error)) {
        notify("Capture failed: " + error, true);
        return;
    }
    config_.save();
    refreshCaches(true);
    notify("Live capture started on " + iface.displayName());
}

void Application::stopCapture() {
    if (!hub_) return;
    hub_->stopLive();
    refreshCaches(true);
    notify("Live capture stopped. Session saved to the database.");
}

void Application::openPcapFile() {
    if (!hub_) return;
    auto path = dialogs::openCaptureFile(window_.hwnd());
    if (path.empty()) return;
    std::string error;
    if (!hub_->startFileAnalysis(path, error)) {
        notify("Cannot analyse the file: " + error, true);
        return;
    }
    refreshCaches(true);
    page_ = Page::Forensics;
    notify("Analysing capture file: " + path);
}

void Application::exportPackets() {
    if (!hub_) return;
    auto path = dialogs::saveCaptureFile(window_.hwnd(), "netsentry-export.pcap");
    if (path.empty()) return;
    std::string error;
    if (!hub_->exportPackets(path, currentPacketFilter(), error)) {
        notify("Export failed: " + error, true);
        return;
    }
    notify("Packets exported to " + path);
}

void Application::exportReport() {
    if (!hub_) return;
    auto dir = dialogs::chooseFolder(window_.hwnd());
    if (dir.empty()) return;
    std::vector<std::string> files;
    std::string error;
    if (!hub_->writeReport(dir, files, error)) {
        notify("Report failed: " + error, true);
        return;
    }
    notify("Report written: " + std::to_string(files.size()) + " files in " + dir);
    dialogs::openInExplorer(dir);
}

void Application::saveSettings() {
    auto& s = config_.settings();
    s.capture.bpfFilter = bpfFilter_[0] ? bpfFilter_ : "ip or ip6 or arp";
    s.detection.blocklistCidrs = splitLines(blocklistBuffer_);
    s.detection.riskyPortsList.clear();
    for (auto& token : splitLines(riskyPortsBuffer_)) {
        // Accept one port per line or comma separated lists.
        std::string current;
        for (char c : token) {
            if (c == ',' || c == ';') {
                if (!trim(current).empty()) s.detection.riskyPortsList.push_back(trim(current));
                current.clear();
            } else {
                current.push_back(c);
            }
        }
        if (!trim(current).empty()) s.detection.riskyPortsList.push_back(trim(current));
    }
    if (aiKeyInput_[0] != '\0') {
        const std::string protectedKey = secrets::protect(aiKeyInput_);
        // Never store an empty value: that would silently disable a key that
        // was already saved when DPAPI fails.
        if (protectedKey.empty()) {
            notify("Cannot protect the API key with Windows DPAPI. The saved key was kept.", true);
        } else {
            s.ai.apiKeyProtected = protectedKey;
        }
        std::memset(aiKeyInput_, 0, sizeof(aiKeyInput_));
    }
    config_.normalize();
    if (!config_.save()) notify("Could not write the configuration file.", true);
    if (hub_) hub_->applySettings(s);
    refreshCaches(true);
    notify("Settings saved.");
}

void Application::explainAlert(const Alert& alert) {
    if (!hub_) return;
    if (hub_->ai().remoteConfigured()) {
        hub_->ai().explainAsync(alert);
        notify("AI explanation requested. The result appears below.");
        explanation_ = "Waiting for the AI endpoint...";
        explanationSource_ = "remote";
    } else {
        explanation_ = hub_->ai().localExplain(alert);
        explanationSource_ = "local rules (offline)";
        explanationTs_ = Clock::now();
    }
}

void Application::explainAnomaly(const BehaviorAnomaly& anomaly) {
    if (!hub_) return;
    if (hub_->ai().remoteConfigured()) {
        hub_->ai().explainAnomalyAsync(anomaly);
        explanation_ = "Waiting for the AI endpoint...";
        explanationSource_ = "remote";
    } else {
        explanation_ = hub_->ai().localExplain(anomaly);
        explanationSource_ = "local rules (offline)";
        explanationTs_ = Clock::now();
    }
}

// --------------------------------------------------------- QA automation
void Application::qaMark(const char* id) {
    if (qaSteps_.empty()) return;
    const ImVec2 a = ImGui::GetItemRectMin();
    const ImVec2 b = ImGui::GetItemRectMax();
    qaRects_[id] = ImVec4(a.x, a.y, b.x, b.y);
}

void Application::qaInjectInput() {
    if (qaPending_ == 0) return;
    ImGuiIO& io = ImGui::GetIO();
    // Position first, then the button, exactly like a real mouse report.
    io.AddMousePosEvent(qaClickPos_.x, qaClickPos_.y);
    io.AddMouseButtonEvent(0, qaPending_ == 1);
    qaPending_ = 0;
}

void Application::qaWriteState(const std::string& path) {
    if (path.empty()) return;
    nlohmann::json j;
    j["page"] = pageKey(page_);
    j["packets"]["total"] = status_.packets;
    j["packets"]["visible"] = packetCache_.size();
    j["packets"]["filterText"] = std::string(filterText_);
    int minSeverity = alertSeverityFilter_;
    size_t acked = 0, visible = 0;
    for (const auto& a : alertCache_) {
        if (a.acknowledged) ++acked;
        if (static_cast<int>(a.severity) >= minSeverity) ++visible;
    }
    j["alerts"]["total"] = alertCache_.size();
    j["alerts"]["visible"] = visible;
    j["alerts"]["acknowledged"] = acked;
    j["alerts"]["severityFilter"] = alertSeverityFilter_;
    j["alerts"]["selectedId"] = selectedAlertId_;
    j["alerts"]["explanationChars"] = explanation_.size();
    j["alerts"]["explanationSource"] = explanationSource_;
    const auto& s = config_.settings();
    j["config"]["promiscuous"] = s.capture.promiscuous;
    j["config"]["portScanThreshold"] = s.detection.portScanThreshold;
    j["config"]["bpfFilter"] = s.capture.bpfFilter;
    j["config"]["path"] = config_.path().string();
    std::error_code ec;
    if (std::filesystem::exists(config_.path(), ec)) {
        std::ifstream in(config_.path());
        try {
            nlohmann::json disk;
            in >> disk;
            if (disk.contains("capture") && disk["capture"].contains("promiscuous"))
                j["configOnDisk"]["promiscuous"] = disk["capture"]["promiscuous"];
            if (disk.contains("detection") && disk["detection"].contains("portScanThreshold"))
                j["configOnDisk"]["portScanThreshold"] = disk["detection"]["portScanThreshold"];
        } catch (const std::exception&) {
            j["configOnDisk"]["error"] = "config file is not valid JSON";
        }
    }
    std::ofstream out(path);
    out << j.dump(2);
    out.close();
}

void Application::qaAdvance(bool ok) {
    std::string desc = qaSteps_[qaIndex_].kind;
    if (!qaSteps_[qaIndex_].value.empty()) desc += " " + qaSteps_[qaIndex_].value;
    qaStepLog_.push_back({desc, ok});
    ++qaIndex_;
    qaPhase_ = 0;
    qaPending_ = 0;
    if (!ok) {
        qaFailed_ = true;
        qaIndex_ = qaSteps_.size();
    }
}

void Application::qaFail(const std::string& reason) {
    std::string desc = qaSteps_[qaIndex_].kind;
    if (!qaSteps_[qaIndex_].value.empty()) desc += " " + qaSteps_[qaIndex_].value;
    desc += "  [" + reason + "]";
    qaStepLog_.push_back({desc, false});
    qaFailed_ = true;
    qaIndex_ = qaSteps_.size();
    qaPhase_ = 2;
    NSX_WARN("QA step failed: {}", desc);
}

void Application::qaFinish() {
    if (qaFinished_) return;
    qaFinished_ = true;
    if (!qaResultPath_.empty()) {
        nlohmann::json j;
        j["ok"] = !qaFailed_;
        j["steps"] = nlohmann::json::array();
        for (const auto& [name, ok] : qaStepLog_) j["steps"].push_back({{"step", name}, {"ok", ok}});
        const std::string statePath = qaResultPath_ + ".state.json";
        qaWriteState(statePath);
        std::ifstream stateIn(statePath);
        try {
            nlohmann::json state;
            stateIn >> state;
            j["state"] = state;
        } catch (const std::exception&) {
        }
        std::ofstream out(qaResultPath_);
        out << j.dump(2);
    }
    NSX_INFO("QA script finished: ok={}, steps={}", !qaFailed_, qaStepLog_.size());
    if (qaFailed_) exitCode_ = 5;  // a failed script must reach the caller
    if (window_.hwnd()) PostMessageW(window_.hwnd(), WM_CLOSE, 0, 0);
}

void Application::qaTick() {
    if (qaFinished_ || qaSteps_.empty()) return;
    if (qaIndex_ >= qaSteps_.size()) {
        qaFinish();
        return;
    }
    const TimePoint now = Clock::now();
    ImGuiIO& io = ImGui::GetIO();
    const QaStep& step = qaSteps_[qaIndex_];

    if (qaPhase_ == 0) {
        qaDeadline_ = now + std::chrono::seconds(15);
        if (step.kind == "click") {
            qaPhase_ = 1;
        } else if (step.kind == "type") {
            for (unsigned char c : step.value) io.AddInputCharacter(c);
            qaPhase_ = 2;
            qaPhaseUntil_ = now + std::chrono::milliseconds(300);
        } else if (step.kind == "wait") {
            qaPhase_ = 2;
            qaPhaseUntil_ = now + std::chrono::milliseconds(std::atoll(step.value.c_str()));
        } else if (step.kind == "page") {
            Page p = page_;
            if (pageFromName(step.value, p)) {
                page_ = p;
                qaPhase_ = 2;
                qaPhaseUntil_ = now + std::chrono::milliseconds(250);
            } else {
                qaFail("unknown page");
            }
        } else if (step.kind == "dump") {
            qaWriteState(step.value);
            qaPhase_ = 2;
            qaPhaseUntil_ = now + std::chrono::milliseconds(100);
        } else if (step.kind == "shot") {
            window_.requestCapture(step.value);
            qaPhase_ = 4;
        } else {
            qaFail("unknown command");
        }
        return;
    }
    if (qaPhase_ == 1) {
        auto it = qaRectsPrev_.find(step.value);
        if (it == qaRectsPrev_.end()) {
            if (now > qaDeadline_) qaFail("widget not found");
            return;
        }
        const ImVec4& r = it->second;
        qaClickPos_ = ImVec2((r.x + r.z) * 0.5f, (r.y + r.w) * 0.5f);
        qaPending_ = 1;  // press is applied by the pre-frame hook
        qaPhase_ = 5;
        return;
    }
    if (qaPhase_ == 5) {
        if (qaPending_ == 0) {  // press applied in the previous frame
            qaPending_ = 2;
            qaPhase_ = 6;
        }
        return;
    }
    if (qaPhase_ == 6) {
        if (qaPending_ == 0) {  // release applied
            qaPhase_ = 2;
            qaPhaseUntil_ = now + std::chrono::milliseconds(300);
        }
        return;
    }
    if (qaPhase_ == 4) {
        if (window_.captureDone()) {
            if (!window_.captureOk()) {
                qaFail("screenshot could not be saved");
                return;
            }
            qaPhase_ = 2;
            qaPhaseUntil_ = now + std::chrono::milliseconds(100);
        } else if (now > qaDeadline_) {
            qaFail("screenshot timed out");
        }
        return;
    }
    if (qaPhase_ == 2 && now >= qaPhaseUntil_) qaAdvance(true);
}

// -------------------------------------------------------------- dashboard
void Application::renderDashboard() {
    if (!hub_) return;
    const float s = config_.settings().ui.uiScale;
    uint64_t unacked = 0, critical = 0, high = 0;
    for (const auto& a : alertCache_) {
        if (a.acknowledged) continue;
        ++unacked;
        if (a.severity == Severity::Critical) ++critical;
        else if (a.severity == Severity::High) ++high;
    }
    const bool npcap = PcapApi::instance().available();

    // Plain-English posture strip.
    theme::panelBegin("##posture", ImVec2(0, 84 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    if (ImGui::BeginTable("##posture-tab", 2, ImGuiTableFlags_SizingFixedFit)) {
        ImGui::TableSetupColumn("text", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("action", ImGuiTableColumnFlags_WidthFixed);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        {
            const ImVec2 p = ImGui::GetCursorScreenPos();
            theme::glyph(unacked ? theme::Glyph::Alert : theme::Glyph::Check, ImVec2(p.x, p.y + 2 * s), 20 * s,
                         unacked ? theme::Palette::Warn : theme::Palette::Good);
            ImGui::Dummy(ImVec2(28 * s, 24 * s));
            ImGui::SameLine(0, 8 * s);
            ImGui::BeginGroup();
            ImGui::PushFont(theme::bold());
            if (unacked) {
                ImGui::Text("%llu open alert%s need attention", static_cast<unsigned long long>(unacked),
                            unacked == 1 ? "" : "s");
            } else {
                ImGui::TextUnformatted("No open alerts. Observed traffic matches the current rules.");
            }
            ImGui::PopFont();
            if (!npcap) {
                theme::mutedTextWrapped(
                    "Live capture is blocked because Npcap is not installed. Offline PCAP analysis still works.");
            } else if (status_.capturing) {
                theme::mutedTextWrapped("Live capture is running on %s.",
                                        status_.source.empty() ? "the selected adapter" : status_.source.c_str());
            } else {
                theme::mutedTextWrapped("Start a live capture, or open a capture file to analyse recorded traffic.");
            }
            ImGui::EndGroup();
        }
        ImGui::TableNextColumn();
        if (unacked) {
            if (theme::toolbarButton("Review alerts", true)) page_ = Page::Alerts;
        } else {
            if (theme::toolbarButton("Open capture page", true)) page_ = Page::Capture;
        }
        ImGui::EndTable();
    }
    theme::panelEnd();

    ImGui::Dummy(ImVec2(0, 6 * s));

    const uint64_t dropped = status_.queueDrops + status_.malformed;
    if (ImGui::BeginTable("##kpi", 4, ImGuiTableFlags_SizingStretchSame)) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        card("PACKETS INSPECTED", formatCount(status_.packets),
             dropped ? formatCount(dropped) + " dropped or malformed" : "no drops reported", theme::Palette::Accent,
             theme::Glyph::Packet);
        ImGui::TableNextColumn();
        card("SESSION TRAFFIC", formatBytes(status_.bytes), formatRate(status_.bytesPerSec), theme::Palette::Accent,
             theme::Glyph::Pulse);
        ImGui::TableNextColumn();
        card("ACTIVE DEVICES", std::to_string(status_.deviceCount),
             std::to_string(status_.flowCount) + " connections tracked", theme::Palette::Good, theme::Glyph::Devices);
        ImGui::TableNextColumn();
        card("OPEN ALERTS", std::to_string(unacked),
             std::to_string(critical) + " critical, " + std::to_string(high) + " high",
             unacked ? theme::Palette::Bad : theme::Palette::Good, theme::Glyph::Alert);
        ImGui::EndTable();
    }

    ImGui::Dummy(ImVec2(0, 6 * s));

    if (ImGui::BeginTable("##main-grid", 2, ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("chart", ImGuiTableColumnFlags_WidthStretch, 1.75f);
        ImGui::TableSetupColumn("alerts", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        // Tall enough for the chart and four protocol bars: each bar is 18 px
        // plus the item spacing, so 276 px clipped the last one.
        theme::panelBegin("##traffic", ImVec2(0, 300 * s));
        ImGui::PushFont(theme::bold());
        ImGui::TextUnformatted("Traffic and protocol share");
        ImGui::PopFont();
        theme::mutedText("Bytes per second over the last %d samples", static_cast<int>(rateCache_.size()));
        ImGui::Dummy(ImVec2(0, 4 * s));
        std::vector<float> values;
        values.reserve(rateCache_.size());
        float peak = 1.0f;
        for (const auto& b : rateCache_) {
            values.push_back(static_cast<float>(b.bytes));
            peak = std::max(peak, static_cast<float>(b.bytes));
        }
        if (values.size() < 2) {
            theme::mutedTextWrapped("No traffic yet. Start a capture or open a PCAP file.");
        } else {
            ImGui::PushStyleColor(ImGuiCol_FrameBg, ImGui::ColorConvertU32ToFloat4(theme::Palette::PanelAlt));
            ImGui::PlotLines("##rate", values.data(), static_cast<int>(values.size()), 0, nullptr, 0.0f,
                             peak * 1.15f, ImVec2(-FLT_MIN, 104 * s));
            ImGui::PopStyleColor();
        }
        ImGui::Dummy(ImVec2(0, 4 * s));
        uint64_t total = 0;
        for (const auto& p : protocolCache_) total += p.packets;
        int shown = 0;
        for (const auto& p : protocolCache_) {
            if (shown++ >= 4) break;
            const float frac = total ? static_cast<float>(p.packets) / static_cast<float>(total) : 0.0f;
            char overlay[160];
            std::snprintf(overlay, sizeof(overlay), "%s   %s  (%.0f%%)", p.name.c_str(),
                          formatCount(p.packets).c_str(), frac * 100.0f);
            ImGui::PushStyleColor(ImGuiCol_PlotHistogram,
                                  ImGui::ColorConvertU32ToFloat4(theme::Palette::Accent));
            ImGui::PushStyleColor(ImGuiCol_FrameBg, ImGui::ColorConvertU32ToFloat4(theme::Palette::PanelAlt));
            ImGui::ProgressBar(frac, ImVec2(-FLT_MIN, 18 * s), overlay);
            ImGui::PopStyleColor(2);
        }
        if (protocolCache_.empty()) theme::mutedText("Waiting for traffic...");
        theme::panelEnd();

        ImGui::TableNextColumn();
        ImGui::PushFont(theme::bold());
        ImGui::TextUnformatted("Priority alerts");
        ImGui::PopFont();
        ImGui::Dummy(ImVec2(0, 2 * s));
        int alertCards = 0;
        for (const auto& a : alertCache_) {
            if (a.acknowledged) continue;
            if (alertCards++ >= 2) break;
            ImGui::PushID(static_cast<int>(a.id));
            theme::panelBegin("##alertcard", ImVec2(0, 130 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
            theme::pill(severityName(a.severity),
                        a.severity == Severity::Critical ? theme::Palette::BadSoft
                        : a.severity == Severity::High   ? theme::Palette::WarnSoft
                                                         : theme::Palette::PanelAlt,
                        a.severity == Severity::Critical ? theme::Palette::Bad
                        : a.severity == Severity::High   ? theme::Palette::Warn
                                                         : theme::Palette::Muted);
            ImGui::SameLine();
            ImGui::PushFont(theme::mono());
            theme::mutedText("%s", formatTimeLocal(a.ts, false).c_str());
            ImGui::PopFont();
            ImGui::PushFont(theme::bold());
            ImGui::TextUnformatted(a.title.c_str());
            ImGui::PopFont();
            std::string detail = a.detail;
            if (detail.size() > 104) detail = detail.substr(0, 104) + "...";
            theme::mutedTextWrapped("%s", detail.c_str());
            if (theme::toolbarButton("Investigate")) {
                selectedAlertId_ = a.id;
                page_ = Page::Alerts;
            }
            theme::panelEnd();
            ImGui::PopID();
            ImGui::Dummy(ImVec2(0, 2 * s));
        }
        if (alertCache_.empty()) theme::mutedTextWrapped("No detections yet.");
        ImGui::EndTable();
    }

    ImGui::Dummy(ImVec2(0, 6 * s));
    ImGui::PushFont(theme::bold());
    ImGui::TextUnformatted("Recent activity");
    ImGui::PopFont();
    theme::panelBegin("##recent", ImVec2(0, 214 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    if (ImGui::BeginTable("##recent-tab", 4, ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 92 * s);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Protocol", ImGuiTableColumnFlags_WidthFixed, 96 * s);
        ImGui::TableSetupColumn("Summary", ImGuiTableColumnFlags_WidthStretch, 2.4f);
        ImGui::TableHeadersRow();
        int rows = 0;
        for (auto it = packetCache_.rbegin(); it != packetCache_.rend() && rows < 7; ++it, ++rows) {
            const auto& p = *it;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushFont(theme::mono());
            theme::mutedText("%s", formatTimeLocal(p.ts(), false).c_str());
            ImGui::PopFont();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.src_ip.valid ? p.src_ip.str().c_str() : "-");
            ImGui::TableNextColumn();
            ImGui::PushFont(theme::mono());
            theme::mutedText("%s", p.app.proto == AppProto::Unknown ? protoLabel(p.ip_proto) : appProtoName(p.app.proto));
            ImGui::PopFont();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.summary().c_str());
        }
        ImGui::EndTable();
    }
    if (packetCache_.empty()) theme::mutedTextWrapped("No packets yet.");
    theme::panelEnd();
}

// ---------------------------------------------------------------- capture
void Application::renderCapturePage() {
    if (!hub_) return;
    auto& api = PcapApi::instance();
    auto& cfg = config_.settings().capture;

    const float uiScale = config_.settings().ui.uiScale;
    if (!api.available()) {
        theme::panelBegin("##npcap", ImVec2(0, 96 * uiScale), true, theme::Palette::WarnSoft,
                          ImGuiWindowFlags_NoScrollbar);
        theme::pillIcon(theme::Glyph::Alert, "LIVE CAPTURE UNAVAILABLE", theme::Palette::WarnSoft,
                        theme::Palette::Warn);
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(theme::Palette::Warn));
        ImGui::TextWrapped("Live capture needs Npcap. %s", api.error().c_str());
        ImGui::PopStyleColor();
        if (theme::toolbarButton("Open npcap.com download page"))
            dialogs::openUrl("https://npcap.com/#download");
        ImGui::SameLine();
        if (theme::toolbarButton("Re-detect")) {
            refreshInterfaces();
            notify("Npcap and interfaces re-checked.");
        }
        theme::panelEnd();
        ImGui::Dummy(ImVec2(0, 8 * uiScale));
    }

    if (ImGui::BeginTable("##cap", 2, ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Interfaces", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableSetupColumn("Capture settings", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        theme::panelBegin("##ifaces", ImVec2(0, 452 * uiScale));
        theme::sectionTitle("Network interfaces");
        if (!interfaceWarning_.empty()) theme::mutedTextWrapped("%s", interfaceWarning_.c_str());
        if (ImGui::BeginTable("##iftab", 3,
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY)) {
            ImGui::TableSetupColumn("Adapter", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Addresses", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Npcap", ImGuiTableColumnFlags_WidthFixed, 70.0f);
            ImGui::TableHeadersRow();
            for (size_t i = 0; i < interfaces_.size(); ++i) {
                const auto& iface = interfaces_[i];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                bool selected = (static_cast<int>(i) == ifaceIndex_);
                ImGui::PushID(static_cast<int>(i));
                if (ImGui::Selectable(iface.displayName().c_str(), selected, ImGuiSelectableFlags_SpanAllColumns)) {
                    ifaceIndex_ = static_cast<int>(i);
                    if (iface.hasPcap) {
                        cfg.interfaceDevice = iface.pcapName;
                        config_.save();
                    }
                }
                ImGui::PopID();
                if (ImGui::IsItemHovered()) {
                    ImGui::BeginTooltip();
                    ImGui::TextUnformatted(iface.description.c_str());
                    theme::mutedText("%s", iface.pcapName.c_str());
                    theme::mutedText("MAC: %s  GW: %s", iface.macText.empty() ? "-" : iface.macText.c_str(),
                                     iface.gateway.empty() ? "-" : iface.gateway.c_str());
                    ImGui::EndTooltip();
                }
                ImGui::TableNextColumn();
                if (iface.ipv4.empty())
                    theme::mutedText("no IPv4");
                else
                    ImGui::TextUnformatted(iface.ipv4.front().c_str());
                ImGui::TableNextColumn();
                if (iface.hasPcap)
                    ImGui::TextUnformatted("ready");
                else
                    theme::mutedText("n/a");
            }
            ImGui::EndTable();
        }
        theme::panelEnd();

        ImGui::TableNextColumn();
        theme::panelBegin("##capsettings", ImVec2(0, 452 * uiScale));
        theme::sectionTitle("Capture settings");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##bpf", "BPF filter (e.g. tcp port 443)", bpfFilter_, sizeof(bpfFilter_));
        ImGui::SliderInt("Snaplen", &cfg.snaplen, 64, 262144);
        ImGui::Checkbox("Promiscuous mode", &cfg.promiscuous);
        ImGui::SliderInt("Parse workers", &cfg.parseWorkers, 1, 8);
        ImGui::SliderInt("Queue capacity", &cfg.queueCapacity, 1024, 65536);
        ImGui::Checkbox("Record packets to PCAP file", &recordCapture_);
        ImGui::Spacing();
        ImGui::BeginDisabled(status_.capturing);
        if (theme::toolbarButton("Start live capture", true)) startCapture();
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::BeginDisabled(!status_.capturing);
        if (theme::toolbarButton("Stop")) stopCapture();
        ImGui::EndDisabled();
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Text("Packets: %s", formatCount(status_.packets).c_str());
        ImGui::Text("Bytes: %s", formatBytes(status_.bytes).c_str());
        ImGui::Text("Rate: %s", formatRate(status_.bytesPerSec).c_str());
        ImGui::Text("Queue: %zu / %zu (drops %llu)", status_.queueDepth, status_.queueCapacity,
                    static_cast<unsigned long long>(status_.queueDrops));
        ImGui::Text("Malformed: %s", formatCount(status_.malformed).c_str());
        ImGui::Text("Npcap: %s", api.libraryVersion().c_str());
        if (!status_.recordingPath.empty()) {
            theme::mutedText("Recording: %s", status_.recordingPath.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Open folder")) dialogs::openInExplorer(config_.settings().dataDir + "\\captures");
        }
        theme::panelEnd();
        ImGui::EndTable();
    }
}

// ---------------------------------------------------------------- packets
void Application::renderPacketsPage() {
    if (!hub_) return;
    const float uiScale = config_.settings().ui.uiScale;
    theme::panelBegin("##pktfilter", ImVec2(0, 76 * uiScale), true, 0, ImGuiWindowFlags_NoScrollbar);
    ImGui::SetNextItemWidth(220 * config_.settings().ui.uiScale);
    if (ImGui::InputTextWithHint("##search", "Search host, SNI, DNS, URI", filterText_, sizeof(filterText_))) {
        lastRefresh_ = TimePoint{};
    }
    qaMark("packets.search");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(150 * config_.settings().ui.uiScale);
    if (ImGui::InputTextWithHint("##ip", "IP filter", filterIp_, sizeof(filterIp_))) lastRefresh_ = TimePoint{};
    ImGui::SameLine();
    ImGui::SetNextItemWidth(110 * config_.settings().ui.uiScale);
    const char* protos[] = {"Any transport", "TCP", "UDP", "ICMP"};
    if (ImGui::Combo("##proto", &filterProto_, protos, IM_ARRAYSIZE(protos))) lastRefresh_ = TimePoint{};
    ImGui::SameLine();
    ImGui::SetNextItemWidth(130 * config_.settings().ui.uiScale);
    const char* apps[] = {"Any protocol", "HTTP", "TLS", "DNS", "DHCP", "SSH", "QUIC", "NTP", "mDNS", "SMB"};
    if (ImGui::Combo("##app", &filterApp_, apps, IM_ARRAYSIZE(apps))) lastRefresh_ = TimePoint{};
    ImGui::SameLine();
    if (ImGui::Checkbox("Malformed", &filterMalformed_)) lastRefresh_ = TimePoint{};
    ImGui::SameLine();
    if (theme::toolbarButton("Export visible")) exportPackets();
    theme::panelEnd();
    ImGui::Dummy(ImVec2(0, 8 * uiScale));

    float tableHeight = std::max(180.0f, ImGui::GetContentRegionAvail().y * 0.52f);
    theme::panelBegin("##packets", ImVec2(0, tableHeight));
    if (ImGui::BeginTable("##ptable", 9,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("No", ImGuiTableColumnFlags_WidthFixed, 62.0f);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 92.0f);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Destination", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Transport", ImGuiTableColumnFlags_WidthFixed, 74.0f);
        ImGui::TableSetupColumn("Ports", ImGuiTableColumnFlags_WidthFixed, 96.0f);
        ImGui::TableSetupColumn("Len", ImGuiTableColumnFlags_WidthFixed, 54.0f);
        ImGui::TableSetupColumn("App", ImGuiTableColumnFlags_WidthFixed, 66.0f);
        ImGui::TableSetupColumn("Information", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        for (const auto& p : packetCache_) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID(static_cast<int>(p.index() & 0x7FFFFFFF));
            bool selected = p.index() == selectedPacket_;
            char rowId[32];
            std::snprintf(rowId, sizeof(rowId), "%llu", static_cast<unsigned long long>(p.index()));
            if (ImGui::Selectable(rowId, selected, ImGuiSelectableFlags_SpanAllColumns)) selectedPacket_ = p.index();
            ImGui::PopID();
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(p.ts(), false).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.src_ip.str().c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.dst_ip.str().c_str());
            ImGui::TableNextColumn();
            if (p.arp)
                ImGui::TextUnformatted("ARP");
            else
                ImGui::TextUnformatted(protoLabel(p.ip_proto));
            ImGui::TableNextColumn();
            if (p.l4) {
                char ports[32];
                std::snprintf(ports, sizeof(ports), "%u > %u", p.src_port, p.dst_port);
                ImGui::TextUnformatted(ports);
            } else {
                theme::mutedText("-");
            }
            ImGui::TableNextColumn();
            ImGui::Text("%u", p.raw ? p.raw->caplen : 0u);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.app.proto == AppProto::Unknown ? "-" : appProtoName(p.app.proto));
            ImGui::TableNextColumn();
            std::string info;
            if (!p.app.dns_query.empty()) info = "DNS " + p.app.dns_query;
            else if (!p.app.tls_sni.empty()) info = "TLS " + p.app.tls_sni;
            else if (!p.app.http_host.empty()) info = "HTTP " + p.app.http_method + " " + p.app.http_host + p.app.http_uri;
            else if (!p.app.dhcp_type.empty()) info = "DHCP " + p.app.dhcp_type;
            else if (!p.app.ssh_banner.empty()) info = p.app.ssh_banner;
            else info = p.summary();
            if (!p.error.empty()) {
                ImGui::TextColored(hexColor(theme::Palette::Warn), "%s", info.c_str());
            } else {
                ImGui::TextUnformatted(info.c_str());
            }
        }
        ImGui::EndTable();
    }
    if (packetCache_.empty()) theme::mutedText("No packet matches the current filter.");
    theme::panelEnd();

    const ParsedPacket* selected = nullptr;
    for (const auto& p : packetCache_) {
        if (p.index() == selectedPacket_) {
            selected = &p;
            break;
        }
    }
    if (!selected) {
        theme::mutedText("Select a packet to inspect its details.");
        return;
    }
    ImGui::Spacing();
    if (ImGui::BeginTabBar("##pktdetail")) {
        if (ImGui::BeginTabItem("Details")) {
            theme::panelBegin("##pktprops", ImVec2(0, 196 * uiScale));
            auto row = [](const char* k, const std::string& v) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                theme::mutedText("%s", k);
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(v.c_str());
            };
            if (ImGui::BeginTable("##props", 2, ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Key", ImGuiTableColumnFlags_WidthFixed, 150.0f);
                ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
                row("Timestamp", formatTimeLocal(selected->ts()));
                row("Summary", selected->summary());
                row("MAC source", selected->src_mac.str());
                row("MAC destination", selected->dst_mac.str());
                if (selected->has_vlan) row("VLAN", std::to_string(selected->vlan));
                row("L3", selected->ip_version == 6 ? "IPv6" : selected->ip_version == 4 ? "IPv4" : "-");
                row("IP source", selected->src_ip.str());
                row("IP destination", selected->dst_ip.str());
                row("TTL / hop limit", std::to_string(selected->ttl));
                row("IP header checksum", selected->ip_checksum_ok ? "valid" : "invalid");
                if (selected->l4) {
                    row("Transport", protoLabel(selected->ip_proto));
                    row("Ports", std::to_string(selected->src_port) + " -> " + std::to_string(selected->dst_port));
                    if (selected->ip_proto == 6) {
                        row("TCP flags", selected->tcpFlagString());
                        row("Window / MSS / WS",
                            std::to_string(selected->window) + " / " + std::to_string(selected->mss) + " / " +
                                (selected->wscale == 255 ? "-" : std::to_string(selected->wscale)));
                    }
                }
                row("Captured / original", std::to_string(selected->raw ? selected->raw->caplen : 0) + " / " +
                                               std::to_string(selected->raw ? selected->raw->origlen : 0));
                row("Parser", selected->error.empty() ? "ok" : selected->error);
                if (!selected->app.tls_sni.empty()) row("TLS SNI", selected->app.tls_sni);
                if (!selected->app.tls_version.empty()) row("TLS version", selected->app.tls_version);
                if (!selected->app.ja3_digest.empty())
                    row("JA3", selected->app.ja3_digest + " (" + selected->app.ja3_string + ")");
                if (!selected->app.http_host.empty())
                    row("HTTP", selected->app.http_method + " " + selected->app.http_host + selected->app.http_uri);
                if (!selected->app.http_agent.empty()) row("User agent", selected->app.http_agent);
                if (!selected->app.dns_query.empty())
                    row("DNS", selected->app.dns_query + " " + selected->app.dns_type + " rc=" +
                                   std::to_string(selected->app.dns_rcode) +
                                   (selected->app.dns_answer.empty() ? "" : " -> " + selected->app.dns_answer));
                if (!selected->app.dhcp_type.empty())
                    row("DHCP", selected->app.dhcp_type + " " + selected->app.dhcp_hostname + " " +
                                    selected->app.dhcp_vendor);
                if (selected->app.has_credentials) row("Credential finding", selected->app.cred_note);
                ImGui::EndTable();
            }
            theme::panelEnd();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Bytes")) {
            theme::panelBegin("##hex", ImVec2(0, 196 * uiScale));
            drawHexDump(selected->raw, 1024);
            theme::panelEnd();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

void Application::drawHexDump(const std::shared_ptr<const RawPacket>& raw, size_t maxBytes) {
    if (!raw || raw->data.empty()) {
        theme::mutedText("No payload captured.");
        return;
    }
    size_t n = std::min(maxBytes, raw->data.size());
    ImGui::PushFont(theme::mono());
    char lineBuf[160];
    for (size_t off = 0; off < n; off += 16) {
        size_t count = std::min<size_t>(16, n - off);
        std::string line;
        std::snprintf(lineBuf, sizeof(lineBuf), "%08zx  ", off);
        line += lineBuf;
        for (size_t i = 0; i < 16; ++i) {
            if (i < count)
                std::snprintf(lineBuf, sizeof(lineBuf), "%02x ", raw->data[off + i]);
            else
                std::snprintf(lineBuf, sizeof(lineBuf), "   ");
            line += lineBuf;
            if (i == 7) line += ' ';
        }
        line += " |";
        for (size_t i = 0; i < count; ++i) {
            unsigned char c = raw->data[off + i];
            line.push_back(c >= 32 && c < 127 ? static_cast<char>(c) : '.');
        }
        line += '|';
        ImGui::TextUnformatted(line.c_str());
    }
    if (n < raw->data.size()) theme::mutedText("Showing the first %zu of %zu bytes.", n, raw->data.size());
    ImGui::PopFont();
}

// ---------------------------------------------------------------- devices
void Application::renderDevicesPage() {
    const float s = config_.settings().ui.uiScale;
    theme::panelBegin("##devkpi", ImVec2(0, 92 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    if (ImGui::BeginTable("##devkpitab", 3, ImGuiTableFlags_SizingStretchSame)) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        card("DEVICES LEARNED", std::to_string(deviceCache_.size()), "from observed traffic",
             theme::Palette::Accent, theme::Glyph::Devices);
        ImGui::TableNextColumn();
        card("TRACKED FLOWS", std::to_string(flowCache_.size()), "bidirectional 5-tuples",
             theme::Palette::Accent, theme::Glyph::Link);
        ImGui::TableNextColumn();
        size_t named = 0;
        for (const auto& d : deviceCache_)
            if (!d.hostname.empty()) ++named;
        card("NAMED HOSTS", std::to_string(named), "hostname learned from DNS or DHCP", theme::Palette::Good,
             theme::Glyph::Check);
        ImGui::EndTable();
    }
    theme::panelEnd();
    ImGui::Dummy(ImVec2(0, 8 * s));

    theme::panelBegin("##devices", ImVec2(0, 304 * s));
    theme::sectionTitle("Devices");
    theme::mutedText("MAC, IP, hostname and OS values come from observed traffic.");
    if (ImGui::BeginTable("##dtable", 8,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                              ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("MAC", ImGuiTableColumnFlags_WidthFixed, 140.0f);
        ImGui::TableSetupColumn("IP addresses", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Hostname", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Vendor", ImGuiTableColumnFlags_WidthFixed, 200.0f);
        ImGui::TableSetupColumn("OS guess", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Packets", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Last seen", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableHeadersRow();
        for (size_t i = 0; i < deviceCache_.size(); ++i) {
            const auto& d = deviceCache_[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::Selectable(d.mac.str().c_str(), selectedDevice_ == static_cast<int>(i),
                                  ImGuiSelectableFlags_SpanAllColumns))
                selectedDevice_ = static_cast<int>(i);
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(ipsOf(d).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(d.hostname.empty() ? "-" : d.hostname.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(d.vendor.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(d.osGuess.empty() ? "unknown" : d.osGuess.c_str());
            ImGui::TableNextColumn();
            ImGui::Text("%llu", static_cast<unsigned long long>(d.packets));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatBytes(d.bytes).c_str());
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(d.lastSeen, false).c_str());
        }
        ImGui::EndTable();
    }
    if (deviceCache_.empty()) theme::mutedText("No devices yet.");
    theme::panelEnd();

    if (selectedDevice_ >= 0 && selectedDevice_ < static_cast<int>(deviceCache_.size())) {
        const auto& d = deviceCache_[static_cast<size_t>(selectedDevice_)];
        ImGui::Dummy(ImVec2(0, 8 * s));
        theme::panelBegin("##devdetail", ImVec2(0, 176 * s));
        theme::sectionTitle("Device details");
        ImGui::Text("MAC: %s", d.mac.str().c_str());
        if (d.mac.is_local_administered()) theme::mutedText("Private (randomised) hardware address");
        std::string ips;
        for (const auto& ip : d.ipAddresses) ips += (ips.empty() ? "" : ", ") + ip;
        ImGui::Text("IP addresses: %s", ips.empty() ? "-" : ips.c_str());
        ImGui::Text("Hostname: %s", d.hostname.empty() ? "-" : d.hostname.c_str());
        ImGui::Text("Vendor: %s", d.vendor.c_str());
        if (!d.dhcpVendor.empty()) ImGui::Text("DHCP vendor class: %s", d.dhcpVendor.c_str());
        ImGui::Text("OS guess: %s", d.osGuess.empty() ? "unknown" : d.osGuess.c_str());
        if (!d.ja3.empty()) ImGui::Text("JA3 fingerprint: %s", d.ja3.c_str());
        ImGui::Text("First seen: %s   Last seen: %s", formatTimeLocal(d.firstSeen).c_str(),
                    formatTimeLocal(d.lastSeen).c_str());
        ImGui::Text("Packets: %llu   Bytes: %s", static_cast<unsigned long long>(d.packets),
                    formatBytes(d.bytes).c_str());
        theme::panelEnd();
    }
}

void Application::renderConnectionsPage() {
    const float s = config_.settings().ui.uiScale;
    uint64_t totalBytes = 0;
    size_t active = 0;
    for (const auto& f : flowCache_) {
        totalBytes += f.bytesTotal();
        if (f.stateLabel() != "closed") ++active;
    }
    theme::panelBegin("##connsum", ImVec2(0, 74 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    theme::pillIcon(theme::Glyph::Link, "BIDIRECTIONAL 5-TUPLE", theme::Palette::AccentSoft,
                    theme::Palette::OnAccentSoft);
    ImGui::SameLine();
    ImGui::Text("%zu flows", flowCache_.size());
    ImGui::SameLine();
    theme::mutedText("%zu active, %s transferred", active, formatBytes(totalBytes).c_str());
    theme::panelEnd();

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::panelBegin("##flows", ImVec2(0, 0));
    theme::sectionTitle("Connections");
    if (ImGui::BeginTable("##ftable", 9,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                              ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Client", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Server", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Transport", ImGuiTableColumnFlags_WidthFixed, 70.0f);
        ImGui::TableSetupColumn("Service", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Hostname / SNI", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Packets", ImGuiTableColumnFlags_WidthFixed, 74.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Last packet", ImGuiTableColumnFlags_WidthFixed, 84.0f);
        ImGui::TableHeadersRow();
        for (const auto& f : flowCache_) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted((f.clientIp.str() + ":" + std::to_string(f.clientPort)).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted((f.serverIp.str() + ":" + std::to_string(f.serverPort)).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(f.proto == 6 ? "TCP" : f.proto == 17 ? "UDP" : "IP");
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(f.serviceLabel().c_str());
            ImGui::TableNextColumn();
            std::string host = !f.sni.empty() ? f.sni : (!f.httpHost.empty() ? f.httpHost : f.dnsQuery);
            ImGui::TextUnformatted(host.empty() ? "-" : host.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(f.stateLabel().c_str());
            ImGui::TableNextColumn();
            ImGui::Text("%llu", static_cast<unsigned long long>(f.packets));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatBytes(f.bytesTotal()).c_str());
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(f.last, false).c_str());
        }
        ImGui::EndTable();
    }
    if (flowCache_.empty()) theme::mutedText("No connections yet.");
    theme::panelEnd();
}

// --------------------------------------------------------------- topology
void Application::renderTopologyPage() {
    ImVec2 avail = ImGui::GetContentRegionAvail();
    avail.y = std::max(avail.y - 40.0f, 260.0f);
    ImVec2 origin = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton("##topo", avail);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 end(origin.x + avail.x, origin.y + avail.y);
    dl->AddRectFilled(origin, end, theme::Palette::PanelAlt, 8.0f);
    dl->AddRect(origin, end, theme::Palette::Border, 8.0f);

    ImVec2 center(origin.x + avail.x * 0.5f, origin.y + avail.y * 0.52f);
    float radius = std::min(avail.x, avail.y) * 0.36f;
    ImFont* font = theme::regular();
    const float fontSize = 14.0f;

    // Local node
    dl->AddCircleFilled(center, 26.0f, theme::Palette::Accent);
    std::string localLabel = "local";
    for (const auto& i : interfaces_) {
        if (!i.ipv4.empty() && i.hasPcap) {
            localLabel = "local\n" + i.ipv4.front();
            break;
        }
    }
    dl->AddText(font, fontSize, ImVec2(center.x - 20, center.y + 30), theme::Palette::Text, localLabel.c_str());

    const size_t maxNodes = std::min<size_t>(deviceCache_.size(), 18);
    for (size_t i = 0; i < maxNodes; ++i) {
        const auto& d = deviceCache_[i];
        float angle = (2.0f * 3.14159265f * static_cast<float>(i)) / static_cast<float>(std::max<size_t>(maxNodes, 1)) -
                      3.14159265f / 2.0f;
        ImVec2 pos(center.x + std::cos(angle) * radius, center.y + std::sin(angle) * radius);
        float heat = std::min(1.0f, static_cast<float>(d.packets) / 500.0f);
        ImU32 color = heat > 0.55f ? theme::Palette::Warn : theme::Palette::Accent;
        dl->AddLine(center, pos, theme::Palette::Border, 1.0f + heat * 2.5f);
        dl->AddCircleFilled(pos, 9.0f + heat * 5.0f, color);
        std::string label = d.hostname.empty() ? (d.ipAddresses.empty() ? d.mac.str() : *d.ipAddresses.begin())
                                               : d.hostname;
        if (label.size() > 18) label.resize(18);
        ImGui::PushClipRect(origin, end, true);
        dl->AddText(font, fontSize - 1, ImVec2(pos.x + 12, pos.y - 7), theme::Palette::Text, label.c_str());
        ImGui::PopClipRect();
    }

    ImGui::SetCursorScreenPos(ImVec2(origin.x + 16, origin.y + 14));
    ImGui::BeginGroup();
    theme::pillIcon(theme::Glyph::Topology, "OBSERVED TOPOLOGY", theme::Palette::AccentSoft,
                    theme::Palette::OnAccentSoft);
    ImGui::SameLine();
    theme::mutedText("%zu devices, %zu flows", deviceCache_.size(), flowCache_.size());
    ImGui::SameLine();
    theme::pill("busy", theme::Palette::WarnSoft, theme::Palette::Warn);
    ImGui::SameLine();
    theme::pill("idle", theme::Palette::AccentSoft, theme::Palette::OnAccentSoft);
    ImGui::EndGroup();

    ImGui::SetCursorScreenPos(ImVec2(origin.x + 16, end.y - 52));
    theme::mutedText("Nodes are devices learned from captured traffic. Line thickness follows packet volume.");
    if (deviceCache_.empty()) {
        ImGui::SetCursorScreenPos(ImVec2(origin.x + 16, center.y));
        ImGui::TextColored(hexColor(theme::Palette::Muted), "No devices yet - start a capture to build the map.");
    }
}

// ----------------------------------------------------------------- alerts
void Application::renderAlertsPage() {
    if (!hub_) return;
    static const char* sevNames[] = {"All severities", "Low and above", "Medium and above", "High and above", "Critical only"};
    ImGui::SetNextItemWidth(190);
    if (ImGui::BeginCombo("##sev", sevNames[alertSeverityFilter_])) {
        for (int i = 0; i < IM_ARRAYSIZE(sevNames); ++i) {
            const bool selected = i == alertSeverityFilter_;
            if (ImGui::Selectable(sevNames[i], selected)) alertSeverityFilter_ = i;
            char optionId[32];
            std::snprintf(optionId, sizeof(optionId), "alerts.severity.%d", i);
            qaMark(optionId);
        }
        ImGui::EndCombo();
    }
    qaMark("alerts.severity");
    static const int sevMap[] = {0, 1, 2, 3, 4};
    int minSeverity = sevMap[alertSeverityFilter_];
    // Open the newest alert that passes the filter, so the detail panel is never
    // empty when the page opens.
    if (selectedAlertId_ == 0) {
        for (const auto& a : alertCache_) {
            if (static_cast<int>(a.severity) >= minSeverity) {
                selectedAlertId_ = a.id;
                break;
            }
        }
    }
    ImGui::SameLine();
    if (theme::toolbarButton("Clear alerts")) {
        hub_->clearAlerts();
        selectedAlertId_ = 0;
        refreshCaches(true);
        notify("Alert list cleared.");
    }
    ImGui::SameLine();
    theme::mutedText("%zu alerts in memory", alertCache_.size());

    theme::panelBegin("##alerts", ImVec2(0, 288 * config_.settings().ui.uiScale));
    theme::sectionTitle("Detection feed");
    if (ImGui::BeginTable("##atable", 7,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                              ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        // Fixed widths stay below the panel width so no column is clipped at
        // the right edge. Title and Destination share the rest.
        ImGui::TableSetupColumn("ID", ImGuiTableColumnFlags_WidthFixed, 44.0f);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 92.0f);
        ImGui::TableSetupColumn("Severity", ImGuiTableColumnFlags_WidthFixed, 78.0f);
        ImGui::TableSetupColumn("Rule", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Title", ImGuiTableColumnFlags_WidthStretch, 1.6f);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 110.0f);
        ImGui::TableSetupColumn("Destination", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableHeadersRow();
        int visibleRow = 0;
        for (const auto& a : alertCache_) {
            if (static_cast<int>(a.severity) < minSeverity) continue;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID(static_cast<int>(a.id & 0x7FFFFFFF));
            char label[24];
            std::snprintf(label, sizeof(label), "%llu", static_cast<unsigned long long>(a.id));
            bool selected = a.id == selectedAlertId_;
            if (ImGui::Selectable(label, selected, ImGuiSelectableFlags_SpanAllColumns)) {
                selectedAlertId_ = a.id;
                explanation_.clear();
                explanationSource_.clear();
            }
            ImGui::PopID();
            if (visibleRow < 40) {
                char rowId[32];
                std::snprintf(rowId, sizeof(rowId), "alerts.row.%d", visibleRow++);
                qaMark(rowId);
            }
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(a.ts, false).c_str());
            ImGui::TableNextColumn();
            ImGui::TextColored(theme::colorForSeverity(static_cast<int>(a.severity)), "%s",
                               severityName(a.severity));
            if (a.acknowledged) {
                ImGui::SameLine();
                theme::mutedText("ack");
            }
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(a.ruleId.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(a.title.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(a.srcIp.empty() ? "-" : a.srcIp.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(a.dstIp.empty() ? "-" : a.dstIp.c_str());
        }
        ImGui::EndTable();
    }
    if (alertCache_.empty()) theme::mutedText("No alerts. The detection engine is watching.");
    theme::panelEnd();

    const Alert* selected = nullptr;
    for (const auto& a : alertCache_) {
        if (a.id == selectedAlertId_) {
            selected = &a;
            break;
        }
    }
    if (!selected) return;

    ImGui::Dummy(ImVec2(0, 8 * config_.settings().ui.uiScale));
    theme::panelBegin("##alertdetail", ImVec2(0, 0));
    ImGui::PushFont(theme::bold());
    ImGui::TextUnformatted(selected->title.c_str());
    ImGui::PopFont();
    ImGui::TextColored(theme::colorForSeverity(static_cast<int>(selected->severity)), "%s  |  %s  |  %s",
                       severityName(selected->severity), selected->ruleId.c_str(),
                       formatTimeLocal(selected->ts).c_str());
    ImGui::Spacing();
    ImGui::TextWrapped("%s", selected->detail.c_str());
    if (!selected->evidence.empty()) {
        theme::mutedText("Evidence: %s", selected->evidence.c_str());
    }
    if (!selected->srcIp.empty()) theme::mutedText("Source: %s", selected->srcIp.c_str());
    if (!selected->dstIp.empty()) theme::mutedText("Destination: %s", selected->dstIp.c_str());
    ImGui::Spacing();
    if (theme::toolbarButton("Explain this alert", true)) explainAlert(*selected);
    qaMark("alerts.explain");
    ImGui::SameLine();
    ImGui::BeginDisabled(selected->acknowledged);
    if (theme::toolbarButton("Acknowledge")) {
        if (hub_->acknowledgeAlert(selected->id)) {
            refreshCaches(true);
            notify("Alert acknowledged.");
        }
    }
    qaMark("alerts.ack");
    ImGui::EndDisabled();
    ImGui::SameLine();
    theme::mutedText("Explanation is optional and never includes packet payloads.");
    if (!explanation_.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        theme::mutedText("Explanation source: %s", explanationSource_.c_str());
        ImGui::TextWrapped("%s", explanation_.c_str());
    }
    theme::panelEnd();
}

// --------------------------------------------------------------- behaviour
void Application::renderBehaviorPage() {
    if (hub_) {
        const auto previous = hub_->behaviourHistory();
        const auto current = hub_->behaviourCurrent();
        if (previous.hosts > 0 || previous.totalBytes > 0) {
            theme::mutedText("Previous session: %llu hosts, %s, %llu anomalies, mean baseline %s",
                             static_cast<unsigned long long>(previous.hosts),
                             formatBytes(previous.totalBytes).c_str(),
                             static_cast<unsigned long long>(previous.anomalies),
                             formatRate(previous.meanBytesPerSec).c_str());
        } else {
            theme::mutedText("This is the first session with behaviour data. A second session enables history comparison.");
        }
        theme::mutedText("Current session: %llu hosts, %s, %llu anomalies, mean baseline %s",
                         static_cast<unsigned long long>(current.hosts), formatBytes(current.totalBytes).c_str(),
                         static_cast<unsigned long long>(current.anomalies),
                         formatRate(current.meanBytesPerSec).c_str());
    }
    theme::sectionTitle("Per-host baselines");
    theme::panelBegin("##behaviour", ImVec2(0, 248 * config_.settings().ui.uiScale));
    if (ImGui::BeginTable("##btable", 8,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Host", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Baseline", ImGuiTableColumnFlags_WidthFixed, 110.0f);
        ImGui::TableSetupColumn("Current", ImGuiTableColumnFlags_WidthFixed, 110.0f);
        ImGui::TableSetupColumn("Peak", ImGuiTableColumnFlags_WidthFixed, 110.0f);
        ImGui::TableSetupColumn("vs network", ImGuiTableColumnFlags_WidthFixed, 96.0f);
        ImGui::TableSetupColumn("Anomaly score", ImGuiTableColumnFlags_WidthFixed, 110.0f);
        ImGui::TableSetupColumn("Packets", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Top destination", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        for (const auto& h : hostCache_) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(h.host.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatRate(h.baselineBytesPerSec).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatRate(h.currentBytesPerSec).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatRate(h.peakBytesPerSec).c_str());
            ImGui::TableNextColumn();
            if (h.baselineRatio > 0.0)
                ImGui::Text("%.2fx", h.baselineRatio);
            else
                theme::mutedText("-");
            ImGui::TableNextColumn();
            const double score = h.lastAnomalyScore > 0.0 ? h.lastAnomalyScore : 0.0;
            if (score > 4.0)
                ImGui::TextColored(hexColor(theme::Palette::Warn), "%.1f", score);
            else
                ImGui::Text("%.1f", score);
            ImGui::TableNextColumn();
            ImGui::Text("%llu", static_cast<unsigned long long>(h.totalPackets));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(h.topDestination.empty() ? "-" : h.topDestination.c_str());
        }
        ImGui::EndTable();
    }
    if (hostCache_.empty()) theme::mutedText("Baselines build as traffic is observed.");
    theme::panelEnd();

    ImGui::Dummy(ImVec2(0, 8 * config_.settings().ui.uiScale));
    theme::panelBegin("##anomalies", ImVec2(0, 0));
    theme::sectionTitle("Behaviour anomalies");
    if (ImGui::BeginTable("##anom", 5,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 130.0f);
        ImGui::TableSetupColumn("Host", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 130.0f);
        ImGui::TableSetupColumn("Observation", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Explain", ImGuiTableColumnFlags_WidthFixed, 96.0f);
        ImGui::TableHeadersRow();
        for (size_t i = 0; i < anomalyCache_.size(); ++i) {
            const auto& b = anomalyCache_[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(b.ts).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(b.host.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(b.kind.c_str());
            ImGui::TableNextColumn();
            ImGui::TextWrapped("%s", b.detail.c_str());
            ImGui::TableNextColumn();
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::SmallButton("Explain")) explainAnomaly(b);
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (anomalyCache_.empty()) theme::mutedText("No behaviour anomalies detected.");
    theme::panelEnd();
    if (!explanation_.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        theme::mutedText("Explanation (%s)", explanationSource_.c_str());
        ImGui::TextWrapped("%s", explanation_.c_str());
    }
}

// -------------------------------------------------------------- forensics
void Application::renderForensicsPage() {
    if (!hub_) return;
    if (theme::toolbarButton("Open capture file...", true)) openPcapFile();
    ImGui::SameLine();
    if (theme::toolbarButton("Export visible packets")) exportPackets();
    ImGui::SameLine();
    if (theme::toolbarButton("Export report")) exportReport();
    ImGui::SameLine();
    ImGui::BeginDisabled(!fileStateCache_.running);
    if (theme::toolbarButton("Cancel analysis")) {
        hub_->cancelFileAnalysis();
        notify("PCAP analysis cancelled.");
    }
    ImGui::EndDisabled();

    ImGui::Spacing();
    auto& st = fileStateCache_;
    if (st.running) {
        ImGui::ProgressBar(st.progress, ImVec2(-FLT_MIN, 20));
        theme::mutedText("%llu packets, %s processed", static_cast<unsigned long long>(st.packets),
                         formatBytes(st.bytes).c_str());
    } else if (st.done) {
        theme::panelBegin("##pcapdone", ImVec2(0, 156), true, theme::Palette::PanelAlt);
        theme::pillIcon(theme::Glyph::Folder, "CAPTURE LOADED", theme::Palette::GoodSoft, theme::Palette::Good);
        ImGui::Text("File: %s", st.path.c_str());
        ImGui::Text("Packets: %s   Traffic: %s", formatCount(st.packets).c_str(), formatBytes(st.bytes).c_str());
        if (st.firstPacket.time_since_epoch().count() > 0)
            ImGui::Text("Capture window: %s to %s", formatTimeLocal(st.firstPacket).c_str(),
                        formatTimeLocal(st.lastPacket).c_str());
        ImGui::Text("Alerts raised: %zu", hub_->alertCount());
        if (st.cancelled) theme::mutedText("Analysis was cancelled by the user.");
        if (!st.error.empty()) ImGui::TextColored(hexColor(theme::Palette::Warn), "%s", st.error.c_str());
        theme::panelEnd();
    } else {
        theme::mutedText("Open a .pcap or .pcapng file to analyse it offline. All parsing happens locally.");
    }

    ImGui::Spacing();
    theme::panelBegin("##sessions", ImVec2(0, 0));
    theme::sectionTitle("Stored sessions");
    if (ImGui::BeginTable("##stab", 6,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Started", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Mode", ImGuiTableColumnFlags_WidthFixed, 70.0f);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Packets", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 100.0f);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableHeadersRow();
        for (const auto& s : sessionCache_) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            theme::mutedText("%s", formatTimeLocal(TimePoint(std::chrono::milliseconds(s.started))).c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(s.mode.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(s.iface.c_str());
            ImGui::TableNextColumn();
            ImGui::Text("%llu", static_cast<unsigned long long>(s.packets));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(formatBytes(s.bytes).c_str());
            ImGui::TableNextColumn();
            if (s.ended == 0)
                ImGui::TextUnformatted("open");
            else
                theme::mutedText("closed");
        }
        ImGui::EndTable();
    }
    if (sessionCache_.empty()) theme::mutedText(db_.isOpen() ? "No sessions stored yet." : "Database is not open.");
    theme::panelEnd();
}

// --------------------------------------------------------------- analytics
void Application::renderAnalyticsPage() {
    if (!hub_) return;
    const float s = config_.settings().ui.uiScale;

    theme::panelBegin("##anabar", ImVec2(0, 74 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    theme::pillIcon(theme::Glyph::Chart, "SESSION TOTALS", theme::Palette::AccentSoft,
                    theme::Palette::OnAccentSoft);
    ImGui::SameLine();
    ImGui::Text("%s in %s", formatCount(status_.packets).c_str(), formatBytes(status_.bytes).c_str());
    ImGui::SameLine();
    theme::mutedText("%zu protocols, %zu talkers", protocolCache_.size(), topSourceCache_.size());
    ImGui::SameLine();
    if (theme::toolbarButton("Export HTML/JSON/CSV report", true)) exportReport();
    theme::panelEnd();
    ImGui::Dummy(ImVec2(0, 8 * s));

    if (ImGui::BeginTable("##analytics", 3, ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Sources", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Destinations", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Protocols", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        theme::panelBegin("##topsrc", ImVec2(0, 300 * s));
        theme::sectionTitle("Top sources");
        for (const auto& [name, count] : topSourceCache_)
            ImGui::Text("%-22s %s", name.c_str(), formatCount(count).c_str());
        if (topSourceCache_.empty()) theme::mutedText("No traffic yet.");
        theme::panelEnd();

        ImGui::TableNextColumn();
        theme::panelBegin("##topdst", ImVec2(0, 300 * s));
        theme::sectionTitle("Top destinations");
        for (const auto& [name, count] : topDestCache_)
            ImGui::Text("%-22s %s", name.c_str(), formatCount(count).c_str());
        if (topDestCache_.empty()) theme::mutedText("No traffic yet.");
        theme::panelEnd();

        ImGui::TableNextColumn();
        theme::panelBegin("##proto", ImVec2(0, 300 * s));
        theme::sectionTitle("Application protocols");
        uint64_t total = 0;
        for (const auto& p : protocolCache_) total += p.packets;
        ImGui::PushStyleColor(ImGuiCol_PlotHistogram,
                              ImGui::ColorConvertU32ToFloat4(theme::Palette::Accent));
        ImGui::PushStyleColor(ImGuiCol_FrameBg, ImGui::ColorConvertU32ToFloat4(theme::Palette::PanelAlt));
        for (const auto& p : protocolCache_) {
            float frac = total ? static_cast<float>(p.packets) / static_cast<float>(total) : 0.0f;
            ImGui::ProgressBar(frac, ImVec2(-FLT_MIN, 18), p.name.c_str());
        }
        ImGui::PopStyleColor(2);
        if (protocolCache_.empty()) theme::mutedText("No application protocols identified yet.");
        theme::panelEnd();
        ImGui::EndTable();
    }

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::panelBegin("##dbinfo", ImVec2(0, 104 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    ImGui::PushFont(theme::bold());
    ImGui::TextUnformatted("Stored data");
    ImGui::PopFont();
    ImGui::Text("Alerts stored: %llu     Devices stored: %llu", static_cast<unsigned long long>(db_.countAlerts()),
                static_cast<unsigned long long>(db_.countDevices()));
    theme::mutedText("%s", db_.path().c_str());
    if (theme::toolbarButton("Open data folder")) dialogs::openInExplorer(config_.settings().dataDir);
    theme::panelEnd();
}

// ---------------------------------------------------------------- settings
void Application::renderSettingsPage() {
    auto& s = config_.settings();
    if (!settingsBuffersLoaded_) {
        std::string block = joinLines(s.detection.blocklistCidrs);
        std::strncpy(blocklistBuffer_, block.c_str(), sizeof(blocklistBuffer_) - 1);
        std::string ports = joinLines(s.detection.riskyPortsList);
        std::strncpy(riskyPortsBuffer_, ports.c_str(), sizeof(riskyPortsBuffer_) - 1);
        settingsBuffersLoaded_ = true;
    }

    const float settingsHeight = std::max(300.0f, ImGui::GetContentRegionAvail().y - 76.0f);
    theme::panelBegin("##settingspanel", ImVec2(0, settingsHeight));
    if (ImGui::BeginTabBar("##settings")) {
        if (ImGui::BeginTabItem("Capture")) {
            ImGui::SliderInt("Snaplen (bytes)", &s.capture.snaplen, 64, 262144);
            ImGui::Checkbox("Promiscuous mode", &s.capture.promiscuous);
            qaMark("settings.promiscuous");
            ImGui::SliderInt("Read timeout (ms)", &s.capture.readTimeoutMs, 10, 2000);
            ImGui::SliderInt("Parse workers", &s.capture.parseWorkers, 1, 8);
            ImGui::SliderInt("Queue capacity", &s.capture.queueCapacity, 1024, 65536);
            ImGui::InputText("Default BPF filter", bpfFilter_, sizeof(bpfFilter_));
            theme::mutedText("Changes apply to the next capture session.");
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Detection")) {
            auto& d = s.detection;
            ImGui::Columns(2, "##dcols", false);
            ImGui::Checkbox("Port scan", &d.portScan);
            ImGui::Checkbox("SYN flood", &d.synFlood);
            ImGui::Checkbox("ICMP flood", &d.icmpFlood);
            ImGui::Checkbox("ARP spoofing / MAC changes", &d.arpSpoof);
            ImGui::Checkbox("DNS tunnelling", &d.dnsTunnel);
            ImGui::Checkbox("Cleartext credentials", &d.cleartextCredentials);
            ImGui::NextColumn();
            ImGui::Checkbox("Weak TLS versions", &d.weakTls);
            ImGui::Checkbox("DHCP anomalies", &d.dhcpAnomaly);
            ImGui::Checkbox("Risky service ports", &d.riskyPorts);
            ImGui::Checkbox("DGA-like domains", &d.dgaDomains);
            ImGui::Checkbox("Blocklist matching", &d.blacklist);
            ImGui::Columns(1);
            ImGui::SetNextItemWidth(220);
            ImGui::SliderInt("Port scan threshold", &d.portScanThreshold, 3, 200);
            ImGui::SetNextItemWidth(220);
            ImGui::SliderInt("Port scan window (s)", &d.portScanWindowSec, 1, 120);
            ImGui::Separator();
            ImGui::TextUnformatted("Behaviour analytics");
            float sigma = static_cast<float>(d.anomalySigma);
            ImGui::SetNextItemWidth(260);
            if (ImGui::SliderFloat("Anomaly threshold (sigma)", &sigma, 1.5f, 12.0f, "%.1f"))
                d.anomalySigma = sigma;
            ImGui::SetNextItemWidth(260);
            ImGui::SliderInt("Minimum volume (bytes/s)", &d.anomalyMinBytes, 1024, 1048576);
            ImGui::SetNextItemWidth(260);
            ImGui::SliderInt("Baseline warm-up (samples)", &d.baselineWarmupSamples, 3, 600);
            ImGui::SetNextItemWidth(260);
            ImGui::SliderInt("New destination after packets", &d.newDestinationAfterPackets, 1, 20000);
            ImGui::SetNextItemWidth(260);
            ImGui::SliderInt("Beacon minimum samples", &d.beaconMinSamples, 4, 64);
            float jitter = static_cast<float>(d.beaconMaxJitterPercent);
            ImGui::SetNextItemWidth(260);
            if (ImGui::SliderFloat("Beacon max jitter (%)", &jitter, 1.0f, 100.0f, "%.0f"))
                d.beaconMaxJitterPercent = jitter;
            ImGui::SetNextItemWidth(260);
            ImGui::SliderInt("Alert cooldown (s)", &d.anomalyCooldownSec, 0, 900);
            theme::mutedText("Higher thresholds and longer warm-up reduce false positives.");
            ImGui::TextUnformatted("Blocklist (one CIDR per line)");
            ImGui::InputTextMultiline("##blocklist", blocklistBuffer_, sizeof(blocklistBuffer_),
                                      ImVec2(-FLT_MIN, 90));
            ImGui::TextUnformatted("Risky ports (comma separated)");
            ImGui::InputTextMultiline("##risky", riskyPortsBuffer_, sizeof(riskyPortsBuffer_), ImVec2(-FLT_MIN, 48));
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("AI assistant")) {
            auto& a = s.ai;
            ImGui::Checkbox("Enable remote AI explanations (optional)", &a.enabled);
            // Editable copies keep the configuration strings safe from buffer overruns.
            static char endpointBuf[256] = {};
            static char modelBuf[96] = {};
            if (endpointBuf[0] == '\0') {
                std::strncpy(endpointBuf, a.endpoint.c_str(), sizeof(endpointBuf) - 1);
                std::strncpy(modelBuf, a.model.c_str(), sizeof(modelBuf) - 1);
            }
            ImGui::SetNextItemWidth(480);
            ImGui::InputText("API endpoint", endpointBuf, sizeof(endpointBuf));
            ImGui::SetNextItemWidth(240);
            ImGui::InputText("Model", modelBuf, sizeof(modelBuf));
            ImGui::SetNextItemWidth(240);
            ImGui::SliderInt("Timeout (s)", &a.timeoutSec, 5, 120);
            ImGui::InputText("API key (stored with Windows DPAPI)", aiKeyInput_, sizeof(aiKeyInput_),
                             ImGuiInputTextFlags_Password);
            if (theme::toolbarButton("Save key")) {
                a.apiKeyProtected = secrets::protect(aiKeyInput_);
                std::memset(aiKeyInput_, 0, sizeof(aiKeyInput_));
                if (a.apiKeyProtected.empty())
                    notify("Could not protect the API key.", true);
                else
                    notify("API key stored securely (DPAPI).");
            }
            ImGui::SameLine();
            if (theme::toolbarButton("Clear key")) {
                a.apiKeyProtected.clear();
                a.enabled = false;
                notify("Stored API key removed.");
            }
            ImGui::SameLine();
            if (theme::toolbarButton("Apply endpoint and model")) {
                a.endpoint = endpointBuf;
                a.model = modelBuf;
                notify("AI endpoint and model updated.");
            }
            ImGui::Spacing();
            theme::mutedText("Only the fields you already see in the UI are sent: rule, severity, hosts, evidence.");
            theme::mutedText("Packet payloads are never transmitted. Local explanations always work offline.");
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Storage & UI")) {
            theme::mutedText("Data folder: %s", s.dataDir.c_str());
            theme::mutedText("Database: %s", s.dbPath.c_str());
            if (theme::toolbarButton("Open data folder")) dialogs::openInExplorer(s.dataDir);
            ImGui::SameLine();
            if (theme::toolbarButton("Retention: purge old records")) {
                if (db_.isOpen() && db_.purgeOlderThan(s.retentionDays))
                    notify("Old alerts and flows purged.");
                else
                    notify("Purge failed. Check the database.", true);
            }
            ImGui::SetNextItemWidth(220);
            ImGui::SliderInt("Retention (days)", &s.retentionDays, 1, 365);
            ImGui::Checkbox("Dark theme", &s.ui.darkTheme);
            ImGui::SetNextItemWidth(220);
            ImGui::SliderFloat("UI scale", &s.ui.uiScale, 0.8f, 1.6f, "%.2f");
            ImGui::SetNextItemWidth(220);
            ImGui::SliderInt("Packets kept in memory", &s.ui.maxStoredPackets, 200, 20000);
            ImGui::Text("Build: NetSentry X %s (C++20, Win32, DirectX 11, Dear ImGui)", NSX_VERSION);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    theme::panelEnd();

    ImGui::Dummy(ImVec2(0, 8));
    theme::panelBegin("##settingssave", ImVec2(0, 56), true, 0, ImGuiWindowFlags_NoScrollbar);
    if (theme::toolbarButton("Save settings", true)) saveSettings();
    qaMark("settings.save");
    ImGui::SameLine();
    theme::mutedText("Settings are written to %s", config_.path().string().c_str());
    theme::panelEnd();
}

// -------------------------------------------------------------------- logs
void Application::renderLogsPage() {
    static char logFilter[96] = {};
    const float s = config_.settings().ui.uiScale;
    theme::panelBegin("##logbar", ImVec2(0, 72 * s), true, 0, ImGuiWindowFlags_NoScrollbar);
    ImGui::SetNextItemWidth(260);
    ImGui::InputTextWithHint("##logfilter", "Filter events", logFilter, sizeof(logFilter));
    ImGui::SameLine();
    if (theme::toolbarButton("Clear view")) {
        logging::clearRing();
        logCache_.clear();
    }
    ImGui::SameLine();
    if (theme::toolbarButton("Open log folder"))
        dialogs::openInExplorer((std::filesystem::path(config_.settings().dataDir) / "logs").string());
    theme::panelEnd();

    ImGui::Dummy(ImVec2(0, 8 * s));
    theme::panelBegin("##logs", ImVec2(0, 0));
    theme::sectionTitle("Application log");
    if (ImGui::BeginTable("##logtable", 3,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("Level", ImGuiTableColumnFlags_WidthFixed, 76.0f);
        ImGui::TableSetupColumn("Message", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        std::string needle = logFilter;
        std::transform(needle.begin(), needle.end(), needle.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        for (const auto& rec : logCache_) {
            if (!needle.empty()) {
                std::string hay = rec.text;
                std::transform(hay.begin(), hay.end(), hay.begin(), [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                });
                if (hay.find(needle) == std::string::npos) continue;
            }
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            theme::mutedText("%s", rec.time.c_str());
            ImGui::TableNextColumn();
            ImU32 color = theme::Palette::Muted;
            if (rec.level == "error" || rec.level == "critical")
                color = theme::Palette::Bad;
            else if (rec.level == "warning")
                color = theme::Palette::Warn;
            else if (rec.level == "info")
                color = theme::Palette::Good;
            ImGui::TextColored(hexColor(color), "%s", rec.level.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(rec.text.c_str());
        }
        ImGui::EndTable();
    }
    theme::panelEnd();
}

}  // namespace nsx::ui
