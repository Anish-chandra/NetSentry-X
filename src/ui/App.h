#pragma once
#include <imgui.h>

#include "analyze/AnalysisHub.h"
#include "core/Config.h"
#include "core/Log.h"
#include "db/Database.h"
#include "net/Interfaces.h"
#include "platform/Window.h"
#include "ui/Theme.h"

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include <windows.h>

namespace nsx::ui {

enum class Page {
    Dashboard = 0,
    Capture,
    Packets,
    Devices,
    Connections,
    Topology,
    Alerts,
    Behavior,
    Forensics,
    Analytics,
    Settings,
    Logs,
    Count,
};

class Application {
public:
    Application();
    ~Application();

    int run(HINSTANCE instance);
    HWND hwnd() const { return window_.hwnd(); }

private:
    struct Notification {
        std::string text;
        bool error{false};
        TimePoint when{};
    };

    bool initialize(HINSTANCE instance);
    void shutdown();
    void frame();
    void renderHeader();
    void renderSidebar();
    void renderPage();
    void renderToasts();
    void handleShortcuts();

    void refreshCaches(bool force = false);
    // One filter for the packet page, the visible count and the export. Using a
    // single builder keeps "export visible" equal to what the user sees.
    PacketFilter currentPacketFilter() const;
    void refreshInterfaces();
    void notify(const std::string& text, bool error = false);

    void startCapture();
    void stopCapture();
    void openPcapFile();
    void exportPackets();
    void exportReport();
    void saveSettings();
    void explainAlert(const Alert& alert);
    void explainAnomaly(const BehaviorAnomaly& anomaly);

    // Pages
    void renderDashboard();
    void renderCapturePage();
    void renderPacketsPage();
    void renderDevicesPage();
    void renderConnectionsPage();
    void renderTopologyPage();
    void renderAlertsPage();
    void renderBehaviorPage();
    void renderForensicsPage();
    void renderAnalyticsPage();
    void renderSettingsPage();
    void renderLogsPage();

    // QA automation: a small script of real clicks and keystrokes drives the
    // normal widgets. Each widget records its screen rectangle so the script can
    // click it through the same ImGui input path as a mouse.
    void qaMark(const char* id);
    void qaInjectInput();
    void qaTick();
    void qaAdvance(bool ok);
    void qaFail(const std::string& reason);
    void qaFinish();
    void qaWriteState(const std::string& path);

    void card(const char* label, const std::string& value, const std::string& hint, ImU32 accent,
              theme::Glyph icon);
    bool navItem(const char* label, Page page, const std::string& badge = {}, theme::Glyph icon = theme::Glyph::Grid,
                 ImU32 badgeBg = 0, ImU32 badgeFg = 0);
    void drawHexDump(const std::shared_ptr<const RawPacket>& raw, size_t maxBytes);
    void applyUiFilters();

    platform::Window window_;
    Config config_{Config::defaultPath()};
    Database db_;
    std::unique_ptr<AnalysisHub> hub_;

    std::vector<InterfaceInfo> interfaces_;
    std::string interfaceWarning_;

    Page page_{Page::Dashboard};
    int ifaceIndex_{0};
    char bpfFilter_[256] = {};
    bool recordCapture_{false};

    // Packet filters
    char filterText_[96] = {};
    char filterIp_[48] = {};
    int filterProto_{0};
    int filterApp_{0};
    bool filterMalformed_{false};
    int alertSeverityFilter_{0};

    // Selections
    uint64_t selectedPacket_{0};
    uint64_t selectedAlertId_{0};
    int selectedDevice_{-1};
    std::string explanation_;
    std::string explanationSource_;
    TimePoint explanationTs_{};

    // Cached snapshots (refreshed twice per second)
    LiveStatus status_;
    std::vector<ParsedPacket> packetCache_;
    std::vector<Device> deviceCache_;
    std::vector<Flow> flowCache_;
    std::vector<Alert> alertCache_;
    std::vector<BehaviorAnomaly> anomalyCache_;
    std::vector<HostBehavior> hostCache_;
    std::vector<RateBucket> rateCache_;
    std::vector<ProtocolStat> protocolCache_;
    std::vector<std::pair<std::string, uint64_t>> topSourceCache_;
    std::vector<std::pair<std::string, uint64_t>> topDestCache_;
    FileAnalysisState fileStateCache_;
    std::vector<SessionRow> sessionCache_;
    std::vector<LogRecord> logCache_;
    TimePoint lastRefresh_{};
    TimePoint lastSessionRefresh_{};

    // Settings edit state
    char blocklistBuffer_[8192] = {};
    char riskyPortsBuffer_[512] = {};
    char aiKeyInput_[256] = {};
    bool settingsBuffersLoaded_{false};
    bool appliedDark_{true};
    float appliedScale_{1.0f};

    std::vector<Notification> notifications_;
    int exitCode_{0};

    // QA screenshot mode: --shot=<file.bmp>. The application renders one frame,
    // saves the Direct3D back buffer and exits. It does not change normal use.
    std::string shotPath_;
    bool shotRequested_{false};
    TimePoint shotAt_{};

    // QA script mode: --ui-script=<file> and --ui-result=<file>.
    struct QaStep {
        std::string kind;
        std::string value;
    };
    std::vector<QaStep> qaSteps_;
    std::string qaResultPath_;
    bool qaInvalidScript_{false};
    size_t qaIndex_{0};
    int qaPhase_{0};
    bool qaFailed_{false};
    bool qaFinished_{false};
    int qaPending_{0};  // 1 = press, 2 = release, applied by the pre-frame hook
    ImVec2 qaClickPos_{};
    TimePoint qaDeadline_{};
    TimePoint qaPhaseUntil_{};
    std::vector<std::pair<std::string, bool>> qaStepLog_;
    std::map<std::string, ImVec4> qaRects_;
    std::map<std::string, ImVec4> qaRectsPrev_;
};

}  // namespace nsx::ui
