// Verification harness for the release checks. It runs the real analysis
// pipeline on a capture file and exercises the same functions that the GUI
// buttons call: alert acknowledgement, report export, PCAP export and the
// SQLite store.
#include "analyze/AnalysisHub.h"
#include "db/Database.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <thread>
#include <vector>

using namespace nsx;

namespace {
int failures = 0;

void check(bool ok, const std::string& what) {
    std::cout << (ok ? "PASS  " : "FAIL  ") << what << "\n";
    if (!ok) ++failures;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: nsx_verify <capture.pcap> <output folder>\n";
        return 2;
    }
    const std::string capture = argv[1];
    const std::filesystem::path out = argv[2];
    std::error_code ec;
    std::filesystem::create_directories(out, ec);
    std::filesystem::remove(out / "verify.db", ec);

    Database db;
    std::string err;
    if (!db.open((out / "verify.db").string(), err)) {
        std::cerr << "database open failed: " << err << "\n";
        return 2;
    }

    size_t activeFlows = 0;
    size_t devices = 0;
    size_t alerts = 0;
    {
        Settings settings;
        AnalysisHub hub(&db, settings);
        if (!hub.startFileAnalysis(capture, err)) {
            std::cerr << "analysis start failed: " << err << "\n";
            return 2;
        }
        for (int i = 0; i < 3000 && hub.fileAnalysisRunning(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));

        const auto state = hub.fileState();
        check(state.done && state.error.empty(), "capture analysis finished without error");
        std::cout << "packets=" << state.packets << " bytes=" << state.bytes << "\n";

        alerts = hub.alerts(500, 0).size();
        activeFlows = hub.flows(2000).size();
        devices = hub.devices(2000).size();
        std::cout << "alerts=" << alerts << " devices=" << devices << " flows=" << activeFlows << "\n";
        check(state.packets > 0, "packets were parsed");
        check(devices > 0, "devices were identified");
        check(activeFlows > 0, "connections are visible after the capture ends");
        check(alerts > 0, "detection produced alerts");

        auto list = hub.alerts(500, 0);
        if (!list.empty()) {
            check(hub.acknowledgeAlert(list[0].id), "alert acknowledged");
            const auto after = hub.alerts(500, 0);
            check(!after.empty() && after[0].acknowledged, "acknowledged flag is visible");
            const std::string text = hub.ai().localExplain(after[0]);
            check(text.find(after[0].ruleId) != std::string::npos, "local explanation names the rule");
            std::cout << "explanation: " << text.substr(0, 120) << "...\n";
        }

        std::vector<std::string> files;
        check(hub.writeReport(out.string(), files, err), "HTML, JSON and CSV report written: " + err);
        check(files.size() == 3, "report contains three files");
        for (const auto& f : files) {
            std::error_code szEc;
            const auto size = std::filesystem::file_size(f, szEc);
            std::cout << "  " << std::filesystem::path(f).filename().string() << " " << size << " bytes\n";
            check(!szEc && size > 500, "report file is not empty");
        }

        const auto exportPath = out / "export.pcap";
        check(hub.exportPackets(exportPath.string(), PacketFilter{}, err), "PCAP export written: " + err);
        std::error_code szEc;
        const auto exportSize = std::filesystem::file_size(exportPath, szEc);
        std::cout << "export.pcap " << exportSize << " bytes\n";
        check(!szEc && exportSize > 24, "exported PCAP has data");
    }

    std::cout << "database alerts=" << db.countAlerts() << " devices=" << db.countDevices()
              << " flows=" << db.countFlows() << "\n";
    check(db.countAlerts() >= alerts, "alerts persisted in SQLite");
    check(db.countDevices() > 0, "devices persisted in SQLite");
    check(db.countFlows() >= activeFlows, "all flows persisted in SQLite");
    db.close();

    std::cout << (failures == 0 ? "RESULT PASS" : "RESULT FAIL") << " failures=" << failures << "\n";
    return failures == 0 ? 0 : 1;
}
