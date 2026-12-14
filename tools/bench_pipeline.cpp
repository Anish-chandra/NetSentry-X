// Repeatable performance measurements for the NetSentry X pipeline.
// Writes machine-readable JSON and prints the same values to the console.
// The tool uses only local synthetic fixtures and never touches a network.
#include "analyze/AnalysisHub.h"
#include "db/Database.h"
#include "net/PcapFile.h"
#include "proto/Parsers.h"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>
#include <vector>
#include <windows.h>
#include <psapi.h>

using namespace nsx;
using json = nlohmann::json;
using Steady = std::chrono::steady_clock;

namespace {

double msSince(Steady::time_point t0) {
    return std::chrono::duration<double, std::milli>(Steady::now() - t0).count();
}

uint64_t peakWorkingSetBytes() {
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                                sizeof(pmc))) {
        return static_cast<uint64_t>(pmc.PeakWorkingSetSize);
    }
    return 0;
}

uint64_t currentWorkingSetBytes() {
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                                sizeof(pmc))) {
        return static_cast<uint64_t>(pmc.WorkingSetSize);
    }
    return 0;
}

struct Measurement {
    std::string name;
    std::string unit;
    double value{0};
    double elapsedMs{0};
    uint64_t count{0};
    std::string note;
};

}  // namespace

int main(int argc, char** argv) {
    std::filesystem::path capture = "tests/fixtures/large.pcap";
    std::filesystem::path out = "qa/performance.json";
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--capture" && i + 1 < argc) capture = argv[++i];
        else if (a == "--out" && i + 1 < argc) out = argv[++i];
    }
    std::error_code ec;
    if (!std::filesystem::exists(capture, ec)) {
        std::cerr << "Capture not found: " << capture << "\n";
        return 2;
    }

    std::vector<std::shared_ptr<const RawPacket>> raws;
    {
        PcapReader reader;
        std::string err;
        if (!reader.open(capture.string(), err)) {
            std::cerr << "Cannot open capture: " << err << "\n";
            return 2;
        }
        RawPacket p;
        while (reader.next(p, err)) raws.push_back(std::make_shared<const RawPacket>(p));
        if (!err.empty()) {
            std::cerr << "Reader error: " << err << "\n";
            return 2;
        }
    }
    if (raws.empty()) {
        std::cerr << "Capture has no packets\n";
        return 2;
    }

    std::vector<Measurement> results;
    const size_t total = raws.size();

    // 1. Parser throughput, five passes over all packets.
    {
        const auto t0 = Steady::now();
        uint64_t parsed = 0;
        for (int pass = 0; pass < 5; ++pass) {
            for (const auto& r : raws) {
                ParsedPacket p = parsePacket(r);
                if (p.parsed) ++parsed;
            }
        }
        const double ms = msSince(t0);
        results.push_back({"packet_parse", "packets_per_second", parsed / (ms / 1000.0), ms, parsed,
                           "parsePacket on 5 passes of the large fixture"});
    }

    // 2. Full file analysis through the real hub.
    {
        Settings s;
        AnalysisHub hub(nullptr, s);
        const auto t0 = Steady::now();
        std::string err;
        if (!hub.startFileAnalysis(capture.string(), err)) {
            std::cerr << "Analysis failed: " << err << "\n";
            return 2;
        }
        for (int i = 0; i < 6000 && hub.fileAnalysisRunning(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        const double ms = msSince(t0);
        const auto st = hub.fileState();
        if (!st.done || !st.error.empty()) {
            std::cerr << "Analysis did not finish: " << st.error << "\n";
            return 2;
        }
        results.push_back({"file_analysis", "packets_per_second", st.packets / (ms / 1000.0), ms, st.packets,
                           "PCAP read, parse, devices, flows, rules, behaviour, SQLite writes disabled"});
        results.push_back({"file_analysis_megabytes", "megabytes_per_second", (st.bytes / (1024.0 * 1024.0)) / (ms / 1000.0),
                           ms, st.bytes, "on-wire bytes over wall time"});
    }

    // Prepare parsed packets once for the component loops.
    std::vector<ParsedPacket> parsed;
    parsed.reserve(total);
    for (const auto& r : raws) parsed.push_back(parsePacket(r));

    // 3. Connection tracking: 10 passes.
    {
        ConnectionTracker tracker(400000);
        const auto t0 = Steady::now();
        uint64_t observed = 0;
        for (int pass = 0; pass < 10; ++pass) {
            for (const auto& p : parsed) {
                tracker.observe(p);
                ++observed;
            }
        }
        const double ms = msSince(t0);
        results.push_back({"flow_tracking", "packets_per_second", observed / (ms / 1000.0), ms, observed,
                           "ConnectionTracker::observe, 10 passes"});
    }

    // 4. Detection rules: 10 passes.
    {
        RuleEngine engine(DetectionSettings{});
        const auto t0 = Steady::now();
        uint64_t inspected = 0;
        for (int pass = 0; pass < 10; ++pass) {
            for (const auto& p : parsed) {
                engine.inspect(p, p.ts());
                ++inspected;
            }
        }
        const double ms = msSince(t0);
        results.push_back({"rule_engine", "packets_per_second", inspected / (ms / 1000.0), ms, inspected,
                           "RuleEngine::inspect, 10 passes"});
    }

    // 5. Behaviour baselines: 10 passes.
    {
        BehaviorEngine engine;
        const auto t0 = Steady::now();
        uint64_t observed = 0;
        for (int pass = 0; pass < 10; ++pass) {
            for (const auto& p : parsed) {
                engine.observe(p);
                ++observed;
            }
        }
        const double ms = msSince(t0);
        results.push_back({"behaviour_engine", "packets_per_second", observed / (ms / 1000.0), ms, observed,
                           "BehaviorEngine::observe, 10 passes"});
    }

    // 6. Database flow writes.
    {
        const auto dbPath = std::filesystem::temp_directory_path() / "nsx_bench.db";
        std::filesystem::remove(dbPath, ec);
        Database db;
        std::string err;
        if (!db.open(dbPath.string(), err)) {
            std::cerr << "DB open failed: " << err << "\n";
            return 2;
        }
        std::vector<Flow> flows;
        for (const auto& p : parsed) {
            if (p.l4 && (p.ip_proto == 6 || p.ip_proto == 17)) {
                Flow f;
                f.clientIp = p.src_ip;
                f.serverIp = p.dst_ip;
                f.clientPort = p.src_port;
                f.serverPort = p.dst_port;
                f.proto = p.ip_proto;
                f.start = p.ts();
                f.last = p.ts();
                f.packets = 1;
                flows.push_back(f);
            }
        }
        const auto t0 = Steady::now();
        for (auto& f : flows) db.insertFlow(f);
        const double ms = msSince(t0);
        results.push_back({"database_flow_insert", "rows_per_second", flows.size() / (ms / 1000.0), ms, flows.size(),
                           "SQLite WAL insertFlow, one transaction per row"});
        db.close();
        std::filesystem::remove(dbPath, ec);
        std::filesystem::remove(dbPath.string() + "-wal", ec);
        std::filesystem::remove(dbPath.string() + "-shm", ec);
    }

    // 7. Report generation.
    {
        ReportSnapshot snap;
        snap.generated = Clock::now();
        snap.packets = total;
        snap.bytes = 100000;
        std::vector<std::string> files;
        std::string err;
        Settings s;
        AnalysisHub hub(nullptr, s);
        for (const auto& p : parsed) hub.consume(p);
        snap = hub.buildReportSnapshot();
        const auto t0 = Steady::now();
        for (int i = 0; i < 50; ++i) {
            const std::string html = reportHtml(snap);
            if (html.empty()) return 2;
        }
        const double ms = msSince(t0);
        results.push_back({"report_html", "reports_per_second", 50 / (ms / 1000.0), ms, 50,
                           "50 HTML report builds from the full snapshot"});
    }

    json j;
    j["tool"] = "nsx_bench";
    j["version"] = NSX_VERSION;
    j["capture"] = capture.string();
    j["packets"] = total;
    j["compiler"] = std::to_string(_MSC_VER);
    j["processors"] = static_cast<unsigned>(std::thread::hardware_concurrency());
    j["peakWorkingSetBytes"] = peakWorkingSetBytes();
    j["currentWorkingSetBytes"] = currentWorkingSetBytes();
    j["results"] = json::array();
    std::cout << "capture=" << capture.string() << " packets=" << total
              << " peakWorkingSetBytes=" << peakWorkingSetBytes() << "\n";
    for (const auto& r : results) {
        j["results"].push_back({{"name", r.name},
                                {"unit", r.unit},
                                {"value", r.value},
                                {"elapsedMs", r.elapsedMs},
                                {"count", r.count},
                                {"note", r.note}});
        std::printf("%-26s %12.1f %-20s (%8.1f ms)\n", r.name.c_str(), r.value, r.unit.c_str(), r.elapsedMs);
    }

    std::error_code mk;
    std::filesystem::create_directories(out.parent_path(), mk);
    std::ofstream o(out);
    o << j.dump(2) << "\n";
    std::cout << "wrote " << out.string() << "\n";
    return 0;
}
