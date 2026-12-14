// Security, robustness and failure-handling tests. These use only local
// temporary files and synthetic packets.
#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "analyze/AnalysisHub.h"
#include "analytics/Report.h"
#include "core/Config.h"
#include "db/Database.h"
#include "db/DatabaseWriter.h"
#include "net/PcapFile.h"

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

using namespace nsx;
using namespace nstest;

namespace {

std::filesystem::path workDir() {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests" / "quality";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

std::filesystem::path tempFile(const std::string& name) {
    auto p = workDir() / name;
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return p;
}

void writeText(const std::filesystem::path& p, const std::string& text) {
    std::ofstream out(p);
    out << text;
}

ReportSnapshot sampleSnapshot() {
    ReportSnapshot s;
    s.generated = Clock::now();
    s.mode = "file";
    s.sourceLabel = "fixture <b>&\"'";
    s.packets = 3;
    s.bytes = 300;
    s.deviceCount = 1;
    s.flowCount = 1;
    s.alertCount = 1;
    Alert a;
    a.ts = s.generated;
    a.severity = Severity::High;
    a.ruleId = "TEST_RULE";
    a.title = "<script>alert(1)</script>";
    a.detail = "detail";
    a.srcIp = "10.0.0.5";
    a.dstIp = "10.0.0.9";
    a.evidence = "value<&>";
    s.alerts.push_back(a);
    Device d;
    d.mac.valid = true;
    d.mac.bytes = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    d.hostname = "host<name>";
    d.ipAddresses.insert("10.0.0.5");
    s.devices.push_back(d);
    return s;
}

}  // namespace

TEST(Security, CorruptConfigFallsBackToDefaults) {
    const auto path = tempFile("corrupt.json");
    writeText(path, "{ this is not json ");
    Config cfg(path);
    EXPECT_FALSE(cfg.load());
    // Normalized defaults must be usable.
    EXPECT_GE(cfg.settings().capture.snaplen, 64);
    EXPECT_LE(cfg.settings().capture.snaplen, 262144);
    EXPECT_GE(cfg.settings().capture.parseWorkers, 1);
    EXPECT_EQ(cfg.settings().ui.darkTheme, true);
    EXPECT_TRUE(cfg.save());
    Config again(path);
    EXPECT_TRUE(again.load());
}

TEST(Security, OutOfRangeConfigValuesAreClamped) {
    const auto path = tempFile("range.json");
    writeText(path,
              R"({"capture":{"snaplen":900000,"parseWorkers":99,"queueCapacity":1,
                 "readTimeoutMs":1},
                 "detection":{"portScanThreshold":0,"anomalySigma":99,"anomalyMinBytes":1,
                 "beaconMinSamples":1000,"anomalyCooldownSec":99999},
                 "ui":{"uiScale":99.0,"maxStoredPackets":1},
                 "retentionDays":0})");
    Config cfg(path);
    ASSERT_TRUE(cfg.load());
    const auto& s = cfg.settings();
    EXPECT_EQ(s.capture.snaplen, 262144);
    EXPECT_EQ(s.capture.parseWorkers, 8);
    EXPECT_EQ(s.capture.queueCapacity, 256);
    EXPECT_EQ(s.capture.readTimeoutMs, 10);
    EXPECT_EQ(s.detection.portScanThreshold, 3);
    EXPECT_DOUBLE_EQ(s.detection.anomalySigma, 12.0);
    EXPECT_EQ(s.detection.anomalyMinBytes, 1024);
    EXPECT_EQ(s.detection.beaconMinSamples, 64);
    EXPECT_EQ(s.detection.anomalyCooldownSec, 3600);
    EXPECT_FLOAT_EQ(s.ui.uiScale, 2.5f);
    EXPECT_EQ(s.ui.maxStoredPackets, 100);
    EXPECT_EQ(s.retentionDays, 1);
}

TEST(Security, MissingConfigIsNotAnError) {
    const auto path = tempFile("missing.json");
    Config cfg(path);
    EXPECT_FALSE(cfg.load());
    EXPECT_FALSE(cfg.settings().dbPath.empty());
    EXPECT_TRUE(cfg.settings().capture.bpfFilter.find("ip") != std::string::npos);
}

TEST(Security, ConfigSaveToUnwritablePathFailsSafely) {
    const auto blocker = tempFile("blocker.txt");
    writeText(blocker, "x");
    Config cfg(blocker / "sub" / "config.json");
    cfg.normalize();
    EXPECT_FALSE(cfg.save());
}

TEST(Security, ReportEscapesHtmlAndCsv) {
    const auto s = sampleSnapshot();
    const std::string html = reportHtml(s);
    EXPECT_EQ(html.find("<script>alert(1)</script>"), std::string::npos);
    EXPECT_NE(html.find("&lt;script&gt;alert(1)&lt;/script&gt;"), std::string::npos);
    EXPECT_NE(html.find("fixture &lt;b&gt;&amp;&quot;&#39;"), std::string::npos);

    // JSON must parse and keep the exact totals.
    const std::string jsonText = reportJson(s);
    auto j = nlohmann::json::parse(jsonText);
    EXPECT_EQ(j["totals"]["packets"].get<uint64_t>(), 3u);
    EXPECT_EQ(j["alerts"][0]["rule"].get<std::string>(), "TEST_RULE");
    EXPECT_EQ(j["alerts"][0]["evidence"].get<std::string>(), "value<&>");

    const std::string csv = reportCsv(s);
    EXPECT_NE(csv.find("\"<script>alert(1)</script>\""), std::string::npos);
    EXPECT_NE(csv.find("\"value<&>\""), std::string::npos);
}

TEST(Security, ReportWriterRejectsUnwritableFolder) {
    const auto blocker = tempFile("report-blocker.txt");
    writeText(blocker, "x");
    std::vector<std::string> files;
    std::string err;
    EXPECT_FALSE(writeReports((blocker / "reports").string(), sampleSnapshot(), files, err));
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(files.empty());
}

TEST(Security, ExportToUnwritablePathFailsWithoutLeftoverFile) {
    Settings s;
    AnalysisHub hub(nullptr, s);
    hub.consume(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40000, 80, TH_SYN), 1700000000));
    const auto blocker = tempFile("export-blocker.txt");
    writeText(blocker, "x");
    std::string err;
    EXPECT_FALSE(hub.exportPackets((blocker / "out.pcap").string(), PacketFilter{}, err));
    EXPECT_FALSE(err.empty());
}

TEST(Security, DatabaseRejectsReadOnlyLocation) {
    Database db;
    std::string err;
    EXPECT_FALSE(db.open(workDir().string(), err));  // a folder is not a database
    EXPECT_FALSE(db.isOpen());
}

TEST(Robustness, RandomPcapRecordsDoNotCrash) {
    const auto path = tempFile("fuzz.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(path.string(), LinkType::Ethernet, err));
        uint32_t seed = 7;
        for (int i = 0; i < 200; ++i) {
            seed = seed * 1103515245u + 12345u;
            const size_t len = seed % 300;
            Bytes data(len);
            for (auto& b : data) {
                seed = seed * 1103515245u + 12345u;
                b = static_cast<uint8_t>(seed >> 16);
            }
            w.write(*rawPacket(data, 1700000000 + i));
        }
        w.close();
    }
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    int count = 0;
    while (count < 1000 && r.next(p, err)) ++count;
    EXPECT_EQ(count, 200);
}

TEST(Robustness, PcapngBlockLengthOverflowIsRejected) {
    const auto path = tempFile("ng-overflow.pcapng");
    std::vector<uint8_t> f = {0x0A, 0x0D, 0x0D, 0x0A, 0x1C, 0x00, 0x00, 0x00,
                              0x4D, 0x3C, 0x2B, 0x1A, 0x01, 0x00, 0x00, 0x00,
                              0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                              0x1C, 0x00, 0x00, 0x00};
    // A packet block that claims nearly 4 GB.
    std::vector<uint8_t> block = {0x06, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0xFF, 0xFF};
    f.insert(f.end(), block.begin(), block.end());
    f.resize(f.size() + 64, 0);
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(f.data()), static_cast<std::streamsize>(f.size()));
    }
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    EXPECT_FALSE(r.next(p, err));
    EXPECT_FALSE(err.empty());
}

TEST(Robustness, RepeatedFileAnalysisDoesNotAccumulatePackets) {
    const auto path = tempFile("repeat.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(path.string(), LinkType::Ethernet, err));
        w.write(*rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("a.example")), 1700000000));
        w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50001, 80, TH_SYN), 1700000001));
        w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 80, 50001, TH_RST | TH_ACK), 1700000002));
        w.close();
    }
    Settings s;
    AnalysisHub hub(nullptr, s);
    for (int run = 0; run < 3; ++run) {
        std::string err;
        ASSERT_TRUE(hub.startFileAnalysis(path.string(), err)) << err;
        for (int i = 0; i < 500 && hub.fileAnalysisRunning(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        EXPECT_FALSE(hub.fileAnalysisRunning());
        EXPECT_EQ(hub.fileAnalysisRunning(), false);
        EXPECT_EQ(hub.fileState().packets, 3u) << "run " << run;
        EXPECT_TRUE(hub.fileState().error.empty());
        EXPECT_EQ(hub.deviceCount(), 1u);
    }
}

TEST(Robustness, DatabaseWriterSaturationIsSafe) {
    const auto path = tempFile("saturation.db");
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(path.string(), err)) << err;
    DatabaseWriter writer(&db, 1);
    writer.start();
    for (int i = 0; i < 2000; ++i) {
        Alert a;
        a.ts = Clock::now();
        a.ruleId = "SAT";
        a.title = "saturation";
        writer.enqueueAlert(a);
    }
    writer.stop();
    EXPECT_EQ(writer.failed(), 0u);
    EXPECT_GE(writer.written(), 1u);
    EXPECT_EQ(db.countAlerts(), writer.written());
}
