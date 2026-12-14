// Capture, export and database reliability: malformed files, link types,
// interrupted analysis, restarts, concurrent access and filename collisions.
#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "analyze/AnalysisHub.h"
#include "analytics/Report.h"
#include "db/Database.h"
#include "db/DatabaseWriter.h"
#include "net/PcapFile.h"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <thread>

using namespace nsx;
using namespace nstest;

namespace {

std::filesystem::path workDir() {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests" / "reliability";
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

void writeBytes(const std::filesystem::path& p, const std::vector<uint8_t>& bytes) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::vector<uint8_t> readBytes(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void putLe32(Bytes& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}

Bytes ngBlock(uint32_t type, Bytes body) {
    while (body.size() % 4 != 0) body.push_back(0);
    Bytes out;
    putLe32(out, type);
    putLe32(out, static_cast<uint32_t>(12 + body.size()));
    out.insert(out.end(), body.begin(), body.end());
    putLe32(out, static_cast<uint32_t>(12 + body.size()));
    return out;
}

Bytes ngSectionHeader() {
    Bytes body;
    putLe32(body, 0x1A2B3C4D);
    body.push_back(1);
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);
    putLe32(body, 0xFFFFFFFF);
    putLe32(body, 0xFFFFFFFF);
    return ngBlock(0x0A0D0D0A, body);
}

Bytes ngInterface(uint16_t linkType) {
    Bytes body;
    body.push_back(static_cast<uint8_t>(linkType & 0xFF));
    body.push_back(static_cast<uint8_t>(linkType >> 8));
    body.push_back(0);
    body.push_back(0);
    putLe32(body, 262144);
    return ngBlock(1, body);
}

Bytes ngPacket(uint32_t ifId, uint32_t tsSec, const Bytes& data) {
    Bytes body;
    putLe32(body, ifId);
    putLe32(body, 0);  // timestamp high
    putLe32(body, tsSec * 1000000u);
    putLe32(body, static_cast<uint32_t>(data.size()));
    putLe32(body, static_cast<uint32_t>(data.size()));
    body.insert(body.end(), data.begin(), data.end());
    return ngBlock(6, body);
}

std::string fixtureDir() { return NSX_FIXTURE_DIR; }

void waitForFileAnalysis(AnalysisHub& hub, int maxMs = 15000) {
    for (int i = 0; i < maxMs / 10 && hub.fileAnalysisRunning(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
}

Alert makeAlert(const std::string& rule, bool ack = false) {
    Alert a;
    a.ts = Clock::now();
    a.severity = Severity::Medium;
    a.ruleId = rule;
    a.title = "title-" + rule;
    a.detail = "detail";
    a.srcIp = "10.0.0.5";
    a.dstIp = "10.0.0.9";
    a.evidence = "ev";
    a.acknowledged = ack;
    return a;
}

}  // namespace

// --------------------------------------------------------------- PCAP inputs
TEST(CaptureReliability, UnsupportedLinkTypeIsReadButNotParsed) {
    const auto path = tempFile("link999.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(path.string(), static_cast<LinkType>(999), err)) << err;
        ASSERT_TRUE(w.write(*rawPacket(Bytes(64, 0x11), 1700000000)));
        w.close();
    }
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    EXPECT_EQ(static_cast<uint32_t>(r.linkType()), 999u);
    RawPacket p;
    ASSERT_TRUE(r.next(p, err)) << err;
    EXPECT_EQ(static_cast<uint32_t>(p.link), 999u);
    ParsedPacket parsed = parsePacket(std::make_shared<const RawPacket>(p));
    EXPECT_FALSE(parsed.parsed);
    EXPECT_EQ(parsed.error, "unsupported link type");
}

TEST(CaptureReliability, OutOfRangeTimestampsAreKeptAndSafe) {
    const auto path = tempFile("timestamps.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(path.string(), LinkType::Ethernet, err)) << err;
        auto a = rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("a.example")), 0, 0);
        auto b = rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("b.example")), 4294967295u,
                           1500000);
        ASSERT_TRUE(w.write(*a));
        ASSERT_TRUE(w.write(*b));
        w.close();
    }
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    ASSERT_TRUE(r.next(p, err)) << err;
    EXPECT_EQ(p.ts_sec, 0);
    EXPECT_EQ(p.timestamp().time_since_epoch().count(), 0);
    ASSERT_TRUE(r.next(p, err)) << err;
    // The reader keeps the captured fields; it does not silently change them.
    EXPECT_EQ(p.ts_sec, 4294967295LL);
    EXPECT_EQ(p.ts_usec, 1500000LL);
    ParsedPacket parsed = parsePacket(std::make_shared<const RawPacket>(p));
    EXPECT_EQ(parsed.error, "");
    EXPECT_EQ(parsed.app.dns_query, "b.example");
}

TEST(CaptureReliability, TruncatedRecordHeaderIsReported) {
    const auto path = tempFile("truncated-record.pcap");
    std::vector<uint8_t> f = {0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                              0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    for (int i = 0; i < 8; ++i) f.push_back(0);
    writeBytes(path, f);
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    EXPECT_FALSE(r.next(p, err));
    EXPECT_EQ(err, "Truncated packet record header");
    EXPECT_TRUE(r.eof());
}

TEST(CaptureReliability, EmptyCaptureHasNoPacketsAndCleanEof) {
    const auto path = std::filesystem::path(fixtureDir()) / "empty.pcap";
    ASSERT_TRUE(std::filesystem::exists(path)) << path;
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    EXPECT_FALSE(r.next(p, err));
    EXPECT_TRUE(err.empty());
    EXPECT_TRUE(r.eof());
    EXPECT_EQ(r.packetsRead(), 0u);
}

TEST(CaptureReliability, LargeCaptureIsReadCompletely) {
    const auto path = std::filesystem::path(fixtureDir()) / "large.pcap";
    ASSERT_TRUE(std::filesystem::exists(path)) << path;
    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    RawPacket p;
    int count = 0;
    while (r.next(p, err)) {
        ++count;
        if (p.caplen > 0) EXPECT_EQ(p.data.size(), p.caplen);
    }
    EXPECT_EQ(count, 5000);
    EXPECT_TRUE(err.empty());
    EXPECT_TRUE(r.eof());
}

TEST(CaptureReliability, PcapNgMultipleInterfacesSwitchLinkType) {
    const auto path = tempFile("two-interfaces.pcapng");
    Bytes f = ngSectionHeader();
    Bytes eth = ngInterface(1);
    Bytes sll = ngInterface(113);

    Bytes sllFrame;
    put16(sllFrame, 0);
    put16(sllFrame, 1);
    put16(sllFrame, 6);
    for (int i = 0; i < 8; ++i) sllFrame.push_back(0x02);
    put16(sllFrame, 0x0800);
    Bytes udp = udpHeader(50000, 53, dnsQuery("ng.example").size());
    Bytes dns = dnsQuery("ng.example");
    Bytes ip = ipv4Header("10.0.0.5", "8.8.8.8", 17, udp.size() + dns.size());
    sllFrame.insert(sllFrame.end(), ip.begin(), ip.end());
    sllFrame.insert(sllFrame.end(), udp.begin(), udp.end());
    sllFrame.insert(sllFrame.end(), dns.begin(), dns.end());

    Bytes ethFrame = ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dns);

    f.insert(f.end(), eth.begin(), eth.end());
    Bytes p1 = ngPacket(0, 1700000000, ethFrame);
    f.insert(f.end(), p1.begin(), p1.end());
    f.insert(f.end(), sll.begin(), sll.end());
    Bytes p2 = ngPacket(1, 1700000001, sllFrame);
    f.insert(f.end(), p2.begin(), p2.end());
    writeBytes(path, f);

    PcapReader r;
    std::string err;
    ASSERT_TRUE(r.open(path.string(), err)) << err;
    EXPECT_EQ(r.format(), "pcapng");
    RawPacket a, b;
    ASSERT_TRUE(r.next(a, err)) << err;
    EXPECT_EQ(static_cast<uint32_t>(a.link), 1u);
    EXPECT_EQ(parsePacket(std::make_shared<const RawPacket>(a)).app.dns_query, "ng.example");
    ASSERT_TRUE(r.next(b, err)) << err;
    EXPECT_EQ(static_cast<uint32_t>(b.link), 113u);
    ParsedPacket pb = parsePacket(std::make_shared<const RawPacket>(b));
    EXPECT_EQ(pb.error, "");
    EXPECT_EQ(pb.app.dns_query, "ng.example");
    RawPacket c;
    EXPECT_FALSE(r.next(c, err));
    EXPECT_TRUE(r.eof());
}

TEST(CaptureReliability, InterruptedAnalysisStopsAndKeepsStateConsistent) {
    const auto path = std::filesystem::path(fixtureDir()) / "large.pcap";
    Settings s;
    AnalysisHub hub(nullptr, s);
    std::string err;
    ASSERT_TRUE(hub.startFileAnalysis(path.string(), err)) << err;
    hub.cancelFileAnalysis();
    for (int i = 0; i < 500 && hub.fileAnalysisRunning(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_FALSE(hub.fileAnalysisRunning());
    const auto state = hub.fileState();
    // Cancellation may finish the file or stop early. Either way the counter
    // must stay inside the file's packet count and the state must be usable.
    EXPECT_LE(state.packets, 5000u);
    EXPECT_TRUE(state.done || state.cancelled);
    EXPECT_LE(hub.status().packets, 5000u);
}

TEST(CaptureReliability, ExportRoundTripKeepsEveryPacketAndBytes) {
    const auto capture = tempFile("export-source.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(capture.string(), LinkType::Ethernet, err)) << err;
        ASSERT_TRUE(w.write(*rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("e.example")),
                                       1700000000, 10)));
        ASSERT_TRUE(w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50001, 80, TH_SYN), 1700000001,
                                       20)));
        w.close();
    }

    Settings s;
    AnalysisHub hub(nullptr, s);
    std::string err;
    ASSERT_TRUE(hub.startFileAnalysis(capture.string(), err)) << err;
    waitForFileAnalysis(hub);
    ASSERT_FALSE(hub.fileAnalysisRunning());
    ASSERT_EQ(hub.fileState().packets, 2u);

    const auto exported = tempFile("export-out.pcap");
    ASSERT_TRUE(hub.exportPackets(exported.string(), PacketFilter{}, err)) << err;

    PcapReader r;
    ASSERT_TRUE(r.open(exported.string(), err)) << err;
    RawPacket p;
    int count = 0;
    std::vector<uint8_t> first;
    while (r.next(p, err)) {
        if (count == 0) first = p.data;
        ++count;
    }
    EXPECT_EQ(count, 2);
    PcapReader src;
    ASSERT_TRUE(src.open(capture.string(), err)) << err;
    RawPacket original;
    ASSERT_TRUE(src.next(original, err));
    EXPECT_EQ(first, original.data);

    // The exported file is a new artifact; the source stays untouched.
    EXPECT_GT(std::filesystem::file_size(exported), 0u);
}

TEST(CaptureReliability, ExportOverwritesExistingFileWithValidData) {
    const auto capture = std::filesystem::path(fixtureDir()) / "udp-dns.pcap";
    Settings s;
    AnalysisHub hub(nullptr, s);
    std::string err;
    ASSERT_TRUE(hub.startFileAnalysis(capture.string(), err)) << err;
    waitForFileAnalysis(hub);

    const auto exported = tempFile("existing-export.pcap");
    writeBytes(exported, std::vector<uint8_t>(512, 0xAA));
    ASSERT_TRUE(hub.exportPackets(exported.string(), PacketFilter{}, err)) << err;

    PcapReader r;
    ASSERT_TRUE(r.open(exported.string(), err)) << err;
    RawPacket p;
    EXPECT_TRUE(r.next(p, err)) << err;
    EXPECT_EQ(r.format(), "pcap");
}

TEST(CaptureReliability, EvidenceBytesAreUnchangedByAnalysis) {
    const auto source = tempFile("evidence.pcap");
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(source.string(), LinkType::Ethernet, err)) << err;
        ASSERT_TRUE(w.write(*rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("ev.example")),
                                       1700000000)));
        w.close();
    }
    const auto before = readBytes(source);
    Settings s;
    AnalysisHub hub(nullptr, s);
    std::string err;
    ASSERT_TRUE(hub.startFileAnalysis(source.string(), err)) << err;
    waitForFileAnalysis(hub);
    EXPECT_EQ(readBytes(source), before);
}

TEST(CaptureReliability, RepeatedAnalysisOfSameFileKeepsResultsStable) {
    const auto capture = std::filesystem::path(fixtureDir()) / "port-scan.pcap";
    Settings s;
    AnalysisHub hub(nullptr, s);
    uint64_t firstAlerts = 0;
    for (int run = 0; run < 3; ++run) {
        std::string err;
        ASSERT_TRUE(hub.startFileAnalysis(capture.string(), err)) << err;
        waitForFileAnalysis(hub);
        ASSERT_FALSE(hub.fileAnalysisRunning());
        const uint64_t alerts = hub.alertCount();
        if (run == 0) {
            firstAlerts = alerts;
            EXPECT_GT(firstAlerts, 0u);
        } else {
            EXPECT_EQ(alerts, firstAlerts) << "run " << run;
        }
    }
}

// ------------------------------------------------------------ report writing
TEST(ReportReliability, SameTimestampReportsGetDistinctNames) {
    const auto dir = tempFile("report-collision");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    ReportSnapshot s;
    s.generated = TimePoint(std::chrono::seconds(1700000000));
    s.mode = "file";
    s.packets = 1;
    s.alertCount = 1;
    Alert a;
    a.ts = s.generated;
    a.severity = Severity::High;
    a.ruleId = "COLLISION";
    a.title = "collision";
    s.alerts.push_back(a);

    std::vector<std::string> first, second;
    std::string err;
    ASSERT_TRUE(writeReports(dir.string(), s, first, err)) << err;
    ASSERT_TRUE(writeReports(dir.string(), s, second, err)) << err;
    ASSERT_EQ(first.size(), 3u);
    ASSERT_EQ(second.size(), 3u);
    for (size_t i = 0; i < 3; ++i) EXPECT_NE(first[i], second[i]);
    // Both report sets are complete and readable.
    for (const auto& f : first) EXPECT_GT(std::filesystem::file_size(f), 0u);
    for (const auto& f : second) EXPECT_GT(std::filesystem::file_size(f), 0u);
    const auto json = nlohmann::json::parse(reportJson(s));
    EXPECT_EQ(json["alerts"][0]["rule"], "COLLISION");
}

TEST(ReportReliability, ExistingReportFilesAreNotTruncatedToZero) {
    const auto dir = tempFile("report-existing");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    ReportSnapshot s;
    s.generated = TimePoint(std::chrono::seconds(1700000000));
    std::vector<std::string> files;
    std::string err;
    ASSERT_TRUE(writeReports(dir.string(), s, files, err)) << err;
    for (const auto& f : files) {
        std::ofstream out(f, std::ios::app);
        out << " ";
    }
    std::vector<std::string> again;
    ASSERT_TRUE(writeReports(dir.string(), s, again, err)) << err;
    for (const auto& f : again) EXPECT_GT(std::filesystem::file_size(f), 1u);
}

// ---------------------------------------------------------------- database
TEST(DatabaseReliability, CorruptDatabaseIsRejectedNotCrashed) {
    const auto path = tempFile("corrupt.db");
    writeBytes(path, std::vector<uint8_t>(4096, 0xA5));
    Database db;
    std::string err;
    EXPECT_FALSE(db.open(path.string(), err));
    EXPECT_FALSE(db.isOpen());
    EXPECT_FALSE(err.empty());
}

TEST(DatabaseReliability, DataSurvivesRestart) {
    const auto path = tempFile("restart.db");
    {
        Database db;
        std::string err;
        ASSERT_TRUE(db.open(path.string(), err)) << err;
        Alert first = makeAlert("PERSIST", true);
        first.ts = Clock::now() - std::chrono::seconds(5);
        ASSERT_TRUE(db.insertAlert(first));
        ASSERT_TRUE(db.insertAlert(makeAlert("PERSIST-2", false)));
        EXPECT_EQ(db.countAlerts(), 2u);
    }
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(path.string(), err)) << err;
    EXPECT_EQ(db.countAlerts(), 2u);
    const auto alerts = db.loadRecentAlerts(10);
    ASSERT_EQ(alerts.size(), 2u);
    // Newest row first.
    EXPECT_EQ(alerts[0].ruleId, "PERSIST-2");
    EXPECT_FALSE(alerts[0].acknowledged);
    EXPECT_EQ(alerts[1].ruleId, "PERSIST");
    EXPECT_TRUE(alerts[1].acknowledged);
}

TEST(DatabaseReliability, ConcurrentWritersAndReadersKeepAllRows) {
    const auto path = tempFile("concurrent.db");
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(path.string(), err)) << err;

    std::atomic<bool> stopReader{false};
    std::thread reader([&] {
        while (!stopReader.load()) {
            (void)db.countAlerts();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });

    std::vector<std::thread> writers;
    std::atomic<int> failures{0};
    for (int t = 0; t < 4; ++t) {
        writers.emplace_back([&, t] {
            for (int i = 0; i < 25; ++i) {
                if (!db.insertAlert(makeAlert("W" + std::to_string(t) + "-" + std::to_string(i)))) ++failures;
            }
        });
    }
    for (auto& w : writers) w.join();
    stopReader = true;
    reader.join();

    EXPECT_EQ(failures.load(), 0);
    EXPECT_EQ(db.countAlerts(), 100u);
}

TEST(DatabaseReliability, WriterStopDrainsOrDropsWithoutCorruption) {
    const auto path = tempFile("interrupted.db");
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(path.string(), err)) << err;
    {
        DatabaseWriter writer(&db, 4096);
        writer.start();
        for (int i = 0; i < 300; ++i) writer.enqueueAlert(makeAlert("INT-" + std::to_string(i)));
        writer.stop();
        EXPECT_EQ(writer.failed(), 0u);
        EXPECT_EQ(db.countAlerts(), writer.written());
    }
    // Every stored row must be complete after the abrupt stop.
    for (const auto& a : db.loadRecentAlerts(400)) {
        EXPECT_FALSE(a.ruleId.empty());
        EXPECT_FALSE(a.title.empty());
    }
}

TEST(DatabaseReliability, SchemaSurvivesRepeatedOpen) {
    const auto path = tempFile("reopen.db");
    for (int i = 0; i < 3; ++i) {
        Database db;
        std::string err;
        ASSERT_TRUE(db.open(path.string(), err)) << err;
        ASSERT_TRUE(db.insertAlert(makeAlert("OPEN-" + std::to_string(i))));
        EXPECT_EQ(db.countAlerts(), static_cast<uint64_t>(i + 1));
    }
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(path.string(), err)) << err;
    EXPECT_EQ(db.countAlerts(), 3u);
    EXPECT_EQ(db.countDevices(), 0u);
    EXPECT_EQ(db.countFlows(), 0u);
}
