#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "analyze/AnalysisHub.h"
#include "analytics/Report.h"
#include "core/Config.h"
#include "db/Database.h"
#include "net/PcapFile.h"

#include <algorithm>
#include <filesystem>
#include <fstream>

using namespace nsx;
using namespace nstest;

namespace {
std::filesystem::path workDir() {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}
}  // namespace

TEST(AnalysisHub, ConsumeUpdatesAllStores) {
    Settings s;
    s.ui.maxStoredPackets = 100;
    AnalysisHub hub(nullptr, s);

    hub.consume(parse(ethernetIpv4Udp("192.168.1.10", "192.168.1.1", 68, 67, dhcpDiscover("workstation")), 1700000000));
    hub.consume(parse(ethernetIpv4Tcp("192.168.1.10", "93.184.216.34", 50000, 443, TH_PSH | TH_ACK,
                                      tlsClientHello("example.com")),
                      1700000001));
    hub.consume(parse(ethernetIpv4Tcp("192.168.1.10", "93.184.216.34", 50001, 80, TH_PSH | TH_ACK,
                                      httpGet("router.local", "/", "curl", "Authorization: Basic YTpi")),
                      1700000002));

    auto st = hub.status();
    EXPECT_EQ(st.packets, 3u);
    EXPECT_GT(st.bytes, 0u);
    EXPECT_EQ(hub.deviceCount(), 1u);
    EXPECT_GE(hub.flowCount(), 2u);
    EXPECT_GE(hub.alertCount(), 1u);  // cleartext credentials

    PacketFilter filter;
    auto packets = hub.recentPackets(10, filter);
    EXPECT_EQ(packets.size(), 3u);
    EXPECT_EQ(packets[0].dst_port, 80u);  // newest first

    PacketFilter onlyTls;
    onlyTls.ipProto = 6;
    onlyTls.text = "sni=example.com";
    auto tlsPackets = hub.recentPackets(10, onlyTls);
    ASSERT_EQ(tlsPackets.size(), 1u);
    EXPECT_EQ(tlsPackets[0].app.tls_sni, "example.com");

    auto devices = hub.devices();
    ASSERT_EQ(devices.size(), 1u);
    EXPECT_EQ(devices[0].hostname, "workstation");

    auto report = hub.buildReportSnapshot();
    EXPECT_EQ(report.packets, 3u);
    EXPECT_FALSE(report.alerts.empty());
    auto html = reportHtml(report);
    EXPECT_NE(html.find("NetSentry X Security Report"), std::string::npos);
    EXPECT_NE(html.find("CLEARTEXT_CREDENTIALS"), std::string::npos);
}

TEST(AnalysisHub, PcapFileAnalysisAndExport) {
    auto dir = workDir();
    auto pcapPath = dir / "integration.pcap";
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(pcapPath.string(), LinkType::Ethernet, err)) << err;
        w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40000, 80, TH_SYN), 1700000000));
        w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40001, 81, TH_SYN), 1700000001));
        w.write(*rawPacket(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40002, 82, TH_SYN), 1700000002));
        w.write(*rawPacket(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 40003, 53, dnsQuery("example.com")), 1700000003));
        w.close();
    }

    Settings s;
    s.detection.portScanThreshold = 3;
    AnalysisHub hub(nullptr, s);
    std::string err;
    ASSERT_TRUE(hub.startFileAnalysis(pcapPath.string(), err)) << err;
    for (int i = 0; i < 500 && hub.fileAnalysisRunning(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    auto state = hub.fileState();
    EXPECT_TRUE(state.done);
    EXPECT_FALSE(state.running);
    EXPECT_EQ(state.packets, 4u);
    EXPECT_TRUE(state.error.empty()) << state.error;
    EXPECT_GE(hub.alertCount(), 1u);

    auto exportPath = dir / "export.pcap";
    PacketFilter filter;
    filter.ipProto = 17;
    ASSERT_TRUE(hub.exportPackets(exportPath.string(), filter, err)) << err;
    PcapReader reader;
    ASSERT_TRUE(reader.open(exportPath.string(), err)) << err;
    RawPacket raw;
    int count = 0;
    while (reader.next(raw, err)) ++count;
    EXPECT_EQ(count, 1);

    PacketFilter none;
    none.text = "nothing-matches-this-string";
    EXPECT_FALSE(hub.exportPackets((dir / "empty.pcap").string(), none, err));
    EXPECT_FALSE(err.empty());
}

TEST(AnalysisHub, ReportFilesAreWritten) {
    Settings s;
    AnalysisHub hub(nullptr, s);
    hub.consume(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40000, 23, TH_SYN), 1700000000));
    std::vector<std::string> files;
    std::string err;
    ASSERT_TRUE(hub.writeReport(workDir().string(), files, err)) << err;
    ASSERT_EQ(files.size(), 3u);
    for (const auto& f : files) {
        EXPECT_TRUE(std::filesystem::exists(f));
        EXPECT_GT(std::filesystem::file_size(f), 100u);
    }
    EXPECT_NE(files[0].find(".html"), std::string::npos);

    std::ifstream jsonIn(files[1]);
    std::string json((std::istreambuf_iterator<char>(jsonIn)), std::istreambuf_iterator<char>());
    EXPECT_NE(json.find("\"version\""), std::string::npos);
    EXPECT_NE(json.find(NSX_VERSION), std::string::npos);
    EXPECT_NE(json.find("\"packets\""), std::string::npos);

    std::ifstream csvIn(files[2]);
    std::string csv((std::istreambuf_iterator<char>(csvIn)), std::istreambuf_iterator<char>());
    EXPECT_EQ(csv.rfind("type,time,severity,rule,title,source,destination,evidence", 0), 0u);
}

TEST(AnalysisHub, AlertAcknowledgedAndExplained) {
    Settings s;
    AnalysisHub hub(nullptr, s);
    hub.consume(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 40000, 80, TH_PSH | TH_ACK,
                                      httpGet("router.local", "/", "curl", "Authorization: Basic YTpi")),
                      1700000000));
    auto alerts = hub.alerts(10, 0);
    ASSERT_FALSE(alerts.empty());
    EXPECT_FALSE(alerts[0].acknowledged);
    EXPECT_TRUE(hub.acknowledgeAlert(alerts[0].id));
    auto after = hub.alerts(10, 0);
    ASSERT_FALSE(after.empty());
    EXPECT_TRUE(after[0].acknowledged);
    EXPECT_FALSE(hub.acknowledgeAlert(999999));
    auto text = hub.ai().localExplain(after[0]);
    EXPECT_NE(text.find(after[0].ruleId), std::string::npos);
}

TEST(AnalysisHub, DhcpAndDnsIdentifyDevices) {
    Settings s;
    AnalysisHub hub(nullptr, s);
    // The server acknowledges a client address. The frame comes from the server
    // MAC, so the chaddr and yiaddr fields must bind the client device.
    hub.consume(parse(ethernetIpv4Udp("192.168.1.1", "255.255.255.255", 67, 68,
                                      dhcpAck({0x02, 0x11, 0x22, 0x33, 0x44, 0xAA}, "192.168.1.50", "desk-9")),
                      1700000001));
    // DNS answer names the client that asked.
    hub.consume(parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("intranet.example")), 1700000002));
    hub.consume(parse(ethernetIpv4Udp("8.8.8.8", "10.0.0.5", 53, 50000,
                                      dnsResponseA("intranet.example", "10.0.0.5")),
                      1700000003));

    auto devs = hub.devices();
    auto dhcpClient = std::find_if(devs.begin(), devs.end(), [](const Device& d) {
        return d.mac.str() == "02:11:22:33:44:aa" && d.ipAddresses.count("192.168.1.50");
    });
    ASSERT_NE(dhcpClient, devs.end());
    EXPECT_EQ(dhcpClient->hostname, "desk-9");

    auto dnsClient = std::find_if(devs.begin(), devs.end(), [](const Device& d) {
        return d.ipAddresses.count("10.0.0.5") == 1;
    });
    ASSERT_NE(dnsClient, devs.end());
    EXPECT_EQ(dnsClient->hostname, "intranet.example");
}

TEST(AnalysisHub, FinishedFlowsArePersistedIncludingSinglePacket) {
    auto dir = workDir();
    auto pcapPath = dir / "flows_persist.pcap";
    {
        PcapWriter w;
        std::string err;
        ASSERT_TRUE(w.open(pcapPath.string(), LinkType::Ethernet, err)) << err;
        // One short-lived SYN, plus a two-packet TCP exchange.
        w.write(*rawPacket(ethernetIpv4Tcp("10.1.0.5", "10.1.0.9", 40000, 22, TH_SYN), 1700000000));
        w.write(*rawPacket(ethernetIpv4Tcp("10.1.0.5", "10.1.0.9", 40001, 443, TH_SYN), 1700000001));
        w.write(*rawPacket(ethernetIpv4Tcp("10.1.0.5", "10.1.0.9", 40001, 443, TH_PSH | TH_ACK), 1700000002));
        w.close();
    }
    const std::string dbFile = (dir / "flows_persist.db").string();
    std::error_code ec;
    std::filesystem::remove(dbFile, ec);
    {
        Database db;
        std::string err;
        ASSERT_TRUE(db.open(dbFile, err)) << err;
        Settings s;
        AnalysisHub hub(&db, s);
        ASSERT_TRUE(hub.startFileAnalysis(pcapPath.string(), err)) << err;
        for (int i = 0; i < 500 && hub.fileAnalysisRunning(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        EXPECT_FALSE(hub.fileAnalysisRunning());
    }
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbFile, err)) << err;
    EXPECT_EQ(db.countFlows(), 2u);
}

TEST(Config, NewDetectionThresholdsPersist) {
    auto path = workDir() / "config_roundtrip.json";
    std::error_code ec;
    std::filesystem::remove(path, ec);
    {
        Config cfg(path);
        cfg.settings().detection.anomalySigma = 6.5;
        cfg.settings().detection.anomalyMinBytes = 4096;
        cfg.settings().detection.baselineWarmupSamples = 25;
        cfg.settings().detection.newDestinationAfterPackets = 77;
        cfg.settings().detection.beaconMinSamples = 9;
        cfg.settings().detection.beaconMaxJitterPercent = 8.5;
        cfg.settings().detection.anomalyCooldownSec = 120;
        cfg.settings().ui.uiScale = 1.25f;
        ASSERT_TRUE(cfg.save());
    }
    Config loaded(path);
    ASSERT_TRUE(loaded.load());
    EXPECT_DOUBLE_EQ(loaded.settings().detection.anomalySigma, 6.5);
    EXPECT_EQ(loaded.settings().detection.anomalyMinBytes, 4096);
    EXPECT_EQ(loaded.settings().detection.baselineWarmupSamples, 25);
    EXPECT_EQ(loaded.settings().detection.newDestinationAfterPackets, 77);
    EXPECT_EQ(loaded.settings().detection.beaconMinSamples, 9);
    EXPECT_DOUBLE_EQ(loaded.settings().detection.beaconMaxJitterPercent, 8.5);
    EXPECT_EQ(loaded.settings().detection.anomalyCooldownSec, 120);
    EXPECT_FLOAT_EQ(loaded.settings().ui.uiScale, 1.25f);
}

TEST(AiAssistant, LocalExplanationNeedsNoNetwork) {
    AiSettings cfg;
    cfg.enabled = false;
    AiAssistant ai;
    ai.configure(cfg);
    EXPECT_FALSE(ai.remoteConfigured());

    Alert a;
    a.ts = Clock::now();
    a.severity = Severity::High;
    a.ruleId = "PORT_SCAN";
    a.title = "Vertical port scan detected";
    a.detail = "10.0.0.66 scanned 20 ports";
    a.srcIp = "10.0.0.66";
    a.dstIp = "10.0.0.9";
    auto text = ai.localExplain(a);
    EXPECT_NE(text.find("PORT_SCAN"), std::string::npos);
    EXPECT_NE(text.find("No data left this computer"), std::string::npos);

    ai.explainAsync(a);
    auto result = ai.lastResult();
    EXPECT_TRUE(result.ok);
    EXPECT_EQ(result.source, "local");
    EXPECT_FALSE(result.text.empty());
}
