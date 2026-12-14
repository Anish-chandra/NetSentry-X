#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "behavior/BehaviorEngine.h"
#include "intel/DeviceTable.h"
#include "intel/ConnectionTracker.h"
#include "intel/Fingerprint.h"

#include <algorithm>

using namespace nsx;
using namespace nstest;

TEST(BehaviorEngine, BeaconingDetected) {
    BehaviorEngine engine;
    int64_t base = 1700000000;
    for (int i = 0; i < 8; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.20", "203.0.113.9", 45000, 8443, TH_SYN), base + i * 60);
        engine.observe(pkt);
    }
    auto anomalies = engine.anomalies();
    ASSERT_FALSE(anomalies.empty());
    bool beacon = std::any_of(anomalies.begin(), anomalies.end(),
                              [](const BehaviorAnomaly& a) { return a.kind == "beaconing"; });
    EXPECT_TRUE(beacon);
    auto hosts = engine.hosts();
    ASSERT_EQ(hosts.size(), 1u);
    EXPECT_EQ(hosts[0].host, "10.0.0.20");
    EXPECT_GT(hosts[0].totalBytes, 0u);
}

TEST(BehaviorEngine, IrregularTrafficIsNotBeaconing) {
    BehaviorEngine engine;
    int64_t base = 1700000000;
    int offsets[] = {0, 5, 90, 120, 400, 401, 900, 1500};
    for (int i = 0; i < 8; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.21", "203.0.113.10", 45001, 443, TH_SYN), base + offsets[i]);
        engine.observe(pkt);
    }
    for (const auto& a : engine.anomalies()) {
        EXPECT_NE(a.kind, "beaconing");
    }
}

TEST(BehaviorEngine, NewDestinationRecorded) {
    BehaviorEngine engine;
    for (int i = 0; i < 220; ++i) {
        auto pkt = parse(ethernetIpv4Udp("10.0.0.22", "10.0.0.1", 50000, 9999, Bytes(10, 1)), 1700000000 + i / 50);
        engine.observe(pkt);
    }
    auto pkt = parse(ethernetIpv4Udp("10.0.0.22", "10.0.0.250", 50000, 9999, Bytes(10, 1)), 1700000010);
    engine.observe(pkt);
    auto anomalies = engine.anomalies();
    bool found = std::any_of(anomalies.begin(), anomalies.end(), [](const BehaviorAnomaly& a) {
        return a.kind == "new_destination" && a.detail.find("10.0.0.250") != std::string::npos;
    });
    EXPECT_TRUE(found);
}

TEST(BehaviorEngine, TakeNewAnomaliesDrains) {
    BehaviorEngine engine;
    int64_t base = 1700000000;
    for (int i = 0; i < 8; ++i) {
        engine.observe(parse(ethernetIpv4Tcp("10.0.0.23", "198.51.100.4", 45002, 4444, TH_SYN), base + i * 30));
    }
    auto first = engine.takeNewAnomalies();
    auto second = engine.takeNewAnomalies();
    EXPECT_FALSE(first.empty());
    EXPECT_TRUE(second.empty());
    engine.reset();
    EXPECT_EQ(engine.hostCount(), 0u);
}

TEST(DeviceTable, LearnsDevicesAndMacChanges) {
    DeviceTable table({});
    auto p1 = parse(ethernetIpv4Tcp("192.168.1.20", "8.8.8.8", 40000, 53, TH_SYN));
    auto obs1 = table.observe(p1);
    EXPECT_TRUE(obs1.newDevice);
    EXPECT_FALSE(obs1.macChangedForKnownIp);
    EXPECT_EQ(table.size(), 1u);

    auto devs = table.snapshot();
    ASSERT_EQ(devs.size(), 1u);
    EXPECT_TRUE(devs[0].ipAddresses.count("192.168.1.20") == 1);
    EXPECT_FALSE(devs[0].vendor.empty());
    EXPECT_EQ(devs[0].osGuess, "Linux / Android");  // builder sends TTL 64 with window 64240

    // Same IP from a different MAC address.
    Bytes other = ethernetIpv4Tcp("192.168.1.20", "8.8.8.8", 40001, 53, TH_SYN);
    other[6] = 0xAA;  // change source MAC byte
    auto p2 = parse(other);
    auto obs2 = table.observe(p2);
    EXPECT_TRUE(obs2.macChangedForKnownIp);
    EXPECT_EQ(table.size(), 2u);
}

TEST(DeviceTable, DhcpAckBindsClientAddress) {
    DeviceTable table({});
    // The ACK comes from the server MAC but names the client MAC and its address.
    auto pkt = parse(ethernetIpv4Udp("192.168.1.1", "255.255.255.255", 67, 68,
                                     dhcpAck({0x02, 0x11, 0x22, 0x33, 0x44, 0xAA}, "192.168.1.50", "laptop-7")));
    EXPECT_EQ(pkt.app.dhcp_type, "ACK");
    EXPECT_EQ(pkt.app.dhcp_client_mac, "02:11:22:33:44:aa");
    EXPECT_EQ(pkt.app.dhcp_yiaddr, "192.168.1.50");
    table.observe(pkt);
    table.noteDhcp(pkt.app.dhcp_client_mac, pkt.app.dhcp_yiaddr, pkt.app.dhcp_hostname, pkt.app.dhcp_vendor);
    auto devs = table.snapshot();
    ASSERT_GE(devs.size(), 2u);
    auto client = std::find_if(devs.begin(), devs.end(),
                               [](const Device& d) { return d.mac.str() == "02:11:22:33:44:aa"; });
    ASSERT_NE(client, devs.end());
    EXPECT_EQ(client->hostname, "laptop-7");
    EXPECT_TRUE(client->ipAddresses.count("192.168.1.50") == 1);
    // The server must not take the client hostname from the ACK.
    auto server = std::find_if(devs.begin(), devs.end(),
                               [](const Device& d) { return d.mac.str() == "02:11:22:33:44:01"; });
    ASSERT_NE(server, devs.end());
    EXPECT_TRUE(server->hostname.empty());
}

TEST(DeviceTable, DhcpHostnameAndClear) {
    DeviceTable table({});
    auto pkt = parse(ethernetIpv4Udp("0.0.0.0", "255.255.255.255", 68, 67, dhcpDiscover("desk-42")));
    table.observe(pkt);
    auto devs = table.snapshot();
    ASSERT_EQ(devs.size(), 1u);
    EXPECT_EQ(devs[0].hostname, "desk-42");
    table.clear();
    EXPECT_EQ(table.size(), 0u);
}

TEST(ConnectionTracker, BidirectionalFlowAccounting) {
    ConnectionTracker tracker;
    int64_t base = 1700000000;
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_SYN, {}, 64240, 64, true), base));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 443, 50000, TH_SYN | TH_ACK, {}, 64240, 64, true),
                          base + 1));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_ACK), base + 2));
    auto flows = tracker.snapshot();
    ASSERT_EQ(flows.size(), 1u);
    EXPECT_EQ(flows[0].clientIp.str(), "10.0.0.5");
    EXPECT_EQ(flows[0].serverIp.str(), "10.0.0.9");
    EXPECT_EQ(flows[0].clientPort, 50000u);
    EXPECT_EQ(flows[0].serverPort, 443u);
    EXPECT_EQ(flows[0].packets, 3u);
    EXPECT_TRUE(flows[0].established);
    EXPECT_GT(flows[0].bytesClient, 0u);
    EXPECT_GT(flows[0].bytesServer, 0u);
    EXPECT_EQ(flows[0].stateLabel(), "established");
}

TEST(ConnectionTracker, ProtocolSpecificTimeouts) {
    ConnectionTracker tracker;
    int64_t base = 1700000000;
    // A complete DNS exchange over UDP.
    tracker.observe(parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 5000, 53, dnsQuery("x.example")), base));
    tracker.observe(parse(ethernetIpv4Udp("8.8.8.8", "10.0.0.5", 53, 5000, dnsResponseA("x.example", "93.184.216.34")),
                          base + 1));
    // An established TCP flow.
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_SYN), base));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 443, 50000, TH_SYN | TH_ACK), base + 1));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_ACK), base + 2));
    EXPECT_EQ(tracker.size(), 2u);

    // UDP limit is 60 seconds: the DNS flow goes, the TCP flow stays.
    tracker.expire(TimePoint(std::chrono::seconds(base + 63)));
    EXPECT_EQ(tracker.size(), 1u);
    auto closed = tracker.drainClosed();
    ASSERT_EQ(closed.size(), 1u);
    EXPECT_EQ(closed[0].proto, 17u);
    EXPECT_EQ(closed[0].packets, 2u);

    // The established TCP flow lives until its 300 second limit.
    tracker.expire(TimePoint(std::chrono::seconds(base + 200)));
    EXPECT_EQ(tracker.size(), 1u);
    tracker.expire(TimePoint(std::chrono::seconds(base + 305)));
    EXPECT_EQ(tracker.size(), 0u);
    closed = tracker.drainClosed();
    ASSERT_EQ(closed.size(), 1u);
    EXPECT_EQ(closed[0].proto, 6u);
}

TEST(ConnectionTracker, SinglePacketFlowIsKeptAtSessionEnd) {
    ConnectionTracker tracker;
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.7", "10.0.0.9", 41000, 22, TH_SYN), 1700000000));
    EXPECT_EQ(tracker.size(), 1u);
    tracker.flush();
    EXPECT_EQ(tracker.size(), 0u);
    auto closed = tracker.drainClosed();
    ASSERT_EQ(closed.size(), 1u);
    EXPECT_EQ(closed[0].packets, 1u);
    EXPECT_TRUE(closed[0].shortLived());
    EXPECT_EQ(closed[0].serverPort, 22u);
    EXPECT_EQ(closed[0].stateLabel(), "syn-sent");
}

TEST(ConnectionTracker, FinAndResetStates) {
    ConnectionTracker tracker;
    int64_t base = 1700000000;
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 80, TH_SYN), base));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 80, 50000, TH_SYN | TH_ACK), base + 1));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 80, TH_ACK), base + 2));
    EXPECT_EQ(tracker.snapshot()[0].stateLabel(), "established");
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 80, TH_FIN | TH_ACK), base + 3));
    EXPECT_EQ(tracker.snapshot()[0].stateLabel(), "fin-wait");
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 80, 50000, TH_FIN | TH_ACK), base + 4));
    auto flows = tracker.snapshot();
    ASSERT_EQ(flows.size(), 1u);
    EXPECT_TRUE(flows[0].closed);
    EXPECT_EQ(flows[0].stateLabel(), "closed");
    EXPECT_EQ(flows[0].packetsClient, 3u);
    EXPECT_EQ(flows[0].packetsServer, 2u);

    tracker.clear();
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50001, 80, TH_SYN), base));
    tracker.observe(parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 80, 50001, TH_RST | TH_ACK), base + 1));
    flows = tracker.snapshot();
    ASSERT_EQ(flows.size(), 1u);
    EXPECT_EQ(flows[0].stateLabel(), "reset");
}

TEST(ConnectionTracker, MidStreamFlowUsesWellKnownPort) {
    ConnectionTracker tracker;
    // No handshake seen: the server side must still be port 53.
    tracker.observe(parse(ethernetIpv4Udp("8.8.8.8", "10.0.0.5", 53, 51000, dnsResponseA("a.example", "1.2.3.4")),
                          1700000000));
    auto flows = tracker.snapshot();
    ASSERT_EQ(flows.size(), 1u);
    EXPECT_EQ(flows[0].clientIp.str(), "10.0.0.5");
    EXPECT_EQ(flows[0].serverIp.str(), "8.8.8.8");
    EXPECT_EQ(flows[0].clientPort, 51000u);
    EXPECT_EQ(flows[0].serverPort, 53u);
}

TEST(ConnectionTracker, ReapRemovesIdleFlows) {
    ConnectionTracker tracker;
    int64_t base = 1700000000;
    tracker.observe(parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 5000, 53, dnsQuery("x.example")), base));
    tracker.observe(parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 5000, 53, dnsQuery("y.example")), base + 1));
    EXPECT_EQ(tracker.size(), 1u);
    tracker.reap(TimePoint(std::chrono::seconds(base + 1000)), 300);
    EXPECT_EQ(tracker.size(), 0u);
    auto closed = tracker.drainClosed();
    ASSERT_EQ(closed.size(), 1u);
    EXPECT_EQ(closed[0].packets, 2u);
    EXPECT_TRUE(tracker.drainClosed().empty());
}

TEST(BehaviorEngine, ConfigurableThresholdsAndWarmup) {
    DetectionSettings strict;
    strict.anomalyMinBytes = 10000000;  // 10 MB/s minimum
    strict.baselineWarmupSamples = 3;
    BehaviorEngine engine;
    engine.configure(strict);
    int64_t base = 1700000000;
    // Small baseline then one large burst.
    for (int i = 0; i < 20; ++i) {
        engine.observe(parse(ethernetIpv4Udp("10.0.0.30", "10.0.0.1", 5000, 9999, Bytes(200, 7)), base + i));
    }
    engine.observe(parse(ethernetIpv4Udp("10.0.0.30", "10.0.0.1", 5000, 9999, Bytes(60000, 9)), base + 21));
    engine.advance(TimePoint(std::chrono::seconds(base + 22)));
    for (const auto& a : engine.anomalies()) EXPECT_NE(a.kind, "traffic_spike");

    // A low minimum and a low sigma let the same burst through with evidence.
    DetectionSettings loose;
    loose.anomalyMinBytes = 1024;
    loose.anomalySigma = 1.5;
    loose.baselineWarmupSamples = 3;
    BehaviorEngine second;
    second.configure(loose);
    for (int i = 0; i < 20; ++i) {
        second.observe(parse(ethernetIpv4Udp("10.0.0.31", "10.0.0.1", 5000, 9999, Bytes(200, 7)), base + i));
    }
    second.observe(parse(ethernetIpv4Udp("10.0.0.31", "10.0.0.1", 5000, 9999, Bytes(60000, 9)), base + 21));
    second.advance(TimePoint(std::chrono::seconds(base + 22)));
    auto spikes = second.anomalies();
    bool found = false;
    for (const auto& a : spikes) {
        if (a.kind == "traffic_spike") {
            found = true;
            EXPECT_NE(a.detail.find("threshold"), std::string::npos);
            EXPECT_NE(a.detail.find("baseline"), std::string::npos);
        }
    }
    EXPECT_TRUE(found);
}

TEST(BehaviorEngine, CooldownSuppressesRepeatAlerts) {
    DetectionSettings s;
    s.anomalyMinBytes = 1024;
    s.anomalySigma = 1.5;
    s.baselineWarmupSamples = 3;
    s.anomalyCooldownSec = 60;
    BehaviorEngine engine;
    engine.configure(s);
    int64_t base = 1700000000;
    for (int i = 0; i < 20; ++i) {
        engine.observe(parse(ethernetIpv4Udp("10.0.0.32", "10.0.0.1", 5000, 9999, Bytes(200, 7)), base + i));
    }
    engine.observe(parse(ethernetIpv4Udp("10.0.0.32", "10.0.0.1", 5000, 9999, Bytes(60000, 9)), base + 21));
    engine.observe(parse(ethernetIpv4Udp("10.0.0.32", "10.0.0.1", 5000, 9999, Bytes(60000, 9)), base + 22));
    int spikes = 0;
    for (const auto& a : engine.anomalies()) {
        if (a.kind == "traffic_spike") ++spikes;
    }
    EXPECT_EQ(spikes, 1);
}

TEST(BehaviorEngine, SessionHistoryIsKeptAcrossReset) {
    BehaviorEngine engine;
    engine.observe(parse(ethernetIpv4Udp("10.0.0.33", "10.0.0.1", 5000, 9999, Bytes(100, 1)), 1700000000));
    engine.advance(TimePoint(std::chrono::seconds(1700000002)));
    auto summary = engine.currentSummary();
    EXPECT_EQ(summary.hosts, 1u);
    EXPECT_GT(summary.totalBytes, 0u);
    engine.reset();
    auto previous = engine.previousSession();
    EXPECT_EQ(previous.hosts, 1u);
    EXPECT_EQ(previous.totalBytes, summary.totalBytes);
    EXPECT_EQ(engine.currentSummary().hosts, 0u);
    EXPECT_EQ(engine.hostCount(), 0u);
}

TEST(Fingerprint, OsGuess) {
    EXPECT_EQ(guessOs({64, 64240, 1460, 8}), "Linux / Android");
    EXPECT_EQ(guessOs({128, 65535, 1460, 8}), "Windows");
    EXPECT_EQ(guessOs({255, 4128, 1460, 0}), "Network device (Cisco/embedded)");
    EXPECT_EQ(guessOs({0, 0, 0, 0}), "Unknown");
    EXPECT_FALSE(describeFingerprint({128, 65535, 1460, 8}).empty());
}
