#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "detect/RuleEngine.h"

#include <algorithm>

using namespace nsx;
using namespace nstest;

namespace {
bool hasRule(const std::vector<AlertDraft>& alerts, const std::string& id) {
    return std::any_of(alerts.begin(), alerts.end(), [&](const AlertDraft& a) { return a.ruleId == id; });
}

std::string longDnsLabel() {
    return "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678.exfil.example.com";
}
}  // namespace

TEST(RuleEngine, PortScanTriggersOnce) {
    DetectionSettings s;
    s.portScanThreshold = 10;
    s.portScanWindowSec = 10;
    RuleEngine e(s);
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 14; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.66", "10.0.0.9", static_cast<uint16_t>(40000 + i), static_cast<uint16_t>(100 + i), TH_SYN));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    ASSERT_TRUE(hasRule(got, "PORT_SCAN"));
    int count = static_cast<int>(std::count_if(got.begin(), got.end(),
                                               [](const AlertDraft& a) { return a.ruleId == "PORT_SCAN"; }));
    EXPECT_EQ(count, 1) << "cooldown must suppress duplicate port scan alerts";
    EXPECT_EQ(got.front().srcIp, "10.0.0.66");
}

TEST(RuleEngine, LowThresholdNotTriggeredByFewPorts) {
    DetectionSettings s;
    s.portScanThreshold = 10;
    RuleEngine e(s);
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 5; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.67", "10.0.0.9", static_cast<uint16_t>(41000 + i), static_cast<uint16_t>(100 + i), TH_SYN));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    EXPECT_FALSE(hasRule(got, "PORT_SCAN"));
}

TEST(RuleEngine, RepeatedPortIsNotAScan) {
    DetectionSettings s;
    s.portScanThreshold = 5;
    RuleEngine e(s);
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 20; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.68", "10.0.0.9", static_cast<uint16_t>(42000 + i), 443, TH_SYN));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    EXPECT_FALSE(hasRule(got, "PORT_SCAN"));
}

TEST(RuleEngine, ArpSpoofOnMacChange) {
    RuleEngine e(DetectionSettings{});
    TimePoint now = Clock::now();
    auto first = parse(arpPacket(2, macBytes(0x01), "192.168.1.1", "192.168.1.10"));
    auto second = parse(arpPacket(2, macBytes(0x02), "192.168.1.1", "192.168.1.10"));
    auto a1 = e.inspect(first, now);
    EXPECT_FALSE(hasRule(a1, "ARP_SPOOF"));
    auto a2 = e.inspect(second, now);
    ASSERT_TRUE(hasRule(a2, "ARP_SPOOF"));
    EXPECT_EQ(a2.front().srcIp, "192.168.1.1");
    EXPECT_NE(a2.front().evidence.find(std::string("02:11:22:33:44:02")), std::string::npos);
}

TEST(RuleEngine, SynFlood) {
    RuleEngine e(DetectionSettings{});
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 210; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("172.16.0.9", "10.0.0.9", 30000 + (i % 1000), 443, TH_SYN));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    EXPECT_TRUE(hasRule(got, "SYN_FLOOD"));
}

TEST(RuleEngine, CleartextCredentialRule) {
    RuleEngine e(DetectionSettings{});
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.1", 50000, 80, TH_PSH | TH_ACK,
                                     httpGet("router.local", "/", "curl", "Authorization: Basic dXNlcjpwYXNz")));
    auto got = e.inspect(pkt, Clock::now());
    ASSERT_TRUE(hasRule(got, "CLEARTEXT_CREDENTIALS"));
}

TEST(RuleEngine, WeakTlsRule) {
    RuleEngine e(DetectionSettings{});
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50001, 443, TH_PSH | TH_ACK,
                                     tlsClientHello("old.example.com", 0x0301)));
    auto got = e.inspect(pkt, Clock::now());
    ASSERT_TRUE(hasRule(got, "WEAK_TLS"));
}

TEST(RuleEngine, BlocklistMatch) {
    DetectionSettings s;
    s.blocklistCidrs = {"10.9.0.0/16", "192.0.2.7"};
    RuleEngine e(s);
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.5", "10.9.7.3", 50002, 443, TH_SYN));
    auto got = e.inspect(pkt, Clock::now());
    ASSERT_TRUE(hasRule(got, "BLOCKLIST_DEST"));

    auto outside = parse(ethernetIpv4Tcp("10.0.0.5", "10.8.7.3", 50003, 443, TH_SYN));
    auto got2 = e.inspect(outside, Clock::now());
    EXPECT_FALSE(hasRule(got2, "BLOCKLIST_DEST"));
}

TEST(RuleEngine, DnsTunnelHeuristic) {
    EXPECT_TRUE(looksLikeDnsTunnel(longDnsLabel()));
    EXPECT_FALSE(looksLikeDnsTunnel("www.example.com"));

    RuleEngine e(DetectionSettings{});
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 4; ++i) {
        auto pkt = parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery(longDnsLabel())));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    EXPECT_TRUE(hasRule(got, "DNS_TUNNEL"));
}

TEST(RuleEngine, DgaHeuristic) {
    EXPECT_TRUE(looksLikeDgaDomain("xkqzrtwplmnbv.com"));
    EXPECT_TRUE(looksLikeDgaDomain("a8f3k2l9x7q4.com"));
    EXPECT_FALSE(looksLikeDgaDomain("microsoft.com"));
    EXPECT_FALSE(looksLikeDgaDomain("intranet.local"));
}

TEST(RuleEngine, EntropyValues) {
    EXPECT_DOUBLE_EQ(shannonEntropy("aaaa"), 0.0);
    EXPECT_NEAR(shannonEntropy("ab"), 1.0, 1e-9);
    EXPECT_NEAR(shannonEntropy("abcd"), 2.0, 1e-9);
    EXPECT_GT(shannonEntropy("q8Zx7wQ2mN5vK3"), 3.5);
}

TEST(RuleEngine, MalformedPacketAlert) {
    RuleEngine e(DetectionSettings{});
    Bytes tiny = {0x00, 0x01};
    auto pkt = parse(tiny);
    auto got = e.inspect(pkt, Clock::now());
    EXPECT_TRUE(hasRule(got, "MALFORMED_PACKET"));
}

TEST(RuleEngine, RiskyPortAlert) {
    DetectionSettings s;
    s.riskyPortsList = {"23"};
    RuleEngine e(s);
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.1", 50500, 23, TH_SYN));
    auto got = e.inspect(pkt, Clock::now());
    EXPECT_TRUE(hasRule(got, "RISKY_PORT"));
}

TEST(RuleEngine, DisabledRulesStayQuiet) {
    DetectionSettings s;
    s.portScan = false;
    s.arpSpoof = false;
    s.synFlood = false;
    s.cleartextCredentials = false;
    s.riskyPorts = false;
    s.dnsTunnel = false;
    s.dgaDomains = false;
    s.icmpFlood = false;
    s.dhcpAnomaly = false;
    s.weakTls = false;
    s.blacklist = false;
    RuleEngine e(s);
    TimePoint now = Clock::now();
    std::vector<AlertDraft> got;
    for (int i = 0; i < 60; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.66", "10.0.0.9", static_cast<uint16_t>(40000 + i), static_cast<uint16_t>(100 + i), TH_SYN));
        for (auto& d : e.inspect(pkt, now)) got.push_back(d);
    }
    auto http = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.1", 50000, 80, TH_PSH | TH_ACK,
                                      httpGet("router.local", "/", "curl", "Authorization: Basic eDp5")));
    for (auto& d : e.inspect(http, now)) got.push_back(d);
    EXPECT_TRUE(got.empty());
}

TEST(RuleEngine, IcmpFloodThresholdAndQuietBaseline) {
    RuleEngine quiet(DetectionSettings{});
    TimePoint now = Clock::now();
    std::vector<AlertDraft> few;
    for (int i = 0; i < 10; ++i) {
        auto pkt = parse(ethernetIpv4Icmp("172.16.0.9", "10.0.0.9", 8, 0, static_cast<uint16_t>(i), 1));
        for (auto& d : quiet.inspect(pkt, now)) few.push_back(d);
    }
    EXPECT_FALSE(hasRule(few, "ICMP_FLOOD"));

    RuleEngine flood(DetectionSettings{});
    std::vector<AlertDraft> got;
    for (int i = 0; i < 220; ++i) {
        auto pkt = parse(ethernetIpv4Icmp("172.16.0.9", "10.0.0.9", 8, 0, static_cast<uint16_t>(i), 1));
        for (auto& d : flood.inspect(pkt, now)) got.push_back(d);
    }
    ASSERT_TRUE(hasRule(got, "ICMP_FLOOD"));
    auto it = std::find_if(got.begin(), got.end(), [](const AlertDraft& a) { return a.ruleId == "ICMP_FLOOD"; });
    EXPECT_NE(it->detail.find("172.16.0.9"), std::string::npos);
    EXPECT_EQ(it->severity, Severity::Medium);
}

TEST(RuleEngine, PortScanThresholdIsExactBoundary) {
    DetectionSettings s;
    s.portScanThreshold = 10;
    s.portScanWindowSec = 10;
    TimePoint now = Clock::now();
    {
        RuleEngine below(s);
        std::vector<AlertDraft> got;
        for (int i = 0; i < 9; ++i) {
            auto pkt = parse(ethernetIpv4Tcp("10.0.0.70", "10.0.0.9", 40000, static_cast<uint16_t>(100 + i), TH_SYN));
            for (auto& d : below.inspect(pkt, now)) got.push_back(d);
        }
        EXPECT_FALSE(hasRule(got, "PORT_SCAN"));
    }
    {
        RuleEngine exact(s);
        std::vector<AlertDraft> got;
        for (int i = 0; i < 10; ++i) {
            auto pkt = parse(ethernetIpv4Tcp("10.0.0.70", "10.0.0.9", 40000, static_cast<uint16_t>(100 + i), TH_SYN));
            for (auto& d : exact.inspect(pkt, now)) got.push_back(d);
        }
        EXPECT_TRUE(hasRule(got, "PORT_SCAN"));
    }
}

TEST(RuleEngine, DgaDomainRaisesAlert) {
    RuleEngine e(DetectionSettings{});
    auto pkt = parse(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("xkqzrtwplmnbv.com")));
    auto got = e.inspect(pkt, Clock::now());
    ASSERT_TRUE(hasRule(got, "DGA_DOMAIN"));
    EXPECT_EQ(got.front().srcIp, "10.0.0.5");
}

TEST(RuleEngine, BlocklistExactHostBoundary) {
    DetectionSettings s;
    s.blocklistCidrs = {"192.0.2.7"};
    RuleEngine e(s);
    auto inside = parse(ethernetIpv4Tcp("10.0.0.5", "192.0.2.7", 50000, 443, TH_SYN));
    EXPECT_TRUE(hasRule(e.inspect(inside, Clock::now()), "BLOCKLIST_DEST"));
    auto outside = parse(ethernetIpv4Tcp("10.0.0.5", "192.0.2.8", 50001, 443, TH_SYN));
    EXPECT_FALSE(hasRule(e.inspect(outside, Clock::now()), "BLOCKLIST_DEST"));
}

TEST(RuleEngine, DhcpStarvationNeedsSixtyRequests) {
    TimePoint now = Clock::now();
    {
        RuleEngine below(DetectionSettings{});
        std::vector<AlertDraft> got;
        for (int i = 0; i < 59; ++i) {
            auto pkt = parse(ethernetIpv4Udp("10.0.0.5", "255.255.255.255", 68, 67, dhcpDiscover("x")));
            for (auto& d : below.inspect(pkt, now)) got.push_back(d);
        }
        EXPECT_FALSE(hasRule(got, "DHCP_STARVATION"));
    }
    {
        RuleEngine e(DetectionSettings{});
        std::vector<AlertDraft> got;
        for (int i = 0; i < 60; ++i) {
            auto pkt = parse(ethernetIpv4Udp("10.0.0.5", "255.255.255.255", 68, 67, dhcpDiscover("x")));
            for (auto& d : e.inspect(pkt, now)) got.push_back(d);
        }
        EXPECT_TRUE(hasRule(got, "DHCP_STARVATION"));
    }
}

TEST(RuleEngine, ModernTlsIsNotWeak) {
    RuleEngine e(DetectionSettings{});
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_PSH | TH_ACK,
                                     tlsClientHello("modern.example.com")));
    EXPECT_FALSE(hasRule(e.inspect(pkt, Clock::now()), "WEAK_TLS"));
}

TEST(RuleEngine, ResetClearsState) {
    DetectionSettings s;
    s.portScanThreshold = 5;
    RuleEngine e(s);
    TimePoint now = Clock::now();
    for (int i = 0; i < 15; ++i) {
        auto pkt = parse(ethernetIpv4Tcp("10.0.0.66", "10.0.0.9", static_cast<uint16_t>(40000 + i), static_cast<uint16_t>(100 + i), TH_SYN));
        e.inspect(pkt, now);
    }
    e.reset();
    auto pkt = parse(ethernetIpv4Tcp("10.0.0.66", "10.0.0.9", 40000, 100, TH_SYN));
    auto got = e.inspect(pkt, now);
    EXPECT_FALSE(hasRule(got, "PORT_SCAN"));
}
