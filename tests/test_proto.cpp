#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "proto/Md5.h"
#include "proto/Parsers.h"

using namespace nstest;
using namespace nsx;

TEST(Parsers, TcpHeaderAndFlags) {
    auto pkt = ethernetIpv4Tcp("10.0.0.5", "93.184.216.34", 51515, 443, TH_SYN, {}, 64240, 64, true, 1460, 7);
    ParsedPacket p = parse(pkt);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_TRUE(p.parsed);
    EXPECT_EQ(p.ip_version, 4);
    EXPECT_EQ(p.ip_proto, 6);
    EXPECT_EQ(p.src_port, 51515);
    EXPECT_EQ(p.dst_port, 443);
    EXPECT_EQ(p.ttl, 64);
    EXPECT_TRUE(p.ip_checksum_ok);
    EXPECT_TRUE(p.isSynOnly());
    EXPECT_EQ(p.mss, 1460);
    EXPECT_EQ(p.wscale, 7);
    EXPECT_EQ(p.src_ip.str(), "10.0.0.5");
    EXPECT_EQ(p.dst_ip.str(), "93.184.216.34");
    EXPECT_FALSE(p.src_mac.is_multicast());
}

TEST(Parsers, ChecksumOfBuiltHeaderIsValid) {
    Bytes h = ipv4Header("192.168.1.10", "8.8.8.8", 17, 8);
    EXPECT_EQ(internetChecksum(h.data(), h.size()), 0);
}

TEST(Parsers, UdpDnsQuestion) {
    Bytes dns = dnsQuery("www.example.com");
    ParsedPacket p = parse(ethernetIpv4Udp("192.168.1.10", "8.8.8.8", 50000, 53, dns));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "www.example.com");
    EXPECT_EQ(p.app.dns_type, "A");
    EXPECT_FALSE(p.app.dns_response);
}

TEST(Parsers, DnsAnswerAddress) {
    Bytes dns = dnsResponseA("example.com", "93.184.216.34");
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000, dns));
    ASSERT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "example.com");
    EXPECT_EQ(p.app.dns_answer, "93.184.216.34");
    EXPECT_TRUE(p.app.dns_response);
    EXPECT_EQ(p.app.dns_rcode, 0);
}

TEST(Parsers, DnsCompressionLoopIsRejected) {
    // A pointer that points at itself must not loop forever.
    Bytes payload;
    put16(payload, 0x1111);
    put16(payload, 0x0100);
    put16(payload, 1);
    put16(payload, 0);
    put16(payload, 0);
    put16(payload, 0);
    size_t nameOffset = payload.size();
    put16(payload, 0xC000 | static_cast<uint16_t>(nameOffset));  // self reference
    put16(payload, 1);
    put16(payload, 1);
    ParsedPacket p = parse(ethernetIpv4Udp("192.168.1.10", "8.8.8.8", 50000, 53, payload));
    EXPECT_TRUE(p.app.dns_query.empty());
    EXPECT_NE(p.app.proto, AppProto::DNS);
}

TEST(Parsers, HttpRequest) {
    Bytes req = httpGet("insecure.example.com", "/login?x=1", "Mozilla/5.0");
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 51000, 80, TH_PSH | TH_ACK, req));
    EXPECT_EQ(p.app.proto, AppProto::HTTP);
    EXPECT_EQ(p.app.http_method, "GET");
    EXPECT_EQ(p.app.http_host, "insecure.example.com");
    EXPECT_EQ(p.app.http_agent, "Mozilla/5.0");
    EXPECT_EQ(p.app.http_uri, "/login");
}

TEST(Parsers, HttpBasicAuthIsFlagged) {
    Bytes req = httpGet("router.local", "/admin", "curl/8", "Authorization: Basic YWRtaW46YWRtaW4=");
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.1", 51001, 80, TH_PSH | TH_ACK, req));
    EXPECT_TRUE(p.app.has_credentials);
    EXPECT_FALSE(p.app.cred_note.empty());
}

TEST(Parsers, HttpFormPasswordIsFlagged) {
    Bytes req = httpPostForm("site.example", "/login", "user=bob&password=hunter2");
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 51002, 80, TH_PSH | TH_ACK, req));
    EXPECT_TRUE(p.app.has_credentials);
}

TEST(Parsers, TlsClientHelloSniAndJa3) {
    Bytes hello = tlsClientHello("secure.example.com");
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.50", 51003, 443, TH_PSH | TH_ACK, hello));
    ASSERT_EQ(p.app.proto, AppProto::TLS);
    EXPECT_EQ(p.app.tls_sni, "secure.example.com");
    EXPECT_EQ(p.app.tls_version, "TLS 1.2");
    EXPECT_EQ(p.app.ja3_digest.size(), 32u);
    EXPECT_NE(p.app.ja3_string.find("771"), std::string::npos);
}

TEST(Parsers, LegacyTlsVersionDetected) {
    Bytes hello = tlsClientHello("legacy.example.com", 0x0301);
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.50", 51004, 443, TH_PSH | TH_ACK, hello));
    EXPECT_EQ(p.app.tls_version, "TLS 1.0");
}

TEST(Parsers, DhcpDiscoverHostname) {
    Bytes dhcp = dhcpDiscover("laptop-01");
    ParsedPacket p = parse(ethernetIpv4Udp("0.0.0.0", "255.255.255.255", 68, 67, dhcp));
    ASSERT_EQ(p.app.proto, AppProto::DHCP);
    EXPECT_EQ(p.app.dhcp_type, "DISCOVER");
    EXPECT_EQ(p.app.dhcp_hostname, "laptop-01");
    EXPECT_EQ(p.app.dhcp_vendor, "MSFT");
}

TEST(Parsers, ArpRequestAndGratuitous) {
    ParsedPacket p = parse(arpPacket(1, macBytes(0x01), "192.168.1.50", "192.168.1.1"));
    ASSERT_TRUE(p.arp);
    EXPECT_EQ(p.arp_op, 1);
    EXPECT_EQ(p.arp_sender_ip.str(), "192.168.1.50");
    EXPECT_EQ(p.arp_target_ip.str(), "192.168.1.1");
    EXPECT_FALSE(p.arp_gratuitous);
    // The L3 fields mirror the ARP addresses so tables can show them.
    EXPECT_EQ(p.src_ip.str(), "192.168.1.50");
    EXPECT_EQ(p.dst_ip.str(), "192.168.1.1");

    ParsedPacket r = parse(arpPacket(2, macBytes(0x01), "192.168.1.1", "192.168.1.20"));
    EXPECT_EQ(r.arp_op, 2);
    EXPECT_EQ(r.src_ip.str(), "192.168.1.1");
    EXPECT_EQ(r.dst_ip.str(), "192.168.1.20");

    ParsedPacket g = parse(arpPacket(1, macBytes(0x09), "192.168.1.77", "192.168.1.77"));
    EXPECT_TRUE(g.arp_gratuitous);
}

TEST(Parsers, VlanTaggedFrame) {
    Bytes frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x8100);
    put16(frame, 42);
    put16(frame, 0x0800);
    Bytes dns = dnsQuery("vlan.example");
    Bytes udp = udpHeader(50000, 53, dns.size());
    Bytes ip = ipv4Header("192.168.1.10", "8.8.8.8", 17, udp.size() + dns.size());
    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), udp.begin(), udp.end());
    frame.insert(frame.end(), dns.begin(), dns.end());
    ParsedPacket p = parse(frame);
    EXPECT_TRUE(p.has_vlan);
    EXPECT_EQ(p.vlan, 42);
    EXPECT_EQ(p.app.dns_query, "vlan.example");
}

TEST(Parsers, TruncatedEthernetIsSafe) {
    Bytes tiny = {0x00, 0x01, 0x02};
    ParsedPacket p = parse(tiny);
    EXPECT_FALSE(p.parsed);
    EXPECT_FALSE(p.error.empty());
    EXPECT_EQ(p.error, "truncated Ethernet frame");
}

TEST(Parsers, EmptyPacketIsSafe) {
    auto raw = std::make_shared<RawPacket>();
    ParsedPacket p = parsePacket(raw);
    EXPECT_FALSE(p.parsed);
    EXPECT_EQ(p.error, "empty packet");
}

TEST(Parsers, TruncatedIpv4HeaderIsRejected) {
    Bytes frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    frame.push_back(0x45);  // IPv4, but only 5 bytes of header
    ParsedPacket p = parse(frame);
    EXPECT_FALSE(p.parsed);
    EXPECT_EQ(p.error, "truncated IPv4 header");
}

TEST(Parsers, Ipv4TotalLengthBelowHeaderIsRejected) {
    Bytes pkt = ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 1000, 80, TH_SYN);
    // IPv4 header starts at 14; total length field at +2.
    pkt[14 + 2] = 0x00;
    pkt[14 + 3] = 0x05;  // total length 5 < 20
    ParsedPacket p = parse(pkt);
    EXPECT_NE(p.error.find("total length"), std::string::npos);
    EXPECT_FALSE(p.parsed);
}

TEST(Parsers, TcpDataOffsetTooSmallIsRejected) {
    Bytes pkt = ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 1000, 80, TH_SYN);
    pkt[14 + 20 + 12] = 0x10;  // data offset 1 word
    ParsedPacket p = parse(pkt);
    EXPECT_NE(p.error.find("data offset"), std::string::npos);
    EXPECT_FALSE(p.l4);
}

TEST(Parsers, UdpLengthBeyondCaptureIsNoted) {
    Bytes pkt = ethernetIpv4Udp("10.0.0.5", "10.0.0.9", 1000, 53, {1, 2, 3, 4});
    // UDP length field at 14 + 20 + 4
    pkt[14 + 20 + 4] = 0x7F;
    pkt[14 + 20 + 5] = 0xFF;
    ParsedPacket p = parse(pkt);
    EXPECT_NE(p.error.find("UDP length"), std::string::npos);
}

TEST(Parsers, RandomNoiseNeverCrashes) {
    uint32_t seed = 12345;
    for (int i = 0; i < 400; ++i) {
        size_t len = 1 + (seed % 120);
        Bytes data(len);
        for (auto& b : data) {
            seed = seed * 1103515245 + 12345;
            b = static_cast<uint8_t>(seed >> 16);
        }
        ParsedPacket p = parse(data);
        (void)p.summary();
    }
    SUCCEED();
}

TEST(Parsers, Ipv6UdpDns) {
    auto src = ipv6Addr(0, 0, 0, 1);
    auto dst = ipv6Addr(0, 0, 0, 2);
    Bytes frame = ethernetIpv6Udp(ipv6Bytes(src), ipv6Bytes(dst), 50000, 53, dnsQuery("v6.example.com"));
    ParsedPacket p = parse(frame);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.ip_version, 6);
    EXPECT_EQ(p.ip_proto, 17);
    EXPECT_EQ(p.src_port, 50000);
    EXPECT_EQ(p.dst_port, 53);
    EXPECT_NE(p.src_ip.str().find("2001:db8"), std::string::npos);
    EXPECT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "v6.example.com");
}

TEST(Parsers, Ipv6TcpFlagsAndPorts) {
    auto src = ipv6Addr(0, 0, 0, 3);
    auto dst = ipv6Addr(0, 0, 0, 4);
    Bytes frame = ethernetIpv6Tcp(ipv6Bytes(src), ipv6Bytes(dst), 51000, 443, TH_SYN | TH_ACK);
    ParsedPacket p = parse(frame);
    ASSERT_TRUE(p.parsed);
    EXPECT_EQ(p.ip_version, 6);
    EXPECT_EQ(p.ip_proto, 6);
    EXPECT_EQ(p.tcp_flags, static_cast<uint8_t>(TH_SYN | TH_ACK));
    EXPECT_EQ(p.ttl, 64);
    EXPECT_TRUE(p.l4);
}

TEST(Parsers, IcmpEchoFields) {
    ParsedPacket p = parse(ethernetIpv4Icmp("10.0.0.5", "10.0.0.9", 8, 0, 7, 3));
    ASSERT_TRUE(p.parsed);
    EXPECT_EQ(p.ip_proto, 1);
    EXPECT_TRUE(p.l4);
    EXPECT_EQ(p.icmp_type, 8);
    EXPECT_EQ(p.icmp_code, 0);
}

TEST(Md5, KnownVectors) {
    EXPECT_EQ(md5Hex(""), "d41d8cd98f00b204e9800998ecf8427e");
    EXPECT_EQ(md5Hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    EXPECT_EQ(md5Hex("The quick brown fox jumps over the lazy dog"), "9e107d9d372bb6826bd81d3542a419d6");
}
