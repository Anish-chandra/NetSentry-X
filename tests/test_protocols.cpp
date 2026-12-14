// Protocol coverage: every parser is checked with valid, invalid, truncated and
// boundary inputs. Assertions check the real parser output, not only the return.
#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "proto/Parsers.h"

using namespace nstest;
using namespace nsx;

namespace {

Bytes ipv4FragmentHeader(const std::string& src, const std::string& dst, uint8_t proto, uint16_t id,
                         uint16_t fragField, size_t payloadLen) {
    Bytes h;
    h.push_back(0x45);
    h.push_back(0x00);
    put16(h, static_cast<uint16_t>(20 + payloadLen));
    put16(h, id);
    put16(h, fragField);
    h.push_back(64);
    h.push_back(proto);
    put16(h, 0);
    Bytes s = ipBytes(src), d = ipBytes(dst);
    h.insert(h.end(), s.begin(), s.end());
    h.insert(h.end(), d.begin(), d.end());
    uint16_t c = checksum(h.data(), h.size());
    h[10] = static_cast<uint8_t>(c >> 8);
    h[11] = static_cast<uint8_t>(c & 0xFF);
    return h;
}

Bytes ethernetIpv4Fragment(const std::string& src, const std::string& dst, uint16_t id, uint16_t fragField,
                           const Bytes& l4) {
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    Bytes ip = ipv4FragmentHeader(src, dst, 17, id, fragField, l4.size());
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

Bytes ipv6ExtChain(const Bytes& src, const Bytes& dst, uint8_t firstNext, const Bytes& extAndPayload) {
    Bytes ip = ipv6Header(src, dst, firstNext, extAndPayload.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x86DD);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), extAndPayload.begin(), extAndPayload.end());
    return out;
}

// One 8-byte extension header with a given next header and raw option bytes.
Bytes ipv6ExtHeader(uint8_t next, uint8_t hdrExtLen, const Bytes& options) {
    Bytes h;
    h.push_back(next);
    h.push_back(hdrExtLen);
    h.insert(h.end(), options.begin(), options.end());
    while (h.size() < 8) h.push_back(0);
    return h;
}

Bytes udpPayloadTo(const Bytes& payload, uint16_t sport, uint16_t dport) {
    Bytes udp = udpHeader(sport, dport, payload.size());
    udp.insert(udp.end(), payload.begin(), payload.end());
    return udp;
}

Bytes tcpWithOptions(uint16_t sport, uint16_t dport, const Bytes& options, const Bytes& payload) {
    size_t words = (20 + options.size()) / 4;
    Bytes h;
    put16(h, sport);
    put16(h, dport);
    put32(h, 1);
    put32(h, 2);
    h.push_back(static_cast<uint8_t>(words << 4));
    h.push_back(TH_SYN);
    put16(h, 64240);
    put16(h, 0);
    put16(h, 0);
    h.insert(h.end(), options.begin(), options.end());
    h.insert(h.end(), payload.begin(), payload.end());
    return h;
}

Bytes ethernetTcpWithOptions(uint16_t sport, uint16_t dport, const Bytes& options, const Bytes& payload = {}) {
    Bytes l4 = tcpWithOptions(sport, dport, options, payload);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.50", 6, l4.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

Bytes ascii(const std::string& text) { return Bytes(text.begin(), text.end()); }

}  // namespace

// ------------------------------------------------------------------- DNS
TEST(DnsRecords, AaaaAnswerIsFormatted) {
    const std::array<uint8_t, 16> addr = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000, dnsResponseAAAA("v6.example", addr)));
    ASSERT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "v6.example");
    EXPECT_EQ(p.app.dns_answer, "2001:db8::5");
    EXPECT_TRUE(p.app.dns_response);
}

TEST(DnsRecords, AaaaAnswerWithoutZeroRun) {
    const std::array<uint8_t, 16> addr = {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6};
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000, dnsResponseAAAA("a.example", addr)));
    ASSERT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_answer, "2001:db8:1:2:3:4:5:6");
}

TEST(DnsRecords, CnameAnswerIsReported) {
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000,
                                           dnsResponseCname("www.example", "edge.example")));
    ASSERT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "www.example");
    EXPECT_EQ(p.app.dns_answer, "edge.example");
}

TEST(DnsRecords, TruncatedAnswerStopsWithoutCrash) {
    Bytes dns = dnsResponseAAAA("v6.example", ipv6Addr(0, 0, 0, 5));
    dns.resize(dns.size() - 10);  // cut into the answer data
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000, dns));
    // The question is intact, so the packet is still DNS; the answer is dropped.
    EXPECT_EQ(p.app.dns_query, "v6.example");
    EXPECT_TRUE(p.app.dns_answer.empty());
}

TEST(DnsRecords, AnswerLengthBeyondMessageIsRejected) {
    Bytes dns = dnsResponseCname("www.example", "edge.example");
    // Set the RDLENGTH of the single answer to a value past the end of the message.
    const size_t rdataLen = dnsName("edge.example").size();
    ASSERT_GE(dns.size(), rdataLen + 2);
    dns[dns.size() - rdataLen - 2] = 0x7F;
    dns[dns.size() - rdataLen - 1] = 0xFF;
    ParsedPacket p = parse(ethernetIpv4Udp("8.8.8.8", "192.168.1.10", 53, 50000, dns));
    EXPECT_TRUE(p.app.dns_answer.empty());
}

TEST(DnsRecords, TcpDnsWithTwoByteLength) {
    Bytes msg = dnsResponseA("tcp.example", "192.0.2.9");
    Bytes payload;
    put16(payload, static_cast<uint16_t>(msg.size()));
    payload.insert(payload.end(), msg.begin(), msg.end());
    ParsedPacket p = parse(ethernetIpv4Tcp("8.8.8.8", "192.168.1.10", 53, 50000, TH_ACK, payload));
    ASSERT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "tcp.example");
    EXPECT_EQ(p.app.dns_answer, "192.0.2.9");
}

TEST(DnsRecords, TcpDnsLengthBeyondPayloadIsRejected) {
    Bytes payload;
    put16(payload, 0x7FFF);  // more than the 12 header bytes that follow
    payload.resize(14, 0);
    ParsedPacket p = parse(ethernetIpv4Tcp("8.8.8.8", "192.168.1.10", 53, 50000, TH_ACK, payload));
    EXPECT_EQ(p.app.proto, AppProto::Unknown);
}

// ---------------------------------------------------------------- app parsers
TEST(AppProtocols, SshBanner) {
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50000, 22, TH_ACK,
                                            ascii("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")));
    ASSERT_EQ(p.app.proto, AppProto::SSH);
    EXPECT_EQ(p.app.ssh_banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu");
}

TEST(AppProtocols, SshOnNonStandardPortUsesContent) {
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50000, 2222, TH_ACK,
                                            ascii("SSH-2.0-libssh\r\n")));
    EXPECT_EQ(p.app.proto, AppProto::SSH);
    EXPECT_EQ(p.app.ssh_banner, "SSH-2.0-libssh");
}

TEST(AppProtocols, SshTruncatedAndInvalid) {
    ParsedPacket shortBanner = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50000, 22, TH_ACK, ascii("SSH-")));
    EXPECT_EQ(shortBanner.app.proto, AppProto::SSH);  // header is present
    EXPECT_EQ(shortBanner.app.ssh_banner, "SSH-");

    ParsedPacket bad = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50000, 22, TH_ACK, ascii("SSX-2.0")));
    EXPECT_EQ(bad.app.proto, AppProto::Unknown);
}

TEST(AppProtocols, QuicLongHeader) {
    Bytes payload = {0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22};
    ParsedPacket p = parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.50", 50000, 443, payload));
    ASSERT_EQ(p.app.proto, AppProto::QUIC);
    EXPECT_EQ(p.app.tls_version, "QUIC v00000001");
    EXPECT_EQ(p.app.note, "QUIC (payload encrypted)");
}

TEST(AppProtocols, QuicRejectsShortHeaderZeroVersionAndTruncation) {
    Bytes shortHeader = {0x43, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11};
    EXPECT_EQ(parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.50", 50000, 443, shortHeader)).app.proto,
              AppProto::Unknown);

    Bytes zeroVersion = {0xC0, 0x00, 0x00, 0x00, 0x00, 0x08, 0x11};
    EXPECT_EQ(parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.50", 50000, 443, zeroVersion)).app.proto,
              AppProto::Unknown);

    Bytes tiny = {0xC0, 0x00, 0x00};
    EXPECT_EQ(parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.50", 50000, 443, tiny)).app.proto, AppProto::Unknown);
}

TEST(AppProtocols, NtpMode) {
    Bytes ntp(48, 0);
    ntp[0] = 0x23;  // LI 0, version 4, mode 3 (client)
    ParsedPacket p = parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.9", 50000, 123, ntp));
    ASSERT_EQ(p.app.proto, AppProto::NTP);
    EXPECT_EQ(p.app.note, "NTP mode 3");
}

TEST(AppProtocols, NtpRejectsReservedModeAndShortPacket) {
    Bytes reserved(48, 0);
    reserved[0] = 0x27;  // mode 7
    EXPECT_EQ(parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.9", 50000, 123, reserved)).app.proto,
              AppProto::Unknown);

    Bytes shortPacket(47, 0);
    shortPacket[0] = 0x23;
    EXPECT_EQ(parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.9", 50000, 123, shortPacket)).app.proto,
              AppProto::Unknown);
}

TEST(AppProtocols, SmbSignatures) {
    Bytes smb = {0xFE, 'S', 'M', 'B', 0x40, 0x00, 0x00, 0x00};
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 445, TH_ACK, smb));
    EXPECT_EQ(p.app.proto, AppProto::SMB);

    Bytes smb1 = {0xFF, 'S', 'M', 'B', 0x72, 0x00, 0x00, 0x00};
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 139, TH_ACK, smb1)).app.proto,
              AppProto::SMB);

    Bytes notSmb = {'X', 'S', 'M', 'B'};
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 445, TH_ACK, notSmb)).app.proto,
              AppProto::Unknown);
}

TEST(AppProtocols, FtpCommandsAndCleartextPassword) {
    ParsedPacket user = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 21, TH_ACK, ascii("USER alice\r\n")));
    ASSERT_EQ(user.app.proto, AppProto::FTP);
    EXPECT_FALSE(user.app.has_credentials);

    ParsedPacket retr = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 21, TH_ACK, ascii("RETR a.txt\r\n")));
    EXPECT_EQ(retr.app.proto, AppProto::FTP);

    ParsedPacket pass = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 21, TH_ACK, ascii("PASS s3cret\r\n")));
    ASSERT_EQ(pass.app.proto, AppProto::FTP);
    EXPECT_TRUE(pass.app.has_credentials);
    EXPECT_NE(pass.app.cred_note.find("FTP"), std::string::npos);
}

TEST(AppProtocols, FtpRejectsUnrelatedAndTruncatedText) {
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 21, TH_ACK, ascii("QUIT\r\n"))).app.proto,
              AppProto::Unknown);
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 21, TH_ACK, ascii("PASS"))).app.proto,
              AppProto::Unknown);
}

TEST(AppProtocols, SmtpGreetingAndCommands) {
    ParsedPacket greet = parse(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 25, 50000, TH_ACK,
                                               ascii("220 mail.example ESMTP ready\r\n")));
    ASSERT_EQ(greet.app.proto, AppProto::SMTP);
    EXPECT_EQ(greet.app.note, "220 mail.example ESMTP ready");

    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 587, TH_ACK, ascii("EHLO client\r\n"))).app.proto,
              AppProto::SMTP);
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 25, TH_ACK,
                                    ascii("MAIL FROM:<a@example>\r\n"))).app.proto,
              AppProto::SMTP);
    EXPECT_EQ(parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 25, TH_ACK, ascii("250 OK\r\n"))).app.proto,
              AppProto::Unknown);
}

TEST(AppProtocols, ApplicationParsersRejectEmptyPayload) {
    ParsedPacket p = parse(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 22, TH_SYN));
    EXPECT_EQ(p.app.proto, AppProto::Unknown);
    EXPECT_EQ(p.payload_len, 0u);
}

// ------------------------------------------------------------- fragmentation
TEST(Fragments, Ipv4FirstFragmentKeepsTransport) {
    Bytes udp = udpPayloadTo(dnsQuery("frag.example"), 50000, 53);
    ParsedPacket p = parse(ethernetIpv4Fragment("10.0.0.5", "10.0.0.9", 0x2222, 0x2000, udp));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_TRUE(p.fragmented);
    EXPECT_TRUE(p.l4);
    EXPECT_EQ(p.dst_port, 53);
    EXPECT_EQ(p.app.proto, AppProto::DNS);
    EXPECT_EQ(p.app.dns_query, "frag.example");
}

TEST(Fragments, Ipv4LaterFragmentHasNoTransport) {
    Bytes tail(64, 0xAB);
    ParsedPacket p = parse(ethernetIpv4Fragment("10.0.0.5", "10.0.0.9", 0x2222, 0x00B9, tail));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_TRUE(p.fragmented);
    EXPECT_FALSE(p.l4);
    EXPECT_EQ(p.ip_proto, 17);
    EXPECT_EQ(p.app.proto, AppProto::Unknown);
    EXPECT_EQ(p.payload_len, 0u);
}

TEST(Fragments, Ipv4UnfragmentedPacketKeepsFlagFalse) {
    ParsedPacket p = parse(ethernetIpv4Udp("10.0.0.5", "10.0.0.9", 50000, 53, dnsQuery("a.example")));
    EXPECT_FALSE(p.fragmented);
}

TEST(Fragments, Ipv6FragmentHeaderAndPayload) {
    // next=UDP, reserved, offset 0, M=1, identification 42
    Bytes frag = {17, 0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x2A};
    Bytes udp = udpPayloadTo(dnsQuery("v6frag.example"), 50000, 53);
    Bytes payload = frag;
    payload.insert(payload.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 44, payload));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_TRUE(p.fragmented);
    EXPECT_TRUE(p.l4);
    EXPECT_EQ(p.ip_proto, 17);
    EXPECT_EQ(p.app.dns_query, "v6frag.example");
}

TEST(Fragments, Ipv6LaterFragmentHasNoTransport) {
    Bytes frag = {17, 0, 0x00, 0x11, 0x00, 0x00, 0x00, 0x2A};  // offset 0x0011 * 8 bytes
    Bytes tail(32, 0x11);
    Bytes payload = frag;
    payload.insert(payload.end(), tail.begin(), tail.end());
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 44, payload));
    EXPECT_TRUE(p.fragmented);
    EXPECT_FALSE(p.l4);
    EXPECT_EQ(p.app.proto, AppProto::Unknown);
}

TEST(Fragments, Ipv6TruncatedFragmentHeaderIsRejected) {
    Bytes payload = {17, 0, 0x00, 0x01};  // only four bytes of the eight-byte header
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 44, payload));
    EXPECT_EQ(p.error, "truncated IPv6 fragment header");
    EXPECT_FALSE(p.parsed);
}

// ------------------------------------------------------ IPv6 extension chain
TEST(Ipv6Extensions, HopByHopThenUdp) {
    Bytes ext = ipv6ExtHeader(17, 0, {});
    Bytes udp = udpPayloadTo(dnsQuery("hop.example"), 50000, 53);
    Bytes payload = ext;
    payload.insert(payload.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 0, payload));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.ip_proto, 17);
    EXPECT_TRUE(p.l4);
    EXPECT_EQ(p.dst_port, 53);
    EXPECT_EQ(p.app.dns_query, "hop.example");
}

TEST(Ipv6Extensions, RoutingThenDestinationOptionsThenTcp) {
    Bytes routing = ipv6ExtHeader(60, 0, {});
    Bytes destOpts = ipv6ExtHeader(6, 0, {});
    Bytes tcp = tcpWithOptions(50000, 443, {}, {});
    Bytes payload = routing;
    payload.insert(payload.end(), destOpts.begin(), destOpts.end());
    payload.insert(payload.end(), tcp.begin(), tcp.end());
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 43, payload));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.ip_proto, 6);
    EXPECT_TRUE(p.l4);
    EXPECT_EQ(p.dst_port, 443);
}

TEST(Ipv6Extensions, LengthBeyondPacketIsRejected) {
    Bytes bad = {17, 40};  // claims 328 bytes in a header that ends at once
    bad.resize(8, 0);
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 0, bad));
    EXPECT_EQ(p.error, "invalid IPv6 extension header length");
    EXPECT_FALSE(p.parsed);
}

TEST(Ipv6Extensions, TruncatedExtensionHeaderIsRejected) {
    Bytes short1 = {17};
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 0, short1));
    EXPECT_EQ(p.error, "truncated IPv6 extension header");
    EXPECT_FALSE(p.parsed);
}

TEST(Ipv6Extensions, GuardStopsEndlessChain) {
    // Twelve chained eight-byte hop-by-hop headers. The parser stops after
    // eight and treats the rest as payload; it must not loop.
    Bytes payload;
    for (int i = 0; i < 12; ++i) {
        Bytes h = ipv6ExtHeader(0, 0, {});
        payload.insert(payload.end(), h.begin(), h.end());
    }
    ParsedPacket p = parse(ipv6ExtChain(ipv6Bytes(ipv6Addr(0, 0, 0, 1)), ipv6Bytes(ipv6Addr(0, 0, 0, 2)), 0, payload));
    EXPECT_FALSE(p.l4);
}

// ------------------------------------------------------------- TCP options
TEST(TcpOptions, MssAndWindowScaleAfterOtherOptions) {
    Bytes opts;
    opts.push_back(1);  // NOP
    opts.push_back(1);  // NOP
    opts.push_back(8);  // timestamps
    opts.push_back(10);
    for (int i = 0; i < 8; ++i) opts.push_back(0);
    opts.push_back(4);  // SACK permitted
    opts.push_back(2);
    opts.push_back(2);  // MSS
    opts.push_back(4);
    put16(opts, 1400);
    opts.push_back(3);  // window scale
    opts.push_back(3);
    opts.push_back(9);
    while (opts.size() % 4 != 0) opts.push_back(1);  // NOP padding
    ParsedPacket p = parse(ethernetTcpWithOptions(50000, 443, opts));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.mss, 1400);
    EXPECT_EQ(p.wscale, 9);
}

TEST(TcpOptions, ZeroOptionLengthStopsScan) {
    Bytes opts;
    opts.push_back(2);
    opts.push_back(0);  // invalid zero length
    opts.push_back(0);
    opts.push_back(0);
    ParsedPacket p = parse(ethernetTcpWithOptions(50000, 443, opts));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.mss, 0u);
    EXPECT_EQ(p.wscale, 255);
}

TEST(TcpOptions, OptionBeyondHeaderIsRejected) {
    Bytes opts;
    opts.push_back(2);
    opts.push_back(9);  // MSS option longer than the header
    opts.push_back(0x05);
    opts.push_back(0xB4);
    ParsedPacket p = parse(ethernetTcpWithOptions(50000, 443, opts));
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.mss, 0u);
}

// ------------------------------------------------------------- link layers
TEST(LinkLayers, LinuxSllIsParsed) {
    Bytes frame;
    put16(frame, 0);      // packet type: to us
    put16(frame, 1);      // ARPHRD_ETHER
    put16(frame, 6);      // address length
    for (int i = 0; i < 8; ++i) frame.push_back(0x02);
    Bytes udp = udpPayloadTo(dnsQuery("sll.example"), 50000, 53);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.9", 17, udp.size());
    put16(frame, 0x0800);
    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(frame, 1700000000, 0, LinkType::LinuxSll);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.ip_version, 4);
    EXPECT_EQ(p.dst_port, 53);
    EXPECT_EQ(p.app.dns_query, "sll.example");
}

TEST(LinkLayers, NullLoopbackLittleEndianFamily) {
    // The family field is in host byte order: 02 00 00 00 on x86.
    Bytes frame = {0x02, 0x00, 0x00, 0x00};
    Bytes udp = udpPayloadTo(dnsQuery("null.example"), 50000, 53);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.9", 17, udp.size());
    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(frame, 1700000000, 0, LinkType::Null);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.ip_version, 4);
    EXPECT_EQ(p.app.dns_query, "null.example");
}

TEST(LinkLayers, NullLoopbackBigEndianFamilyAlsoWorks) {
    Bytes frame = {0x00, 0x00, 0x00, 0x02};
    Bytes udp = udpPayloadTo(dnsQuery("be.example"), 50000, 53);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.9", 17, udp.size());
    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(frame, 1700000000, 0, LinkType::Null);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.app.dns_query, "be.example");
}

TEST(LinkLayers, NullLoopbackUnknownFamilyIsRejected) {
    Bytes frame = {0x07, 0x00, 0x00, 0x00};
    frame.resize(60, 0);
    ParsedPacket p = parse(frame, 1700000000, 0, LinkType::Null);
    EXPECT_EQ(p.error, "unsupported ethertype");
    EXPECT_FALSE(p.parsed);
}

TEST(LinkLayers, RawIpIsParsed) {
    Bytes udp = udpPayloadTo(dnsQuery("raw.example"), 50000, 53);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.9", 17, udp.size());
    Bytes frame = ip;
    frame.insert(frame.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(frame, 1700000000, 0, LinkType::Raw);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_EQ(p.app.dns_query, "raw.example");
}

TEST(LinkLayers, UnknownLinkTypeIsReported) {
    ParsedPacket p = parse(Bytes(64, 0), 1700000000, 0, LinkType::Unknown);
    EXPECT_FALSE(p.parsed);
    EXPECT_EQ(p.error, "unsupported link type");
}

TEST(LinkLayers, TruncatedLinkHeadersAreRejected) {
    EXPECT_EQ(parse(Bytes(2, 0), 1700000000, 0, LinkType::LinuxSll).error, "truncated SLL header");
    EXPECT_EQ(parse(Bytes(2, 0), 1700000000, 0, LinkType::Null).error, "truncated NULL header");
}

TEST(LinkLayers, UnsupportedEthertypeIsReported) {
    Bytes frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x88CC);
    frame.resize(60, 0);
    ParsedPacket p = parse(frame);
    EXPECT_EQ(p.error, "unsupported ethertype");
    EXPECT_FALSE(p.parsed);
    EXPECT_FALSE(p.l4);
}

TEST(LinkLayers, DoubleVlanIsUnwrapped) {
    Bytes frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x88A8);
    put16(frame, 100);
    put16(frame, 0x8100);
    put16(frame, 200);
    put16(frame, 0x0800);
    Bytes udp = udpPayloadTo(dnsQuery("qinq.example"), 50000, 53);
    Bytes ip = ipv4Header("10.0.0.5", "10.0.0.9", 17, udp.size());
    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), udp.begin(), udp.end());
    ParsedPacket p = parse(frame);
    ASSERT_TRUE(p.error.empty()) << p.error;
    EXPECT_TRUE(p.has_vlan);
    EXPECT_EQ(p.vlan, 200);
    EXPECT_EQ(p.app.dns_query, "qinq.example");
}
