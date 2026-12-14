// Generates the deterministic regression fixture collection under tests/fixtures.
// Every fixture is synthetic. No real captured traffic is used.
//
// The tool writes the PCAP files, then runs the real analysis pipeline on each
// fixture and records the observed results in manifest.json. The fixture test
// suite replays the same files and fails when the pipeline output changes.
#include "PacketBuilder.h"

#include "analyze/AnalysisHub.h"
#include "net/PcapFile.h"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <thread>
#include <vector>

using namespace nstest;
using namespace nsx;
using json = nlohmann::json;

namespace {

struct Case {
    std::string file;
    std::string kind;  // "pcap", "empty", "unreadable"
    std::string purpose;
    std::vector<RawPacket> packets;
    LinkType link{LinkType::Ethernet};
};

int64_t nowSec = 1700000000;

RawPacket rail(const Bytes& frame, int64_t offset, int64_t usec = 0) {
    return *rawPacket(frame, nowSec + offset, usec);
}

Bytes textBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// IPv4 header with explicit fragment flags and identification.
Bytes ipv4FragHeader(const std::string& src, const std::string& dst, uint8_t proto, uint16_t id, uint16_t frag,
                     size_t payloadLen) {
    Bytes h;
    h.push_back(0x45);
    h.push_back(0x00);
    put16(h, static_cast<uint16_t>(20 + payloadLen));
    put16(h, id);
    put16(h, frag);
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

void writePcap(const std::filesystem::path& path, const std::vector<RawPacket>& packets,
               LinkType link = LinkType::Ethernet) {
    PcapWriter w;
    std::string err;
    if (!w.open(path.string(), link, err)) {
        throw std::runtime_error("cannot write " + path.string() + ": " + err);
    }
    for (const auto& p : packets) w.write(p);
    w.close();
}

void put32le(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}
void put16le(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}

// Minimal little-endian PCAPNG: section header, interface description and one
// enhanced packet block for each packet.
void writePcapNg(const std::filesystem::path& path, const std::vector<RawPacket>& packets) {
    std::vector<uint8_t> f;
    // Section Header Block (28 bytes, no options).
    put32le(f, 0x0A0D0D0A);
    put32le(f, 28);
    put32le(f, 0x1A2B3C4D);
    put16le(f, 1);
    put16le(f, 0);
    for (int i = 0; i < 8; ++i) f.push_back(0xFF);  // section length unknown
    put32le(f, 28);
    // Interface Description Block (20 bytes): Ethernet, snaplen 262144.
    put32le(f, 1);
    put32le(f, 20);
    put16le(f, 1);
    put16le(f, 0);
    put32le(f, 262144);
    put32le(f, 20);
    for (const auto& p : packets) {
        uint32_t caplen = static_cast<uint32_t>(p.data.size());
        uint32_t padded = (caplen + 3u) & ~3u;
        uint32_t blockLen = 32 + padded;
        put32le(f, 6);
        put32le(f, blockLen);
        put32le(f, 0);  // interface id
        uint64_t ts = static_cast<uint64_t>(p.ts_sec) * 1000000ull + static_cast<uint64_t>(p.ts_usec);
        put32le(f, static_cast<uint32_t>(ts >> 32));
        put32le(f, static_cast<uint32_t>(ts & 0xFFFFFFFFull));
        put32le(f, caplen);
        put32le(f, caplen);
        f.insert(f.end(), p.data.begin(), p.data.end());
        for (uint32_t i = caplen; i < padded; ++i) f.push_back(0);
        put32le(f, blockLen);
    }
    FILE* fp = std::fopen(path.string().c_str(), "wb");
    if (!fp) throw std::runtime_error("cannot write " + path.string());
    std::fwrite(f.data(), 1, f.size(), fp);
    std::fclose(fp);
}

void writeRaw(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    FILE* fp = std::fopen(path.string().c_str(), "wb");
    if (!fp) throw std::runtime_error("cannot write " + path.string());
    std::fwrite(bytes.data(), 1, bytes.size(), fp);
    std::fclose(fp);
}

struct Observed {
    uint64_t packets{0};
    uint64_t bytes{0};
    size_t devices{0};
    size_t flows{0};
    size_t alerts{0};
    size_t malformed{0};
    std::vector<std::string> rules;
    std::vector<std::string> anomalies;
    bool done{false};
    std::string error;
    std::string format;
};

Observed analyse(const std::filesystem::path& path) {
    Observed o;
    Settings s;
    AnalysisHub hub(nullptr, s);
    std::string err;
    if (!hub.startFileAnalysis(path.string(), err)) {
        o.error = err;
        return o;
    }
    for (int i = 0; i < 3000 && hub.fileAnalysisRunning(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    auto st = hub.fileState();
    o.done = st.done;
    o.error = st.error;
    o.packets = st.packets;
    o.bytes = st.bytes;
    o.devices = hub.devices(2000).size();
    o.flows = hub.flows(5000).size();
    o.alerts = hub.alerts(2000, 0).size();
    auto status = hub.status();
    o.malformed = status.malformed;
    for (const auto& a : hub.alerts(2000, 0)) o.rules.push_back(a.ruleId);
    for (const auto& a : hub.anomalies(200)) o.anomalies.push_back(a.kind);
    // Load the format without touching the hub.
    PcapReader r;
    std::string ferr;
    if (r.open(path.string(), ferr)) o.format = r.format();
    return o;
}

std::vector<RawPacket> largeCapture() {
    std::vector<RawPacket> v;
    for (int i = 0; i < 5000; ++i) {
        int64_t t = i / 50;
        if (i % 5 == 0) {
            Bytes payload = (i % 10 == 0) ? dnsQuery("host" + std::to_string(i % 40) + ".example.com")
                                          : Bytes(48, static_cast<uint8_t>(i));
            v.push_back(rail(ethernetIpv4Udp("10.20.0." + std::to_string(10 + i % 20),
                                             "10.20.0." + std::to_string(30 + i % 5), 40000 + i % 100,
                                             53, payload),
                             t));
        } else if (i % 7 == 0) {
            v.push_back(rail(ethernetIpv4Icmp("10.20.0." + std::to_string(10 + i % 20), "10.20.0.1",
                                              8, 0, static_cast<uint16_t>(i), 1),
                             t));
        } else {
            v.push_back(rail(ethernetIpv4Tcp("10.20.0." + std::to_string(10 + i % 20),
                                             "10.20.0." + std::to_string(30 + i % 5),
                                             static_cast<uint16_t>(40000 + i % 500),
                                             static_cast<uint16_t>(80 + i % 3), TH_PSH | TH_ACK),
                             t));
        }
    }
    return v;
}

}  // namespace

int main(int argc, char** argv) {
    std::filesystem::path dir = argc > 1 ? std::filesystem::path(argv[1])
                                         : std::filesystem::path("tests/fixtures");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    std::vector<Case> cases;

    // 1. Complete TCP handshake plus TLS ClientHello and an orderly close.
    {
        Case c{"tcp-handshake.pcap", "pcap", "One bidirectional TCP flow with handshake, TLS hello and FIN close."};
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_SYN, {}, 64240, 64, true), 0));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 443, 50000, TH_SYN | TH_ACK, {}, 64240, 64, true), 1));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_ACK), 2));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_PSH | TH_ACK,
                                                  tlsClientHello("secure.example.com")), 3));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50000, 443, TH_FIN | TH_ACK), 4));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 443, 50000, TH_FIN | TH_ACK), 5));
        cases.push_back(std::move(c));
    }

    // 2. DNS query and answer over UDP.
    {
        Case c{"udp-dns.pcap", "pcap", "DNS question and answer with hostname learning."};
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("www.example.com")), 0));
        c.packets.push_back(rail(ethernetIpv4Udp("8.8.8.8", "10.0.0.5", 53, 50000,
                                                  dnsResponseA("www.example.com", "10.0.0.5")), 1));
        cases.push_back(std::move(c));
    }

    // 3. DHCP discovery and acknowledgement with a named client.
    {
        Case c{"dhcp-ack.pcap", "pcap", "DHCP DISCOVER and ACK; the client MAC and offered address bind."};
        c.packets.push_back(rail(ethernetIpv4Udp("0.0.0.0", "255.255.255.255", 68, 67, dhcpDiscover("desk-fixture")), 0));
        c.packets.push_back(rail(ethernetIpv4Udp("192.168.1.1", "255.255.255.255", 67, 68,
                                                  dhcpAck({0x02, 0x11, 0x22, 0x33, 0x44, 0xAA}, "192.168.1.50",
                                                          "desk-fixture")), 1));
        cases.push_back(std::move(c));
    }

    // 4. Cleartext HTTP credentials.
    {
        Case c{"http-credentials.pcap", "pcap", "HTTP Basic authorization header; one CLEARTEXT_CREDENTIALS alert."};
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.1", 50000, 80, TH_PSH | TH_ACK,
                                                 httpGet("router.local", "/admin", "curl/8",
                                                         "Authorization: Basic YWRtaW46YWRtaW4=")), 0));
        cases.push_back(std::move(c));
    }

    // 5. Weak TLS version.
    {
        Case c{"tls-weak.pcap", "pcap", "TLS 1.0 ClientHello; one WEAK_TLS alert."};
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "203.0.113.40", 50001, 443, TH_PSH | TH_ACK,
                                                 tlsClientHello("legacy.example.com", 0x0301)), 0));
        cases.push_back(std::move(c));
    }

    // 6. ARP cache poisoning: the same IP answers from two MACs.
    {
        Case c{"arp-spoof.pcap", "pcap", "Two ARP replies for the gateway from different MACs; ARP_SPOOF alert."};
        c.packets.push_back(rail(arpPacket(2, macBytes(0x01), "192.168.1.1", "192.168.1.20"), 0));
        c.packets.push_back(rail(arpPacket(2, macBytes(0x77), "192.168.1.1", "192.168.1.20"), 1));
        cases.push_back(std::move(c));
    }

    // 7. Vertical port scan.
    {
        Case c{"port-scan.pcap", "pcap", "25 SYNs to 25 distinct ports; PORT_SCAN alert."};
        for (int i = 0; i < 25; ++i) {
            c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.66", "10.0.0.9",
                                                     static_cast<uint16_t>(40000 + i),
                                                     static_cast<uint16_t>(20 + i), TH_SYN), 0));
        }
        cases.push_back(std::move(c));
    }

    // 8. Beaconing pattern.
    {
        Case c{"beacon.pcap", "pcap", "Eight connections at a fixed 60 second interval; beaconing anomaly."};
        for (int i = 0; i < 8; ++i) {
            c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.20", "203.0.113.9",
                                                      static_cast<uint16_t>(45000 + i), 8443, TH_SYN),
                                     i * 60));
        }
        cases.push_back(std::move(c));
    }

    // 9. IPv6 DNS.
    {
        Case c{"ipv6-dns.pcap", "pcap", "IPv6 UDP DNS question and answer."};
        auto client = ipv6Addr(0, 0, 0, 1);
        auto server = ipv6Addr(0, 0, 0, 2);
        c.packets.push_back(rail(ethernetIpv6Udp(ipv6Bytes(client), ipv6Bytes(server), 50000, 53,
                                                 dnsQuery("v6.example.com")), 0));
        c.packets.push_back(rail(ethernetIpv6Udp(ipv6Bytes(server), ipv6Bytes(client), 53, 50000,
                                                 dnsResponseA("v6.example.com", "10.0.0.5")), 1));
        cases.push_back(std::move(c));
    }

    // 10. ICMP echo flood.
    {
        Case c{"icmp-flood.pcap", "pcap", "220 ICMP echo requests; ICMP_FLOOD alert."};
        for (int i = 0; i < 220; ++i) {
            c.packets.push_back(rail(ethernetIpv4Icmp("172.16.0.9", "10.0.0.9", 8, 0,
                                                      static_cast<uint16_t>(i), 1), 0));
        }
        cases.push_back(std::move(c));
    }

    // 11. Malformed frame among valid frames.
    {
        Case c{"malformed-frame.pcap", "pcap", "A three byte frame and one valid packet; the parser must not crash."};
        c.packets.push_back(rail(Bytes{0x00, 0x01, 0x02}, 0));
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("ok.example")), 1));
        cases.push_back(std::move(c));
    }

    // 12. Empty capture: a valid header and no records.
    cases.push_back(Case{"empty.pcap", "empty", "A valid PCAP header with no packets."});

    // 13. Invalid capture: random bytes, no valid header.
    cases.push_back(Case{"invalid-magic.pcap", "unreadable", "Random bytes; the reader must reject the file."});

    // 14. Large deterministic capture for performance and volume tests.
    {
        Case c{"large.pcap", "pcap", "5000 mixed packets used for throughput and memory checks."};
        c.packets = largeCapture();
        cases.push_back(std::move(c));
    }

    // 16. Application protocols on their usual ports.
    {
        Case c{"app-protocols.pcap", "pcap", "SSH, QUIC, NTP, SMB, FTP and SMTP, one packet each."};
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.7", 50000, 22, TH_ACK,
                                                 textBytes("SSH-2.0-OpenSSH_9.6p1 Fixture\r\n")), 0));
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "10.0.0.50", 50001, 443,
                                                 Bytes{0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22}), 1));
        Bytes ntp(48, 0);
        ntp[0] = 0x23;
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "10.0.0.123", 50002, 123, ntp), 2));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50003, 445, TH_ACK,
                                                 Bytes{0xFE, 'S', 'M', 'B', 0x40, 0x00, 0x00, 0x00}), 3));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50004, 21, TH_ACK,
                                                 textBytes("USER fixture\r\n")), 4));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 25, 50005, TH_ACK,
                                                 textBytes("220 mail.fixture ESMTP ready\r\n")), 5));
        cases.push_back(std::move(c));
    }

    // 17. DNS AAAA and CNAME answers.
    {
        Case c{"dns-records.pcap", "pcap", "DNS AAAA question and answer plus a CNAME answer."};
        const std::array<uint8_t, 16> v6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53,
                                                 dnsResponseAAAA("v6.example", v6)), 0));
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50001, 53,
                                                 dnsResponseCname("www.example", "edge.example")), 1));
        cases.push_back(std::move(c));
    }

    // 18. IPv4 and IPv6 fragmentation.
    {
        Case c{"fragments.pcap", "pcap", "IPv4 first and later fragments, then IPv6 fragmented UDP."};
        Bytes udp = udpHeader(50000, 53, dnsQuery("frag.example").size());
        Bytes dns = dnsQuery("frag.example");
        Bytes l4 = udp;
        l4.insert(l4.end(), dns.begin(), dns.end());
        Bytes frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
        Bytes ip = ipv4FragHeader("10.0.0.5", "10.0.0.9", 17, 0x3333, 0x2000, l4.size());
        frame.insert(frame.end(), ip.begin(), ip.end());
        frame.insert(frame.end(), l4.begin(), l4.end());
        c.packets.push_back(rail(frame, 0));

        Bytes tail(64, 0xAB);
        Bytes later = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
        Bytes ipLater = ipv4FragHeader("10.0.0.5", "10.0.0.9", 17, 0x3333, 0x00B9, tail.size());
        later.insert(later.end(), ipLater.begin(), ipLater.end());
        later.insert(later.end(), tail.begin(), tail.end());
        c.packets.push_back(rail(later, 1));

        auto src6 = ipv6Addr(0, 0, 0, 1);
        auto dst6 = ipv6Addr(0, 0, 0, 2);
        Bytes v6udp = udpHeader(50001, 53, dnsQuery("v6frag.example").size());
        Bytes v6dns = dnsQuery("v6frag.example");
        v6udp.insert(v6udp.end(), v6dns.begin(), v6dns.end());
        Bytes frag = {17, 0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x2A};
        Bytes payload = frag;
        payload.insert(payload.end(), v6udp.begin(), v6udp.end());
        Bytes v6frame = ethHeader(macBytes(0x01), macBytes(0x02), 0x86DD);
        Bytes v6ip = ipv6Header(ipv6Bytes(src6), ipv6Bytes(dst6), 44, payload.size());
        v6frame.insert(v6frame.end(), v6ip.begin(), v6ip.end());
        v6frame.insert(v6frame.end(), payload.begin(), payload.end());
        c.packets.push_back(rail(v6frame, 2));
        cases.push_back(std::move(c));
    }

    // 19. NULL/loopback link type.
    {
        Case c{"linktype-null.pcap", "pcap", "NULL (loopback) link type carrying one DNS query."};
        Bytes frame;
        frame.push_back(2);
        frame.push_back(0);
        frame.push_back(0);
        frame.push_back(0);
        Bytes udp = udpHeader(50000, 53, dnsQuery("null.example").size());
        Bytes dns = dnsQuery("null.example");
        Bytes ip = ipv4Header("10.0.0.5", "8.8.8.8", 17, udp.size() + dns.size());
        frame.insert(frame.end(), ip.begin(), ip.end());
        frame.insert(frame.end(), udp.begin(), udp.end());
        frame.insert(frame.end(), dns.begin(), dns.end());
        c.packets.push_back(*rawPacket(frame, nowSec, 0, LinkType::Null));
        c.link = LinkType::Null;
        cases.push_back(std::move(c));
    }

    // 20. Linux cooked capture (SLL) link type.
    {
        Case c{"linktype-sll.pcap", "pcap", "Linux SLL link type carrying one TCP SYN."};
        Bytes frame;
        frame.push_back(0);
        frame.push_back(0);
        frame.push_back(1);
        frame.push_back(0);
        frame.push_back(6);
        frame.push_back(0);
        for (int i = 0; i < 8; ++i) frame.push_back(0x02);
        frame.push_back(0x08);
        frame.push_back(0x00);
        Bytes tcp = tcpHeader(50000, 443, TH_SYN, 1, 0, 64240, false);
        Bytes ip = ipv4Header("10.0.0.5", "10.0.0.50", 6, tcp.size());
        frame.insert(frame.end(), ip.begin(), ip.end());
        frame.insert(frame.end(), tcp.begin(), tcp.end());
        c.packets.push_back(*rawPacket(frame, nowSec, 0, LinkType::LinuxSll));
        c.link = LinkType::LinuxSll;
        cases.push_back(std::move(c));
    }

    // 15. PCAPNG with three packets.
    {
        Case c{"three-packets.pcapng", "pcap", "PCAPNG section, interface and three enhanced packet blocks."};
        c.packets.push_back(rail(ethernetIpv4Udp("10.0.0.5", "8.8.8.8", 50000, 53, dnsQuery("ng.example")), 0));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.5", "10.0.0.9", 50001, 80, TH_SYN), 1));
        c.packets.push_back(rail(ethernetIpv4Tcp("10.0.0.9", "10.0.0.5", 80, 50001, TH_RST | TH_ACK), 2));
        cases.push_back(std::move(c));
    }

    json manifest;
    manifest["generatedBy"] = "nsx_fixtures";
    manifest["note"] = "Deterministic synthetic fixtures. Counts are the pipeline results observed at generation time.";
    manifest["fixtures"] = json::array();

    for (const auto& c : cases) {
        const auto path = dir / c.file;
        if (c.kind == "empty") {
            writePcap(path, {});
        } else if (c.kind == "unreadable") {
            writeRaw(path, std::vector<uint8_t>(64, 0xAA));
        } else if (path.extension() == ".pcapng") {
            writePcapNg(path, c.packets);
        } else {
            writePcap(path, c.packets, c.link);
        }

        json entry;
        entry["file"] = c.file;
        entry["kind"] = c.kind;
        entry["purpose"] = c.purpose;
        // Keep the schema stable for every entry, including unreadable files.
        entry["alertRules"] = json::array();
        entry["anomalies"] = json::array();
        if (c.kind == "pcap" || c.kind == "empty") {
            const auto o = analyse(path);
            if (!o.done || !o.error.empty()) {
                std::cerr << "analysis failed for " << c.file << ": " << o.error << "\n";
                return 1;
            }
            entry["packets"] = o.packets;
            entry["bytes"] = o.bytes;
            entry["devices"] = o.devices;
            entry["flows"] = o.flows;
            entry["alerts"] = o.alerts;
            entry["malformed"] = o.malformed;
            entry["format"] = o.format;
            entry["alertRules"] = o.rules;
            entry["anomalies"] = o.anomalies;
            std::cout << c.file << ": packets=" << o.packets << " devices=" << o.devices
                      << " flows=" << o.flows << " alerts=" << o.alerts << " malformed=" << o.malformed
                      << "\n";
        } else {
            entry["errorContains"] = "format";
        }
        manifest["fixtures"].push_back(entry);
    }

    std::ofstream out(dir / "manifest.json");
    out << manifest.dump(2) << "\n";
    std::cout << "wrote " << manifest["fixtures"].size() << " fixtures to " << dir.string() << "\n";
    return 0;
}
