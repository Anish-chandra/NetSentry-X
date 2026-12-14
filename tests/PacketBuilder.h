#pragma once
// Builds real wire-format packets for the unit tests.
#include "core/Types.h"
#include "proto/Parsers.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace nstest {

using Bytes = std::vector<uint8_t>;

inline void put16(Bytes& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}
inline void put32(Bytes& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 24));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

inline uint16_t checksum(const uint8_t* d, size_t n) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < n; i += 2) sum += static_cast<uint16_t>((d[i] << 8) | d[i + 1]);
    if (i < n) sum += static_cast<uint16_t>(d[i] << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

inline Bytes ipBytes(const std::string& ip) {
    Bytes out;
    unsigned a = 0, b = 0, c = 0, d = 0;
    std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
    out = {static_cast<uint8_t>(a), static_cast<uint8_t>(b), static_cast<uint8_t>(c), static_cast<uint8_t>(d)};
    return out;
}

inline Bytes macBytes(uint8_t last, uint8_t first = 0x02) {
    return {first, 0x11, 0x22, 0x33, 0x44, last};
}

inline Bytes ethHeader(const Bytes& srcMac, const Bytes& dstMac, uint16_t ethertype) {
    Bytes v;
    v.insert(v.end(), dstMac.begin(), dstMac.end());
    v.insert(v.end(), srcMac.begin(), srcMac.end());
    put16(v, ethertype);
    return v;
}

inline Bytes ipv4Header(const std::string& src, const std::string& dst, uint8_t proto, size_t payloadLen,
                        uint8_t ttl = 64) {
    Bytes h;
    h.push_back(0x45);
    h.push_back(0x00);
    put16(h, static_cast<uint16_t>(20 + payloadLen));
    put16(h, 0x1234);
    put16(h, 0x4000);  // DF
    h.push_back(ttl);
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

inline Bytes tcpHeader(uint16_t sport, uint16_t dport, uint8_t flags, uint32_t seq, uint32_t ack, uint16_t window,
                       bool withOptions, uint16_t mss = 1460, uint8_t wscale = 8) {
    Bytes h;
    put16(h, sport);
    put16(h, dport);
    put32(h, seq);
    put32(h, ack);
    uint8_t dataOffset = withOptions ? 8 : 5;
    h.push_back(static_cast<uint8_t>(dataOffset << 4));
    h.push_back(flags);
    put16(h, window);
    put16(h, 0);  // checksum (parsers do not verify TCP checksums)
    put16(h, 0);  // urgent
    if (withOptions) {
        h.push_back(2);
        h.push_back(4);
        put16(h, mss);
        h.push_back(1);
        h.push_back(3);
        h.push_back(3);
        h.push_back(wscale);
        h.push_back(4);
        h.push_back(2);
        h.push_back(1);
        h.push_back(1);
    }
    return h;
}

inline Bytes udpHeader(uint16_t sport, uint16_t dport, size_t payloadLen) {
    Bytes h;
    put16(h, sport);
    put16(h, dport);
    put16(h, static_cast<uint16_t>(8 + payloadLen));
    put16(h, 0);
    return h;
}

inline Bytes ethernetIpv4Tcp(const std::string& srcIp, const std::string& dstIp, uint16_t sport, uint16_t dport,
                             uint8_t flags, const Bytes& payload = {}, uint16_t window = 64240, uint8_t ttl = 64,
                             bool withOptions = false, uint16_t mss = 1460, uint8_t wscale = 8) {
    Bytes tcp = tcpHeader(sport, dport, flags, 1000, 2000, window, withOptions, mss, wscale);
    Bytes l4 = tcp;
    l4.insert(l4.end(), payload.begin(), payload.end());
    Bytes ip = ipv4Header(srcIp, dstIp, 6, l4.size(), ttl);
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

inline Bytes ethernetIpv4Udp(const std::string& srcIp, const std::string& dstIp, uint16_t sport, uint16_t dport,
                             const Bytes& payload = {}) {
    Bytes udp = udpHeader(sport, dport, payload.size());
    Bytes l4 = udp;
    l4.insert(l4.end(), payload.begin(), payload.end());
    Bytes ip = ipv4Header(srcIp, dstIp, 17, l4.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

inline Bytes arpPacket(uint16_t op, const Bytes& senderMac, const std::string& senderIp, const std::string& targetIp) {
    Bytes body;
    put16(body, 1);
    put16(body, 0x0800);
    body.push_back(6);
    body.push_back(4);
    put16(body, op);
    body.insert(body.end(), senderMac.begin(), senderMac.end());
    Bytes sip = ipBytes(senderIp);
    body.insert(body.end(), sip.begin(), sip.end());
    Bytes zeros(6, 0);
    body.insert(body.end(), zeros.begin(), zeros.end());
    Bytes tip = ipBytes(targetIp);
    body.insert(body.end(), tip.begin(), tip.end());
    Bytes out = ethHeader(senderMac, Bytes(6, 0xFF), 0x0806);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

inline Bytes dnsName(const std::string& name) {
    Bytes out;
    size_t start = 0;
    while (start < name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        size_t len = dot - start;
        if (len == 0 || len > 63) break;
        out.push_back(static_cast<uint8_t>(len));
        out.insert(out.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                   name.begin() + static_cast<std::ptrdiff_t>(dot));
        start = dot + 1;
    }
    out.push_back(0);
    return out;
}

inline Bytes dnsQuery(const std::string& name, uint16_t id = 0x4242) {
    Bytes m;
    put16(m, id);
    put16(m, 0x0100);  // standard query, recursion desired
    put16(m, 1);       // qdcount
    put16(m, 0);
    put16(m, 0);
    put16(m, 0);
    Bytes n = dnsName(name);
    m.insert(m.end(), n.begin(), n.end());
    put16(m, 1);  // A
    put16(m, 1);  // IN
    return m;
}

inline Bytes dnsResponseA(const std::string& name, const std::string& ip, uint16_t id = 0x4242) {
    Bytes m;
    put16(m, id);
    put16(m, 0x8180);  // response, recursion available
    put16(m, 1);
    put16(m, 1);
    put16(m, 0);
    put16(m, 0);
    Bytes n = dnsName(name);
    m.insert(m.end(), n.begin(), n.end());
    put16(m, 1);
    put16(m, 1);
    // answer with compression pointer to offset 12
    put16(m, 0xC00C);
    put16(m, 1);
    put16(m, 1);
    put32(m, 300);
    put16(m, 4);
    Bytes a = ipBytes(ip);
    m.insert(m.end(), a.begin(), a.end());
    return m;
}

inline Bytes dnsResponseAAAA(const std::string& name, const std::array<uint8_t, 16>& addr, uint16_t id = 0x4242) {
    Bytes m;
    put16(m, id);
    put16(m, 0x8180);
    put16(m, 1);
    put16(m, 1);
    put16(m, 0);
    put16(m, 0);
    Bytes n = dnsName(name);
    m.insert(m.end(), n.begin(), n.end());
    put16(m, 28);  // AAAA
    put16(m, 1);
    put16(m, 0xC00C);
    put16(m, 28);
    put16(m, 1);
    put32(m, 300);
    put16(m, 16);
    m.insert(m.end(), addr.begin(), addr.end());
    return m;
}

inline Bytes dnsResponseCname(const std::string& name, const std::string& canonical, uint16_t id = 0x4242) {
    Bytes m;
    put16(m, id);
    put16(m, 0x8180);
    put16(m, 1);
    put16(m, 1);
    put16(m, 0);
    put16(m, 0);
    Bytes n = dnsName(name);
    m.insert(m.end(), n.begin(), n.end());
    put16(m, 1);
    put16(m, 1);
    put16(m, 0xC00C);
    put16(m, 5);  // CNAME
    put16(m, 1);
    put32(m, 300);
    Bytes rdata = dnsName(canonical);
    put16(m, static_cast<uint16_t>(rdata.size()));
    m.insert(m.end(), rdata.begin(), rdata.end());
    return m;
}

inline Bytes httpGet(const std::string& host, const std::string& path, const std::string& agent,
                     const std::string& extraHeader = {}) {
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + agent + "\r\n";
    if (!extraHeader.empty()) req += extraHeader + "\r\n";
    req += "Accept: */*\r\n\r\n";
    return Bytes(req.begin(), req.end());
}

inline Bytes httpPostForm(const std::string& host, const std::string& path, const std::string& body) {
    std::string req = "POST " + path + " HTTP/1.1\r\nHost: " + host +
                      "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                      std::to_string(body.size()) + "\r\n\r\n" + body;
    return Bytes(req.begin(), req.end());
}

inline Bytes tlsClientHello(const std::string& sni, uint16_t legacyVersion = 0x0303) {
    Bytes ext;
    // server_name
    Bytes sniList;
    sniList.push_back(0);
    put16(sniList, static_cast<uint16_t>(sni.size()));
    sniList.insert(sniList.end(), sni.begin(), sni.end());
    Bytes sniExt;
    put16(sniExt, static_cast<uint16_t>(sniList.size()));
    sniExt.insert(sniExt.end(), sniList.begin(), sniList.end());
    put16(ext, 0);
    put16(ext, static_cast<uint16_t>(sniExt.size()));
    ext.insert(ext.end(), sniExt.begin(), sniExt.end());
    // supported_groups: x25519(29), secp256r1(23)
    Bytes groups;
    put16(groups, 4);
    put16(groups, 29);
    put16(groups, 23);
    put16(ext, 10);
    put16(ext, static_cast<uint16_t>(groups.size()));
    ext.insert(ext.end(), groups.begin(), groups.end());
    // ec_point_formats: uncompressed
    Bytes formats;
    formats.push_back(1);
    formats.push_back(0);
    put16(ext, 11);
    put16(ext, static_cast<uint16_t>(formats.size()));
    ext.insert(ext.end(), formats.begin(), formats.end());

    Bytes body;
    put16(body, legacyVersion);
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i));
    body.push_back(0);  // session id length
    put16(body, 4);     // cipher suites length
    put16(body, 0x1301);
    put16(body, 0x1302);
    body.push_back(1);  // compression methods length
    body.push_back(0);
    put16(body, static_cast<uint16_t>(ext.size()));
    body.insert(body.end(), ext.begin(), ext.end());

    Bytes hs;
    hs.push_back(1);
    hs.push_back(static_cast<uint8_t>((body.size() >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    hs.insert(hs.end(), body.begin(), body.end());

    Bytes rec;
    rec.push_back(0x16);
    put16(rec, 0x0301);
    put16(rec, static_cast<uint16_t>(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

inline Bytes dhcpDiscover(const std::string& hostname) {
    Bytes m(240, 0);
    m[0] = 1;  // BOOTREQUEST
    m[1] = 1;  // ethernet
    m[2] = 6;  // hardware length
    m[4] = 0x11;
    m[5] = 0x22;
    m[6] = 0x33;
    m[7] = 0x44;
    m[236] = 0x63;
    m[237] = 0x82;
    m[238] = 0x53;
    m[239] = 0x63;
    m.push_back(53);
    m.push_back(1);
    m.push_back(1);  // DISCOVER
    m.push_back(12);
    m.push_back(static_cast<uint8_t>(hostname.size()));
    m.insert(m.end(), hostname.begin(), hostname.end());
    m.push_back(60);
    m.push_back(4);
    m.insert(m.end(), {'M', 'S', 'F', 'T'});
    m.push_back(255);
    return m;
}

inline Bytes dhcpAck(const Bytes& chaddr, const std::string& yiaddr, const std::string& hostname = {}) {
    Bytes m(240, 0);
    m[0] = 2;  // BOOTREPLY
    m[1] = 1;
    m[2] = 6;
    Bytes addr = ipBytes(yiaddr);
    for (size_t i = 0; i < 4 && i < addr.size(); ++i) m[16 + i] = addr[i];
    for (size_t i = 0; i < 6 && i < chaddr.size(); ++i) m[28 + i] = chaddr[i];
    m[236] = 0x63;
    m[237] = 0x82;
    m[238] = 0x53;
    m[239] = 0x63;
    m.push_back(53);
    m.push_back(1);
    m.push_back(5);  // ACK
    if (!hostname.empty()) {
        m.push_back(12);
        m.push_back(static_cast<uint8_t>(hostname.size()));
        m.insert(m.end(), hostname.begin(), hostname.end());
    }
    m.push_back(255);
    return m;
}

// 16 raw bytes for an IPv6 address. Tests use documentation prefixes.
inline Bytes ipv6Bytes(const std::array<uint8_t, 16>& a) {
    return Bytes(a.begin(), a.end());
}

// Builds 2001:db8::/32 with four host groups: 2001:db8:g4:g5:g6:g7.
inline std::array<uint8_t, 16> ipv6Addr(uint16_t g4, uint16_t g5, uint16_t g6, uint16_t g7) {
    return {static_cast<uint8_t>(0x20), static_cast<uint8_t>(0x01),
            static_cast<uint8_t>(0x0d), static_cast<uint8_t>(0xb8),
            static_cast<uint8_t>(g4 >> 8), static_cast<uint8_t>(g4 & 0xFF),
            static_cast<uint8_t>(g5 >> 8), static_cast<uint8_t>(g5 & 0xFF),
            static_cast<uint8_t>(g6 >> 8), static_cast<uint8_t>(g6 & 0xFF),
            static_cast<uint8_t>(g7 >> 8), static_cast<uint8_t>(g7 & 0xFF),
            0, 0, 0, 0};
}

inline Bytes ipv6Header(const Bytes& src, const Bytes& dst, uint8_t nextHeader, size_t payloadLen,
                        uint8_t hopLimit = 64) {
    Bytes h;
    h.push_back(0x60);
    h.push_back(0x00);
    h.push_back(0x00);
    h.push_back(0x00);
    put16(h, static_cast<uint16_t>(payloadLen));
    h.push_back(nextHeader);
    h.push_back(hopLimit);
    h.insert(h.end(), src.begin(), src.end());
    h.insert(h.end(), dst.begin(), dst.end());
    return h;
}

inline Bytes ethernetIpv6Tcp(const Bytes& srcIp, const Bytes& dstIp, uint16_t sport, uint16_t dport,
                             uint8_t flags, const Bytes& payload = {}) {
    Bytes tcp = tcpHeader(sport, dport, flags, 1000, 2000, 64240, false);
    Bytes l4 = tcp;
    l4.insert(l4.end(), payload.begin(), payload.end());
    Bytes ip = ipv6Header(srcIp, dstIp, 6, l4.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x86DD);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

inline Bytes ethernetIpv6Udp(const Bytes& srcIp, const Bytes& dstIp, uint16_t sport, uint16_t dport,
                             const Bytes& payload = {}) {
    Bytes udp = udpHeader(sport, dport, payload.size());
    Bytes l4 = udp;
    l4.insert(l4.end(), payload.begin(), payload.end());
    Bytes ip = ipv6Header(srcIp, dstIp, 17, l4.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x86DD);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), l4.begin(), l4.end());
    return out;
}

inline Bytes icmpEcho(uint8_t type, uint8_t code, uint16_t id, uint16_t seq, const Bytes& payload = {}) {
    Bytes h;
    h.push_back(type);
    h.push_back(code);
    put16(h, 0);  // parsers do not verify the ICMP checksum
    put16(h, id);
    put16(h, seq);
    h.insert(h.end(), payload.begin(), payload.end());
    return h;
}

inline Bytes ethernetIpv4Icmp(const std::string& srcIp, const std::string& dstIp, uint8_t type,
                              uint8_t code, uint16_t id = 1, uint16_t seq = 1,
                              const Bytes& payload = {}) {
    Bytes icmp = icmpEcho(type, code, id, seq, payload);
    Bytes ip = ipv4Header(srcIp, dstIp, 1, icmp.size());
    Bytes out = ethHeader(macBytes(0x01), macBytes(0x02), 0x0800);
    out.insert(out.end(), ip.begin(), ip.end());
    out.insert(out.end(), icmp.begin(), icmp.end());
    return out;
}

inline std::shared_ptr<nsx::RawPacket> rawPacket(const Bytes& data, int64_t sec, int64_t usec = 0,
                                                 nsx::LinkType link = nsx::LinkType::Ethernet) {
    auto p = std::make_shared<nsx::RawPacket>();
    p->data = data;
    p->caplen = static_cast<uint32_t>(data.size());
    p->origlen = p->caplen;
    p->ts_sec = sec;
    p->ts_usec = usec;
    p->link = link;
    return p;
}

inline nsx::ParsedPacket parse(const Bytes& data, int64_t sec = 1700000000, int64_t usec = 0,
                               nsx::LinkType link = nsx::LinkType::Ethernet) {
    return nsx::parsePacket(rawPacket(data, sec, usec, link));
}

}  // namespace nstest
