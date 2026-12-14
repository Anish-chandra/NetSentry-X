#include "proto/Parsers.h"

#include "proto/AppParsers.h"

#include <algorithm>
#include <cstring>
#include <winsock2.h>

namespace nsx {
namespace {

inline uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void setMac(MacAddr& m, const uint8_t* d) {
    std::memcpy(m.bytes.data(), d, 6);
    m.valid = true;
}

void setV4(IpAddress& ip, const uint8_t* d) {
    ip.v6 = false;
    ip.valid = true;
    ip.bytes.fill(0);
    std::memcpy(ip.bytes.data(), d, 4);
}

void setV6(IpAddress& ip, const uint8_t* d) {
    ip.v6 = true;
    ip.valid = true;
    std::memcpy(ip.bytes.data(), d, 16);
}

void parseArp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 8) {
        p.error = "truncated ARP";
        return;
    }
    p.arp = true;
    p.arp_op = rd16(d + 6);
    uint16_t hlen = d[4], plen = d[5];
    uint16_t htype = rd16(d + 0), ptype = rd16(d + 2);
    size_t need = 8 + 2 * (size_t(hlen) + plen);
    if (need > n || hlen != 6 || plen != 4 || htype != 1 || ptype != 0x0800) {
        if (need > n) p.error = "truncated ARP body";
        return;
    }
    setMac(p.arp_sender_mac, d + 8);
    setV4(p.arp_sender_ip, d + 8 + hlen);
    // Target hardware address follows the sender address, then target protocol address.
    setV4(p.arp_target_ip, d + 8 + hlen + plen + hlen);
    p.arp_gratuitous = (p.arp_op == 1 && p.arp_sender_ip == p.arp_target_ip);
    // Mirror the ARP addresses into the L3 fields so tables and details show them.
    p.src_ip = p.arp_sender_ip;
    p.dst_ip = p.arp_target_ip;
}

void parseTcp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 20) {
        p.error = "truncated TCP header";
        return;
    }
    p.src_port = rd16(d);
    p.dst_port = rd16(d + 2);
    p.seq = rd32(d + 4);
    p.ack = rd32(d + 8);
    size_t doff = size_t(d[12] >> 4) * 4;
    if (doff < 20 || doff > n) {
        p.error = "invalid TCP data offset";
        return;
    }
    p.tcp_flags = d[13];
    p.window = rd16(d + 14);
    // Options: MSS(2), WScale(3), SACK(4), timestamps(8).
    size_t off = 20;
    while (off < doff) {
        uint8_t kind = d[off];
        if (kind == 0) break;
        if (kind == 1) {
            ++off;
            continue;
        }
        if (off + 1 >= doff) break;
        uint8_t len = d[off + 1];
        if (len < 2 || off + len > doff) break;
        if (kind == 2 && len == 4) {
            p.mss = rd16(d + off + 2);
        } else if (kind == 3 && len == 3) {
            p.wscale = d[off + 2];
        }
        off += len;
    }
    p.l4 = true;
    p.payload_offset = static_cast<size_t>((d - p.raw->data.data())) + doff;
    p.payload_len = n - doff;
}

void parseUdp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 8) {
        p.error = "truncated UDP header";
        return;
    }
    p.src_port = rd16(d);
    p.dst_port = rd16(d + 2);
    uint16_t ulen = rd16(d + 4);
    size_t avail = n - 8;
    size_t payload = avail;
    if (ulen >= 8) {
        size_t claimed = ulen - 8;
        if (claimed > avail) {
            if (!p.error.empty()) p.error += "; ";
            p.error += "UDP length exceeds captured data";
        } else {
            payload = claimed;
        }
    } else {
        p.error = "UDP length below header size";
    }
    p.l4 = true;
    p.payload_offset = static_cast<size_t>((d - p.raw->data.data())) + 8;
    p.payload_len = payload;
}

void parseIcmp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 4) {
        p.error = "truncated ICMP header";
        return;
    }
    p.icmp_type = d[0];
    p.icmp_code = d[1];
    p.l4 = true;
    p.payload_offset = static_cast<size_t>((d - p.raw->data.data())) + 4;
    p.payload_len = n - 4;
}

void parseIpv4(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 20) {
        p.error = "truncated IPv4 header";
        return;
    }
    uint8_t ver = d[0] >> 4;
    size_t ihl = size_t(d[0] & 0x0F) * 4;
    if (ver != 4) {
        p.error = "invalid IPv4 version";
        return;
    }
    if (ihl < 20 || ihl > n) {
        p.error = "invalid IPv4 header length";
        return;
    }
    uint16_t total = rd16(d + 2);
    if (total < ihl) {
        p.error = "IPv4 total length below header length";
        return;
    }
    size_t avail = std::min<size_t>(n, total);
    if (total > n) {
        if (!p.error.empty()) p.error += "; ";
        p.error += "IPv4 length exceeds captured data";
    }
    p.ip_version = 4;
    p.ip_total_len = total;
    p.ttl = d[8];
    p.ip_proto = d[9];
    p.ip_checksum_ok = internetChecksum(d, ihl) == 0;
    setV4(p.src_ip, d + 12);
    setV4(p.dst_ip, d + 16);

    uint16_t frag = rd16(d + 6);
    bool moreFrag = (frag & 0x2000) != 0;
    uint16_t fragOff = frag & 0x1FFF;
    p.fragmented = moreFrag || fragOff != 0;

    if (fragOff != 0) {
        // Non-initial fragment: no transport header in this packet.
        return;
    }
    const uint8_t* l4 = d + ihl;
    size_t l4len = avail - ihl;
    switch (p.ip_proto) {
        case 6: parseTcp(p, l4, l4len); break;
        case 17: parseUdp(p, l4, l4len); break;
        case 1:
        case 58: parseIcmp(p, l4, l4len); break;
        default: break;
    }
}

void parseIpv6(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 40) {
        p.error = "truncated IPv6 header";
        return;
    }
    uint16_t plen = rd16(d + 4);
    p.ip_version = 6;
    p.ip_total_len = static_cast<uint16_t>(std::min<size_t>(n, 40 + size_t(plen)));
    p.ttl = d[7];
    p.ip_proto = d[6];
    setV6(p.src_ip, d + 8);
    setV6(p.dst_ip, d + 24);

    size_t off = 40;
    size_t end = n;
    if (plen > 0) end = std::min(n, 40 + size_t(plen));
    uint8_t next = p.ip_proto;
    int guard = 0;
    while ((next == 0 || next == 43 || next == 60 || next == 51) && guard++ < 8) {
        if (off + 2 > end) {
            p.error = "truncated IPv6 extension header";
            return;
        }
        uint8_t nh = d[off];
        size_t hlen = (size_t(d[off + 1]) + 1) * 8;
        if (off + hlen > end || hlen < 8) {
            p.error = "invalid IPv6 extension header length";
            return;
        }
        off += hlen;
        next = nh;
    }
    if (next == 44) {
        p.fragmented = true;
        if (off + 8 > end) {
            p.error = "truncated IPv6 fragment header";
            return;
        }
        uint8_t nh = d[off];
        uint16_t fragField = rd16(d + off + 2);
        size_t fragOff = (fragField & 0xFFF8) >> 3;
        off += 8;
        next = nh;
        if (fragOff != 0) return;
    }
    p.ip_proto = next;
    if (off > end) {
        p.error = "IPv6 payload truncated";
        return;
    }
    const uint8_t* l4 = d + off;
    size_t l4len = end - off;
    switch (next) {
        case 6: parseTcp(p, l4, l4len); break;
        case 17: parseUdp(p, l4, l4len); break;
        case 58: parseIcmp(p, l4, l4len); break;
        default: break;
    }
}

}  // namespace

uint16_t internetChecksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) sum += rd16(data + i);
    if (i < len) sum += static_cast<uint16_t>(uint16_t(data[i]) << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

ParsedPacket parsePacket(std::shared_ptr<const RawPacket> raw) {
    ParsedPacket p;
    p.raw = std::move(raw);
    if (!p.raw || p.raw->data.empty()) {
        p.error = "empty packet";
        return p;
    }
    const uint8_t* d = p.raw->data.data();
    size_t n = p.raw->data.size();

    const uint8_t* l3 = nullptr;
    size_t l3len = 0;
    uint16_t l3type = 0;

    switch (p.raw->link) {
        case LinkType::Ethernet: {
            if (n < 14) {
                p.error = "truncated Ethernet frame";
                return p;
            }
            setMac(p.src_mac, d + 6);
            setMac(p.dst_mac, d);
            uint16_t et = rd16(d + 12);
            size_t off = 14;
            for (int i = 0; i < 2 && (et == 0x8100 || et == 0x88A8 || et == 0x9100); ++i) {
                if (off + 4 > n) {
                    p.error = "truncated VLAN tag";
                    return p;
                }
                p.has_vlan = true;
                p.vlan = rd16(d + off) & 0x0FFF;
                et = rd16(d + off + 2);
                off += 4;
            }
            l3type = et;
            l3 = d + off;
            l3len = n - off;
            break;
        }
        case LinkType::LinuxSll: {
            if (n < 16) {
                p.error = "truncated SLL header";
                return p;
            }
            l3type = rd16(d + 14);
            l3 = d + 16;
            l3len = n - 16;
            break;
        }
        case LinkType::Null: {
            if (n < 4) {
                p.error = "truncated NULL header";
                return p;
            }
            // The family field is in host byte order. Little-endian files are
            // the common case; fall back to big-endian for BSD captures.
            const uint32_t le = uint32_t(d[0]) | (uint32_t(d[1]) << 8) | (uint32_t(d[2]) << 16) |
                                (uint32_t(d[3]) << 24);
            auto known = [](uint32_t f) { return f == 2 || f == 10 || f == 24 || f == 28 || f == 30; };
            const uint32_t fam = known(le) ? le : rd32(d);
            l3type = (fam == 2 || fam == 24) ? 0x0800 : (fam == 10 || fam == 28 || fam == 30) ? 0x86DD : 0;
            l3 = d + 4;
            l3len = n - 4;
            break;
        }
        case LinkType::Raw: {
            if (n < 1) {
                p.error = "empty raw packet";
                return p;
            }
            l3type = (d[0] >> 4) == 6 ? 0x86DD : 0x0800;
            l3 = d;
            l3len = n;
            break;
        }
        default:
            p.error = "unsupported link type";
            return p;
    }

    p.ethertype = l3type;
    if (l3type == 0x0800) {
        parseIpv4(p, l3, l3len);
    } else if (l3type == 0x86DD) {
        parseIpv6(p, l3, l3len);
    } else if (l3type == 0x0806) {
        parseArp(p, l3, l3len);
    } else {
        p.error = "unsupported ethertype";
        return p;
    }

    if (p.l4 && p.payload_len > 0) {
        const uint8_t* pl = p.payload();
        if (pl) parseApplication(p, pl, p.payload_len);
    }
    p.parsed = p.error.empty();
    return p;
}

}  // namespace nsx
