#include "core/Types.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
#include <ctime>
#include <mutex>
#include <sstream>

namespace nsx {

const char* linkTypeName(LinkType t) {
    switch (t) {
        case LinkType::Null: return "NULL";
        case LinkType::Ethernet: return "Ethernet";
        case LinkType::Raw: return "Raw IP";
        case LinkType::LinuxSll: return "Linux SLL";
        default: return "Unknown";
    }
}

const char* appProtoName(AppProto p) {
    switch (p) {
        case AppProto::HTTP: return "HTTP";
        case AppProto::TLS: return "TLS";
        case AppProto::DNS: return "DNS";
        case AppProto::DHCP: return "DHCP";
        case AppProto::SSH: return "SSH";
        case AppProto::QUIC: return "QUIC";
        case AppProto::NTP: return "NTP";
        case AppProto::MDNS: return "mDNS";
        case AppProto::SMB: return "SMB";
        case AppProto::FTP: return "FTP";
        case AppProto::SMTP: return "SMTP";
        case AppProto::NetBIOS: return "NetBIOS";
        case AppProto::SNMP: return "SNMP";
        default: return "-";
    }
}

std::string MacAddr::str() const {
    if (!valid) return "-";
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", bytes[0], bytes[1], bytes[2], bytes[3],
                  bytes[4], bytes[5]);
    return buf;
}

bool MacAddr::is_broadcast() const {
    return valid && bytes[0] == 0xFF && bytes[1] == 0xFF && bytes[2] == 0xFF && bytes[3] == 0xFF &&
           bytes[4] == 0xFF && bytes[5] == 0xFF;
}

bool MacAddr::is_multicast() const { return valid && (bytes[0] & 0x01) != 0; }

bool MacAddr::is_local_administered() const { return valid && (bytes[0] & 0x02) != 0; }

std::string IpAddress::str() const {
    if (!valid) return "-";
    char buf[64] = {0};
    if (v6) {
        if (!InetNtopA(AF_INET6, bytes.data(), buf, sizeof(buf))) return "-";
    } else {
        if (!InetNtopA(AF_INET, bytes.data(), buf, sizeof(buf))) return "-";
    }
    return buf;
}

bool IpAddress::is_multicast() const {
    if (!valid) return false;
    return v6 ? bytes[0] == 0xFF : (bytes[0] & 0xF0) == 0xE0;
}

bool IpAddress::is_private() const {
    if (!valid) return false;
    if (v6) return (bytes[0] & 0xFE) == 0xFC;  // fc00::/7 unique local
    return bytes[0] == 10 || (bytes[0] == 172 && (bytes[1] & 0xF0) == 16) ||
           (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 169 && bytes[1] == 254);
}

bool IpAddress::is_link_local() const {
    if (!valid) return false;
    if (v6) return bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80;
    return bytes[0] == 169 && bytes[1] == 254;
}

bool IpAddress::is_loopback() const {
    if (!valid) return false;
    if (v6) {
        for (int i = 0; i < 15; ++i)
            if (bytes[i] != 0) return false;
        return bytes[15] == 1;
    }
    return bytes[0] == 127;
}

bool IpAddress::sameSubnet(const IpAddress& other, uint8_t prefixLen) const {
    if (!valid || !other.valid || v6 != other.v6) return false;
    int maxBits = v6 ? 128 : 32;
    if (prefixLen > maxBits) prefixLen = static_cast<uint8_t>(maxBits);
    const int totalBytes = v6 ? 16 : 4;
    int fullBytes = prefixLen / 8;
    int remBits = prefixLen % 8;
    for (int i = 0; i < fullBytes && i < totalBytes; ++i)
        if (bytes[i] != other.bytes[i]) return false;
    if (remBits && fullBytes < totalBytes) {
        uint8_t mask = static_cast<uint8_t>(0xFF << (8 - remBits));
        if ((bytes[fullBytes] & mask) != (other.bytes[fullBytes] & mask)) return false;
    }
    return true;
}

std::string ParsedPacket::tcpFlagString() const {
    if (!l4 || ip_proto != 6) return {};
    std::string s;
    if (tcp_flags & TH_SYN) s += "S";
    if (tcp_flags & TH_ACK) s += "A";
    if (tcp_flags & TH_FIN) s += "F";
    if (tcp_flags & TH_RST) s += "R";
    if (tcp_flags & TH_PSH) s += "P";
    if (tcp_flags & TH_URG) s += "U";
    return s.empty() ? "-" : s;
}

std::string ParsedPacket::summary() const {
    std::ostringstream os;
    if (arp) {
        os << "ARP " << arp_sender_ip.str() << " -> " << arp_target_ip.str()
           << (arp_op == 1 ? " request" : arp_op == 2 ? " reply" : " other");
        return os.str();
    }
    os << (ip_version == 6 ? "IPv6" : "IPv4") << " " << src_ip.str();
    if (l4) {
        os << ":" << src_port;
    }
    os << " -> " << dst_ip.str();
    if (l4) os << ":" << dst_port;
    os << " " << (ip_proto == 6 ? "TCP" : ip_proto == 17 ? "UDP" : ip_proto == 1 ? "ICMP" : "IP");
    if (ip_proto == 6) os << " [" << tcpFlagString() << "]";
    if (app.proto != AppProto::Unknown) os << " " << appProtoName(app.proto);
    if (!app.dns_query.empty()) os << " q=" << app.dns_query;
    if (!app.tls_sni.empty()) os << " sni=" << app.tls_sni;
    if (!app.http_host.empty()) os << " host=" << app.http_host;
    if (!error.empty()) os << " (" << error << ")";
    return os.str();
}

std::string formatBytes(uint64_t bytes) {
    static const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        ++u;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), u == 0 ? "%.0f %s" : "%.2f %s", v, units[u]);
    return buf;
}

std::string formatRate(double bytesPerSec) {
    if (bytesPerSec < 0) bytesPerSec = 0;
    static const char* units[] = {"B/s", "KB/s", "MB/s", "GB/s"};
    int u = 0;
    while (bytesPerSec >= 1024.0 && u < 3) {
        bytesPerSec /= 1024.0;
        ++u;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f %s", bytesPerSec, units[u]);
    return buf;
}

std::string formatCount(uint64_t value) {
    std::string s = std::to_string(value);
    std::string out;
    int c = 0;
    for (auto it = s.rbegin(); it != s.rend(); ++it) {
        if (c && c % 3 == 0) out.push_back(',');
        out.push_back(*it);
        ++c;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

std::string formatTimeLocal(const TimePoint& tp, bool withDate) {
    std::time_t t = Clock::to_time_t(tp);
    auto us = std::chrono::duration_cast<std::chrono::microseconds>(tp.time_since_epoch()).count() % 1000000;
    if (us < 0) us += 1000000;
    tm local{};
    localtime_s(&local, &t);
    char buf[64];
    if (withDate) {
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d", local.tm_year + 1900,
                      local.tm_mon + 1, local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec);
    } else {
        std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%03lld", local.tm_hour, local.tm_min, local.tm_sec,
                      static_cast<long long>(us / 1000));
    }
    return buf;
}

namespace {
struct OuiEntry {
    uint32_t prefix;  // upper 24 bits
    const char* vendor;
};
// A compact vendor list for the most common OUIs seen on office and home LANs.
const OuiEntry kOui[] = {
    {0x00000C, "Cisco"},        {0x000142, "Cisco"},         {0x001B54, "Cisco"},
    {0x001A2B, "Cisco"},        {0x005056, "VMware"},        {0x000C29, "VMware"},
    {0x001C14, "VMware"},       {0x080027, "VirtualBox"},    {0x525400, "QEMU/KVM"},
    {0x00155D, "Microsoft Hyper-V"}, {0x000D3A, "Microsoft"}, {0x7C1E52, "Microsoft"},
    {0x001DD8, "Microsoft"},    {0x3C5A37, "Samsung"},       {0x8C7712, "Samsung"},
    {0x002454, "Samsung"},      {0x0017C9, "Samsung"},       {0x001CB3, "Apple"},
    {0x0026BB, "Apple"},        {0xF0DBF8, "Apple"},         {0xBC9FEF, "Apple"},
    {0xACBC32, "Apple"},        {0x3C0754, "Apple"},         {0x9C207B, "Apple"},
    {0x001451, "Apple"},        {0x001124, "Apple"},         {0x001B63, "Apple"},
    {0x002608, "Apple"},        {0x600308, "Apple"},         {0x14109F, "Apple"},
    {0x001E52, "Apple"},        {0x001F5B, "Apple"},         {0x002332, "Apple"},
    {0x04421A, "ASUSTek"},      {0x2C56DC, "ASUSTek"},       {0x1C872C, "ASUSTek"},
    {0x04D4C4, "ASUSTek"},      {0x001FC6, "ASUSTek"},       {0xF46D04, "ASUSTek"},
    {0x001DD9, "Hon Hai/Foxconn"}, {0x0026B9, "Dell"},       {0x14FEB5, "Dell"},
    {0x18A99B, "Dell"},         {0xF8BC12, "Dell"},          {0xB88584, "Dell"},
    {0x001B21, "Intel"},        {0x0021F6, "Intel"},         {0x3C9509, "Intel"},
    {0x00AA00, "Intel"},        {0x8C8D28, "Intel"},         {0x9C7BEF, "Intel"},
    {0x001C42, "Parallels"},    {0x0050F2, "Microsoft"},
    {0x00248C, "ASUSTek"},      {0x001E58, "D-Link"},        {0x1CBDB9, "D-Link"},
    {0x000D88, "D-Link"},       {0x1C7EE5, "D-Link"},        {0xF07D68, "D-Link"},
    {0x0024B2, "Netgear"},      {0x20E52A, "Netgear"},       {0x9C3DCF, "Netgear"},
    {0x000FB5, "Netgear"},      {0x0022B0, "D-Link"},        {0x0018E7, "F5 Networks"},
    {0x001C10, "Cisco-Linksys"}, {0x001310, "Cisco-Linksys"}, {0x0018F8, "Cisco-Linksys"},
    {0x001E0B, "HP"},           {0x3C4A92, "HP"},            {0x9457A5, "HP"},
    {0x0025B3, "HP"},           {0x000E7F, "HP"},            {0x001B78, "HP"},
    {0x0026F2, "Netgear"},      {0x001F33, "Netgear"},       {0xE091F5, "Netgear"},
    {0x001E2A, "Netgear"},      {0x0050BA, "D-Link"},        {0x00089B, "ICP Electronics"},
    {0x00E04C, "Realtek"},      {0x001C4A, "AVM (Fritz!Box)"},
};

std::string ouiString(const MacAddr& mac) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02X%02X%02X", mac.bytes[0], mac.bytes[1], mac.bytes[2]);
    return buf;
}
}  // namespace

std::string macVendorFor(const MacAddr& mac) {
    if (!mac.valid) return "Unknown";
    if (mac.is_broadcast()) return "Broadcast";
    if (mac.is_multicast()) return "Multicast";
    if (mac.is_local_administered()) return "Locally administered (private/random)";
    uint32_t prefix = (uint32_t(mac.bytes[0]) << 16) | (uint32_t(mac.bytes[1]) << 8) | mac.bytes[2];
    for (const auto& e : kOui) {
        if (e.vendor && e.prefix == prefix) return e.vendor;
    }
    return "OUI " + ouiString(mac);
}

}  // namespace nsx
