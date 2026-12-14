#pragma once
// Shared value types for the NetSentry X analysis pipeline.
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace nsx {

using Clock = std::chrono::system_clock;
using TimePoint = Clock::time_point;

enum class LinkType : uint32_t {
    Null = 0,
    Ethernet = 1,
    Raw = 101,
    LinuxSll = 113,
    Unknown = 0xFFFFFFFFu,
};

const char* linkTypeName(LinkType t);

struct RawPacket {
    uint64_t index{0};
    int64_t ts_sec{0};
    int64_t ts_usec{0};
    uint32_t caplen{0};
    uint32_t origlen{0};
    LinkType link{LinkType::Ethernet};
    std::vector<uint8_t> data;

    TimePoint timestamp() const {
        return TimePoint(std::chrono::seconds(ts_sec) + std::chrono::microseconds(ts_usec));
    }
};

struct MacAddr {
    std::array<uint8_t, 6> bytes{};
    bool valid{false};
    std::string str() const;
    bool is_broadcast() const;
    bool is_multicast() const;
    bool is_local_administered() const;
};

struct IpAddress {
    std::array<uint8_t, 16> bytes{};
    bool v6{false};
    bool valid{false};

    std::string str() const;
    bool is_multicast() const;
    bool is_private() const;
    bool is_link_local() const;
    bool is_loopback() const;
    bool sameSubnet(const IpAddress& other, uint8_t prefixLen) const;

    bool operator==(const IpAddress& o) const noexcept {
        return valid == o.valid && v6 == o.v6 && bytes == o.bytes;
    }
    bool operator!=(const IpAddress& o) const noexcept { return !(*this == o); }
    bool operator<(const IpAddress& o) const noexcept {
        if (v6 != o.v6) return v6 < o.v6;
        return bytes < o.bytes;
    }
};

struct IpAddressHash {
    size_t operator()(const IpAddress& a) const noexcept {
        size_t h = 1469598103934665603ull;
        for (uint8_t b : a.bytes) { h ^= b; h *= 1099511628211ull; }
        h ^= static_cast<size_t>(a.v6);
        return h;
    }
};

enum class AppProto : uint8_t {
    Unknown, HTTP, TLS, DNS, DHCP, SSH, QUIC, NTP, MDNS, SMB, FTP, SMTP, NetBIOS, SNMP,
};
const char* appProtoName(AppProto p);

enum TcpFlag : uint8_t {
    TH_FIN = 0x01, TH_SYN = 0x02, TH_RST = 0x04, TH_PSH = 0x08,
    TH_ACK = 0x10, TH_URG = 0x20, TH_ECE = 0x40, TH_CWR = 0x80,
};

struct AppInfo {
    AppProto proto{AppProto::Unknown};

    // DNS
    std::string dns_query;
    std::string dns_answer;
    std::string dns_type;
    uint16_t dns_rcode{0};
    bool dns_response{false};

    // HTTP
    std::string http_method;
    std::string http_host;
    std::string http_uri;
    std::string http_agent;
    int http_status{0};

    // TLS
    std::string tls_sni;
    std::string tls_version;
    std::string tls_alpn;
    std::string ja3_digest;
    std::string ja3_string;

    // DHCP
    std::string dhcp_hostname;
    std::string dhcp_vendor;
    std::string dhcp_type;
    std::string dhcp_requested;
    std::string dhcp_client_mac;   // chaddr field
    std::string dhcp_yiaddr;       // address offered to the client

    std::string ssh_banner;

    bool has_credentials{false};
    std::string cred_note;
    std::string note;
};

struct ParsedPacket {
    std::shared_ptr<const RawPacket> raw;
    bool parsed{false};
    std::string error;

    MacAddr src_mac, dst_mac;
    uint16_t ethertype{0};
    bool has_vlan{false};
    uint16_t vlan{0};

    uint8_t ip_version{0};
    IpAddress src_ip, dst_ip;
    uint8_t ip_proto{0};
    uint8_t ttl{0};
    uint16_t ip_total_len{0};
    bool fragmented{false};
    bool ip_checksum_ok{true};

    bool arp{false};
    uint16_t arp_op{0};
    MacAddr arp_sender_mac;
    IpAddress arp_sender_ip;
    IpAddress arp_target_ip;
    bool arp_gratuitous{false};

    bool l4{false};
    uint16_t src_port{0};
    uint16_t dst_port{0};
    uint8_t tcp_flags{0};
    uint32_t seq{0};
    uint32_t ack{0};
    uint16_t window{0};
    uint16_t mss{0};
    uint8_t wscale{255};
    uint8_t icmp_type{0};
    uint8_t icmp_code{0};

    size_t payload_offset{0};
    size_t payload_len{0};
    AppInfo app;

    TimePoint ts() const { return raw ? raw->timestamp() : TimePoint{}; }
    uint64_t index() const { return raw ? raw->index : 0; }
    const uint8_t* payload() const {
        if (!raw || payload_offset + payload_len > raw->data.size()) return nullptr;
        return raw->data.data() + payload_offset;
    }
    bool isSynOnly() const { return l4 && ip_proto == 6 && (tcp_flags & TH_SYN) && !(tcp_flags & TH_ACK); }
    bool isArp() const { return arp; }
    std::string summary() const;
    std::string tcpFlagString() const;
};

// ------------------------------------------------------------------ helpers
std::string formatBytes(uint64_t bytes);
std::string formatRate(double bytesPerSec);
std::string formatCount(uint64_t value);
std::string formatTimeLocal(const TimePoint& tp, bool withDate = true);
std::string macVendorFor(const MacAddr& mac);

}  // namespace nsx
