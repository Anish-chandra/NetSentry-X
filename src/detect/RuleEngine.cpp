#include "detect/RuleEngine.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <winsock2.h>
#include <ws2tcpip.h>

namespace nsx {
namespace {

constexpr size_t kMaxCounters = 8192;

uint32_t v4ToUint(const IpAddress& ip) {
    return (uint32_t(ip.bytes[0]) << 24) | (uint32_t(ip.bytes[1]) << 16) | (uint32_t(ip.bytes[2]) << 8) |
           uint32_t(ip.bytes[3]);
}

bool samePrefixV4(const IpAddress& ip, const IpAddress& net, uint8_t prefix) {
    if (ip.v6 || net.v6) {
        int fullBytes = prefix / 8;
        int rem = prefix % 8;
        for (int i = 0; i < fullBytes; ++i)
            if (ip.bytes[i] != net.bytes[i]) return false;
        if (rem) {
            uint8_t mask = static_cast<uint8_t>(0xFF << (8 - rem));
            if ((ip.bytes[fullBytes] & mask) != (net.bytes[fullBytes] & mask)) return false;
        }
        return true;
    }
    uint32_t mask = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - std::min<uint8_t>(prefix, 32)));
    return (v4ToUint(ip) & mask) == (v4ToUint(net) & mask);
}

std::string lower(const std::string& s) {
    std::string o = s;
    std::transform(o.begin(), o.end(), o.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return o;
}

}  // namespace

double shannonEntropy(const std::string& s) {
    if (s.empty()) return 0.0;
    std::array<double, 256> counts{};
    for (unsigned char c : s) counts[c] += 1.0;
    double entropy = 0.0;
    double len = static_cast<double>(s.size());
    for (double c : counts) {
        if (c <= 0) continue;
        double p = c / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool looksLikeDnsTunnel(const std::string& name) {
    if (name.size() < 45) return false;
    size_t firstDot = name.find('.');
    if (firstDot == std::string::npos) return false;
    std::string label = name.substr(0, firstDot);
    if (label.size() < 35) return false;
    int hexish = 0;
    for (unsigned char c : label) {
        if (std::isxdigit(c)) ++hexish;
    }
    double ratio = static_cast<double>(hexish) / static_cast<double>(label.size());
    return ratio > 0.8 || shannonEntropy(label) > 3.6;
}

bool looksLikeDgaDomain(const std::string& name) {
    if (name.size() < 10) return false;
    size_t dot = name.find('.');
    if (dot == std::string::npos) return false;
    std::string label = name.substr(0, dot);
    if (label.size() < 9) return false;
    int vowels = 0, digits = 0;
    for (unsigned char c : label) {
        char lc = static_cast<char>(std::tolower(c));
        if (lc == 'a' || lc == 'e' || lc == 'i' || lc == 'o' || lc == 'u') ++vowels;
        if (std::isdigit(c)) ++digits;
    }
    double vowelRatio = static_cast<double>(vowels) / static_cast<double>(label.size());
    double digitRatio = static_cast<double>(digits) / static_cast<double>(label.size());
    double entropy = shannonEntropy(label);
    if (vowelRatio < 0.18 && entropy > 3.2) return true;
    if (digitRatio > 0.35 && entropy > 3.0) return true;
    // Long consonant clusters are typical of generated domains.
    int longestConsonants = 0, run = 0;
    for (unsigned char c : label) {
        char lc = static_cast<char>(std::tolower(c));
        bool vowel = lc == 'a' || lc == 'e' || lc == 'i' || lc == 'o' || lc == 'u';
        run = (!vowel && std::isalpha(static_cast<unsigned char>(lc))) ? run + 1 : 0;
        longestConsonants = std::max(longestConsonants, run);
    }
    return longestConsonants >= 5 && label.size() >= 12;
}

RuleEngine::RuleEngine(DetectionSettings settings) {
    setSettings(settings);
}

void RuleEngine::setSettings(const DetectionSettings& s) {
    std::lock_guard<std::mutex> lk(mu_);
    settings_ = s;
    rebuildBlocklist(s.blocklistCidrs);
    rebuildRiskyPorts(s.riskyPortsList);
}

DetectionSettings RuleEngine::settings() const {
    std::lock_guard<std::mutex> lk(mu_);
    return settings_;
}

void RuleEngine::rebuildBlocklist(const std::vector<std::string>& cidrs) {
    blocklist_.clear();
    for (const auto& entry : cidrs) {
        std::string e = entry;
        e.erase(std::remove_if(e.begin(), e.end(), [](unsigned char c) { return std::isspace(c); }), e.end());
        if (e.empty()) continue;
        std::string addr = e;
        int prefix = -1;
        size_t slash = e.find('/');
        if (slash != std::string::npos) {
            addr = e.substr(0, slash);
            prefix = std::atoi(e.c_str() + slash + 1);
        }
        Cidr c;
        in_addr v4{};
        in6_addr v6{};
        if (InetPtonA(AF_INET, addr.c_str(), &v4) == 1) {
            c.net.v6 = false;
            std::memcpy(c.net.bytes.data(), &v4, 4);
            c.prefix = prefix < 0 ? 32 : static_cast<uint8_t>(std::min(prefix, 32));
            c.net.valid = true;
        } else if (InetPtonA(AF_INET6, addr.c_str(), &v6) == 1) {
            c.net.v6 = true;
            std::memcpy(c.net.bytes.data(), &v6, 16);
            c.prefix = prefix < 0 ? 128 : static_cast<uint8_t>(std::min(prefix, 128));
            c.net.valid = true;
        }
        if (c.net.valid) blocklist_.push_back(c);
    }
}

void RuleEngine::rebuildRiskyPorts(const std::vector<std::string>& ports) {
    riskyPorts_.clear();
    for (const auto& p : ports) {
        int v = std::atoi(p.c_str());
        if (v > 0 && v <= 65535) riskyPorts_.push_back(static_cast<uint16_t>(v));
    }
}

bool RuleEngine::isBlocked(const IpAddress& ip) const {
    if (!ip.valid) return false;
    for (const auto& c : blocklist_) {
        if (c.net.v6 != ip.v6) continue;
        if (samePrefixV4(ip, c.net, c.prefix)) return true;
    }
    return false;
}

void RuleEngine::prune(Counter& c, const TimePoint& now, int windowSec, size_t maxEvents) {
    auto cutoff = now - std::chrono::seconds(windowSec);
    while (!c.events.empty() && c.events.front().when < cutoff) c.events.pop_front();
    while (c.events.size() > maxEvents) c.events.pop_front();
}

bool RuleEngine::onCooldown(const std::string& key, const TimePoint& now, int cooldownSec) {
    auto it = cooldowns_.find(key);
    if (it != cooldowns_.end() && now < it->second) return true;
    cooldowns_[key] = now + std::chrono::seconds(cooldownSec);
    if (cooldowns_.size() > kMaxCounters) cooldowns_.clear();
    return false;
}

void RuleEngine::reset() {
    std::lock_guard<std::mutex> lk(mu_);
    counters_.clear();
    arpBindings_.clear();
    cooldowns_.clear();
    dnsLongQueries_.clear();
}

std::vector<AlertDraft> RuleEngine::inspect(const ParsedPacket& pkt, const TimePoint& now) {
    std::vector<AlertDraft> out;
    std::lock_guard<std::mutex> lk(mu_);
    if (counters_.size() > kMaxCounters) counters_.clear();

    const std::string src = pkt.src_ip.valid ? pkt.src_ip.str() : std::string();
    const std::string dst = pkt.dst_ip.valid ? pkt.dst_ip.str() : std::string();

    // ---------------------------------------------------------- ARP spoofing
    if (settings_.arpSpoof && pkt.arp && pkt.arp_sender_ip.valid && pkt.arp_sender_mac.valid) {
        const std::string ipStr = pkt.arp_sender_ip.str();
        const std::string macStr = pkt.arp_sender_mac.str();
        auto it = arpBindings_.find(ipStr);
        if (it == arpBindings_.end()) {
            if (arpBindings_.size() > kMaxCounters) arpBindings_.clear();
            arpBindings_[ipStr] = macStr;
        } else if (it->second != macStr && !onCooldown("arp:" + ipStr, now, 120)) {
            AlertDraft a;
            a.severity = Severity::High;
            a.ruleId = "ARP_SPOOF";
            a.title = "ARP binding changed for a known IP";
            a.detail = "The IP " + ipStr + " was announced by two different MAC addresses. This is the classic "
                       "signature of ARP cache poisoning or a duplicated address.";
            a.srcIp = ipStr;
            a.dstIp = pkt.arp_target_ip.valid ? pkt.arp_target_ip.str() : "";
            a.evidence = "previous MAC " + it->second + ", new MAC " + macStr +
                         (pkt.arp_gratuitous ? " (gratuitous ARP)" : " (ARP reply)");
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- blacklist
    if (settings_.blacklist && !blocklist_.empty() && pkt.dst_ip.valid && isBlocked(pkt.dst_ip) &&
        !onCooldown("bl:" + dst, now, 300)) {
        AlertDraft a;
        a.severity = Severity::High;
        a.ruleId = "BLOCKLIST_DEST";
        a.title = "Traffic to a blocklisted destination";
        a.detail = "A connection was attempted to " + dst + ", which matches your blocklist.";
        a.srcIp = src;
        a.dstIp = dst;
        a.evidence = pkt.summary();
        out.push_back(a);
    }

    // ---------------------------------------------------------- cleartext
    if (settings_.cleartextCredentials && pkt.app.has_credentials && !onCooldown("cred:" + src, now, 60)) {
        AlertDraft a;
        a.severity = Severity::Medium;
        a.ruleId = "CLEARTEXT_CREDENTIALS";
        a.title = "Credentials sent without encryption";
        a.detail = "Sensitive authentication data was visible in an unencrypted protocol.";
        a.srcIp = src;
        a.dstIp = dst;
        a.evidence = pkt.app.cred_note + " (" + dst + ":" + std::to_string(pkt.dst_port) + ")";
        out.push_back(a);
    }

    // ---------------------------------------------------------- weak TLS
    if (settings_.weakTls && pkt.app.proto == AppProto::TLS &&
        (pkt.app.tls_version == "TLS 1.0" || pkt.app.tls_version == "TLS 1.1" || pkt.app.tls_version == "SSL 3.0") &&
        !onCooldown("tls:" + src + dst, now, 300)) {
        AlertDraft a;
        a.severity = Severity::Medium;
        a.ruleId = "WEAK_TLS";
        a.title = "Obsolete TLS version negotiated";
        a.detail = "The client offered " + pkt.app.tls_version + ", which is deprecated and should be disabled.";
        a.srcIp = src;
        a.dstIp = dst;
        a.evidence = "SNI: " + (pkt.app.tls_sni.empty() ? std::string("-") : pkt.app.tls_sni) +
                     ", JA3 " + pkt.app.ja3_digest;
        out.push_back(a);
    }

    // ---------------------------------------------------------- risky ports
    if (settings_.riskyPorts && pkt.l4 && pkt.dst_ip.valid &&
        std::find(riskyPorts_.begin(), riskyPorts_.end(), pkt.dst_port) != riskyPorts_.end() &&
        !onCooldown("port:" + src + ":" + std::to_string(pkt.dst_port), now, 120)) {
        AlertDraft a;
        a.severity = Severity::Low;
        a.ruleId = "RISKY_PORT";
        a.title = "Connection to a risky service port";
        a.detail = "Traffic to TCP/UDP port " + std::to_string(pkt.dst_port) +
                   " was observed. This service is often unencrypted or exposed by mistake.";
        a.srcIp = src;
        a.dstIp = dst + ":" + std::to_string(pkt.dst_port);
        a.evidence = pkt.summary();
        out.push_back(a);
    }

    // ---------------------------------------------------------- port scan
    if (settings_.portScan && pkt.l4 && pkt.ip_proto == 6 && (pkt.tcp_flags & TH_SYN) && !(pkt.tcp_flags & TH_ACK) &&
        !src.empty()) {
        auto& c = counters_["scan:" + src];
        prune(c, now, settings_.portScanWindowSec, 4000);
        bool already = std::any_of(c.events.begin(), c.events.end(),
                                   [&](const WindowEntry& e) { return e.value == pkt.dst_port; });
        if (!already) c.events.push_back({now, pkt.dst_port});
        if (static_cast<int>(c.events.size()) >= settings_.portScanThreshold &&
            !onCooldown("scan:" + src, now, 120)) {
            AlertDraft a;
            a.severity = Severity::High;
            a.ruleId = "PORT_SCAN";
            a.title = "Vertical port scan detected";
            a.detail = src + " sent SYNs to " + std::to_string(c.events.size()) + " distinct ports within " +
                       std::to_string(settings_.portScanWindowSec) + " seconds.";
            a.srcIp = src;
            a.dstIp = dst;
            a.evidence = "first ports:";
            int shown = 0;
            for (const auto& e : c.events) {
                if (shown++ >= 8) break;
                a.evidence += " " + std::to_string(e.value);
            }
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- SYN flood
    if (settings_.synFlood && pkt.l4 && pkt.ip_proto == 6 && pkt.isSynOnly() && !dst.empty()) {
        auto& c = counters_["syn:" + dst];
        prune(c, now, 1, 20000);
        c.events.push_back({now, 0});
        if (c.events.size() >= 200 && !onCooldown("syn:" + dst, now, 60)) {
            AlertDraft a;
            a.severity = Severity::High;
            a.ruleId = "SYN_FLOOD";
            a.title = "SYN flood against a host";
            a.detail = dst + " received " + std::to_string(c.events.size()) + " connection attempts in one second.";
            a.srcIp = src;
            a.dstIp = dst;
            a.evidence = "SYN rate " + std::to_string(c.events.size()) + "/s";
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- ICMP flood
    if (settings_.icmpFlood && pkt.l4 && (pkt.ip_proto == 1 || pkt.ip_proto == 58) && !src.empty()) {
        auto& c = counters_["icmp:" + src];
        prune(c, now, 1, 20000);
        c.events.push_back({now, 0});
        if (c.events.size() >= 200 && !onCooldown("icmp:" + src, now, 60)) {
            AlertDraft a;
            a.severity = Severity::Medium;
            a.ruleId = "ICMP_FLOOD";
            a.title = "ICMP flood from a host";
            a.detail = src + " sent " + std::to_string(c.events.size()) + " ICMP messages in one second.";
            a.srcIp = src;
            a.dstIp = dst;
            a.evidence = "ICMP rate " + std::to_string(c.events.size()) + "/s";
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- DHCP anomaly
    if (settings_.dhcpAnomaly && pkt.app.proto == AppProto::DHCP) {
        auto& c = counters_["dhcp:" + src];
        prune(c, now, 60, 5000);
        c.events.push_back({now, 0});
        if (c.events.size() >= 60 && !onCooldown("dhcp:" + src, now, 300)) {
            AlertDraft a;
            a.severity = Severity::Medium;
            a.ruleId = "DHCP_STARVATION";
            a.title = "High DHCP request rate";
            a.detail = src + " sent " + std::to_string(c.events.size()) +
                       " DHCP messages in 60 seconds, which can exhaust the address pool.";
            a.srcIp = src;
            a.dstIp = dst;
            a.evidence = "message types include " + pkt.app.dhcp_type;
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- DNS tunnel / DGA
    if (!pkt.app.dns_query.empty() && !pkt.app.dns_response) {
        const std::string q = lower(pkt.app.dns_query);
        if (settings_.dnsTunnel && looksLikeDnsTunnel(q)) {
            int& n = dnsLongQueries_["t:" + src];
            ++n;
            if (n >= 3 && !onCooldown("dnst:" + src, now, 120)) {
                AlertDraft a;
                a.severity = Severity::High;
                a.ruleId = "DNS_TUNNEL";
                a.title = "Possible DNS tunneling";
                a.detail = "Repeated long, high-entropy DNS queries from " + src +
                           " can carry data through the resolver.";
                a.srcIp = src;
                a.dstIp = dst;
                a.evidence = "query: " + q.substr(0, 120) + " (entropy " +
                             std::to_string(shannonEntropy(q)).substr(0, 4) + ")";
                out.push_back(a);
            }
        }
        if (settings_.dgaDomains && looksLikeDgaDomain(q) && !onCooldown("dga:" + q, now, 600)) {
            AlertDraft a;
            a.severity = Severity::Low;
            a.ruleId = "DGA_DOMAIN";
            a.title = "Domain name looks algorithmically generated";
            a.detail = "The name " + q.substr(0, 80) + " has a structure typical of DGA malware families.";
            a.srcIp = src;
            a.dstIp = dst;
            a.evidence = "entropy " + std::to_string(shannonEntropy(q)).substr(0, 4);
            out.push_back(a);
        }
    }

    // ---------------------------------------------------------- malformed
    if (!pkt.error.empty() && pkt.raw && pkt.raw->data.size() > 0 && !onCooldown("mal:" + pkt.error, now, 300)) {
        AlertDraft a;
        a.severity = Severity::Low;
        a.ruleId = "MALFORMED_PACKET";
        a.title = "Malformed packet rejected";
        a.detail = "The parser refused a packet safely: " + pkt.error +
                   ". Crafted packets like this can target capture tools.";
        a.srcIp = src;
        a.dstIp = dst;
        a.evidence = "captured length " + std::to_string(pkt.raw->caplen);
        out.push_back(a);
    }

    return out;
}

}  // namespace nsx
