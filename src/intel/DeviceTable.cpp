#include "intel/DeviceTable.h"

#include "intel/Fingerprint.h"

#include <algorithm>
#include <cstdio>

namespace nsx {

DeviceTable::DeviceTable(std::vector<MacAddr> localMacs) : localMacs_(std::move(localMacs)) {}

bool DeviceTable::isLocalMac(const MacAddr& mac) const {
    if (!mac.valid) return false;
    return std::any_of(localMacs_.begin(), localMacs_.end(), [&](const MacAddr& m) { return m.bytes == mac.bytes; });
}

DeviceObservation DeviceTable::observe(const ParsedPacket& pkt) {
    DeviceObservation out;
    std::lock_guard<std::mutex> lk(mu_);
    const TimePoint now = pkt.ts();

    const MacAddr* mac = nullptr;
    std::string ipStr;
    if (pkt.arp) {
        if (pkt.arp_sender_mac.valid && pkt.arp_sender_ip.valid) {
            mac = &pkt.arp_sender_mac;
            ipStr = pkt.arp_sender_ip.str();
        }
    } else if (pkt.src_mac.valid && pkt.src_ip.valid && !pkt.src_mac.is_multicast()) {
        mac = &pkt.src_mac;
        ipStr = pkt.src_ip.str();
    }
    if (!mac) return out;

    // DHCP and ARP probes use 0.0.0.0 / broadcast addresses. They are not device addresses.
    if (ipStr == "0.0.0.0" || ipStr == "255.255.255.255" || ipStr == "::") ipStr.clear();

    const std::string macStr = mac->str();
    auto it = byMac_.find(macStr);
    if (it == byMac_.end()) {
        Device d;
        d.mac = *mac;
        d.vendor = macVendorFor(*mac);
        d.local = isLocalMac(*mac);
        d.firstSeen = now;
        d.lastSeen = now;
        it = byMac_.emplace(macStr, std::move(d)).first;
        out.newDevice = true;
    }
    Device& dev = it->second;
    dev.lastSeen = now;
    dev.packets += 1;
    dev.bytes += pkt.raw ? pkt.raw->caplen : 0;
    if (pkt.app.proto != AppProto::Unknown) dev.lastProtocol = appProtoName(pkt.app.proto);
    if (!pkt.app.ja3_digest.empty() && dev.ja3.empty()) dev.ja3 = pkt.app.ja3_digest;
    if (dev.osGuess.empty() && pkt.ip_proto == 6 && (pkt.tcp_flags & TH_SYN)) {
        TcpFingerprint fp{pkt.ttl, pkt.window, pkt.mss, pkt.wscale};
        std::string guess = guessOs(fp);
        if (guess != "Unknown") dev.osGuess = guess;
    }
    out.deviceName = dev.hostname.empty() ? macStr : dev.hostname;

    if (!ipStr.empty()) {
        auto ipIt = ipToMac_.find(ipStr);
        if (ipIt == ipToMac_.end()) {
            ipToMac_[ipStr] = macStr;
        } else if (ipIt->second != macStr) {
            // The same IP now answers from a different MAC.
            out.macChangedForKnownIp = true;
            out.previousMac = ipIt->second;
            ipIt->second = macStr;
        }
        dev.ipAddresses.insert(ipStr);
        if (dev.ipAddresses.size() > 8) {
            // Keep the most recently seen 8 addresses to bound memory.
            dev.ipAddresses.erase(std::next(dev.ipAddresses.begin(), 8));
        }
    }
    // Only client-originated DHCP frames (source 0.0.0.0) name this device.
    // A server acknowledgement names the client, not the server.
    const bool clientDhcp = pkt.app.proto == AppProto::DHCP && ipStr.empty();
    if (clientDhcp && !pkt.app.dhcp_hostname.empty() && dev.hostname.empty()) {
        dev.hostname = pkt.app.dhcp_hostname;
        out.deviceName = dev.hostname;
    }
    if (clientDhcp && !pkt.app.dhcp_vendor.empty() && dev.dhcpVendor.empty()) dev.dhcpVendor = pkt.app.dhcp_vendor;
    return out;
}

void DeviceTable::noteHostname(const std::string& ip, const std::string& hostname, const std::string& nameSource) {
    if (ip.empty() || hostname.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    auto ipIt = ipToMac_.find(ip);
    if (ipIt == ipToMac_.end()) return;
    auto it = byMac_.find(ipIt->second);
    if (it == byMac_.end()) return;
    if (it->second.hostname.empty()) it->second.hostname = hostname;
    (void)nameSource;
}

void DeviceTable::noteDhcp(const std::string& macStr, const std::string& ip, const std::string& hostname,
                           const std::string& vendor) {
    if (macStr.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = byMac_.find(macStr);
    if (it == byMac_.end()) {
        // The server frame may be the first packet we see from this client.
        Device d;
        unsigned b[6] = {};
        if (std::sscanf(macStr.c_str(), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
            for (int i = 0; i < 6; ++i) d.mac.bytes[static_cast<size_t>(i)] = static_cast<uint8_t>(b[i]);
            d.mac.valid = true;
            d.vendor = macVendorFor(d.mac);
            d.local = isLocalMac(d.mac);
            d.firstSeen = Clock::now();
            d.lastSeen = d.firstSeen;
            it = byMac_.emplace(macStr, std::move(d)).first;
        } else {
            return;
        }
    }
    Device& dev = it->second;
    if (!hostname.empty()) dev.hostname = hostname;
    if (!vendor.empty()) dev.dhcpVendor = vendor;
    if (!ip.empty() && ip != "0.0.0.0") {
        dev.ipAddresses.insert(ip);
        ipToMac_[ip] = macStr;
    }
}

std::vector<Device> DeviceTable::snapshot(size_t maxDevices) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Device> out;
    out.reserve(std::min(byMac_.size(), maxDevices));
    for (const auto& [k, v] : byMac_) out.push_back(v);
    std::sort(out.begin(), out.end(), [](const Device& a, const Device& b) {
        if (a.packets != b.packets) return a.packets > b.packets;
        return a.mac.bytes < b.mac.bytes;
    });
    if (out.size() > maxDevices) out.resize(maxDevices);
    return out;
}

std::set<std::string> DeviceTable::knownIpForMac(const std::string& mac) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = byMac_.find(mac);
    if (it == byMac_.end()) return {};
    return it->second.ipAddresses;
}

size_t DeviceTable::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return byMac_.size();
}

void DeviceTable::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    byMac_.clear();
    ipToMac_.clear();
}

}  // namespace nsx
