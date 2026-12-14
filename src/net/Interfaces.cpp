#include "net/Interfaces.h"

#include "core/Log.h"
#include "net/PcapApi.h"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>

namespace nsx {
namespace {

// Converts a wide string with an explicit length. The result buffer is sized
// from the returned length, so no byte is written past the string body.
std::string wideToUtf8(const wchar_t* w) {
    if (!w) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string buf(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, buf.data(), n, nullptr, nullptr);
    buf.resize(static_cast<size_t>(n - 1));  // drop the terminating null
    return buf;
}

std::string macText(const uint8_t* p, ULONG len) {
    if (!p || len < 6) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
    return buf;
}

struct AdapterRec {
    std::string guid;
    std::string friendly;
    std::string description;
    std::string mac;
    MacAddr macAddr;
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;
    std::string gateway;
    bool up{false};
    bool wireless{false};
    int ifType{0};
};

std::vector<AdapterRec> readAdapters() {
    std::vector<AdapterRec> out;
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buf;
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    IP_ADAPTER_ADDRESSES* addrs = nullptr;
    for (int attempt = 0; attempt < 4; ++attempt) {
        buf.assign(size, 0);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addrs, &size);
        if (rc == ERROR_SUCCESS) break;
        if (rc != ERROR_BUFFER_OVERFLOW) {
            NSX_WARN("GetAdaptersAddresses failed: {}", rc);
            return out;
        }
        addrs = nullptr;
    }
    if (!addrs) return out;

    for (auto* a = addrs; a; a = a->Next) {
        AdapterRec rec;
        if (a->AdapterName) rec.guid = a->AdapterName;
        rec.friendly = wideToUtf8(a->FriendlyName);
        rec.description = wideToUtf8(a->Description);
        rec.mac = macText(a->PhysicalAddress, a->PhysicalAddressLength);
        if (a->PhysicalAddressLength >= 6) {
            std::memcpy(rec.macAddr.bytes.data(), a->PhysicalAddress, 6);
            rec.macAddr.valid = true;
        }
        rec.ifType = static_cast<int>(a->IfType);
        rec.up = a->OperStatus == IfOperStatusUp;
        rec.wireless = a->IfType == IF_TYPE_IEEE80211;

        for (auto* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            char host[NI_MAXHOST] = {0};
            if (getnameinfo(ua->Address.lpSockaddr, ua->Address.iSockaddrLength, host, sizeof(host), nullptr, 0,
                            NI_NUMERICHOST) != 0)
                continue;
            if (ua->Address.lpSockaddr->sa_family == AF_INET) {
                std::string entry = host;
                if (ua->OnLinkPrefixLength > 0 && ua->OnLinkPrefixLength <= 32)
                    entry += "/" + std::to_string(ua->OnLinkPrefixLength);
                rec.ipv4.push_back(entry);
            } else if (ua->Address.lpSockaddr->sa_family == AF_INET6) {
                rec.ipv6.push_back(host);
            }
        }
        for (auto* ga = a->FirstGatewayAddress; ga; ga = ga->Next) {
            if (ga->Address.lpSockaddr && ga->Address.lpSockaddr->sa_family == AF_INET) {
                char host[NI_MAXHOST] = {0};
                if (getnameinfo(ga->Address.lpSockaddr, ga->Address.iSockaddrLength, host, sizeof(host), nullptr, 0,
                                NI_NUMERICHOST) == 0) {
                    rec.gateway = host;
                    break;
                }
            }
        }
        out.push_back(std::move(rec));
    }
    return out;
}

std::string normalizeGuid(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

}  // namespace

std::string InterfaceInfo::displayName() const {
    std::string n = friendlyName.empty() ? description : friendlyName;
    if (n.empty()) n = pcapName.empty() ? guid : pcapName;
    if (n.size() > 60) n.resize(60);
    return n;
}

std::vector<InterfaceInfo> enumerateInterfaces(std::string& warning) {
    warning.clear();
    auto adapters = readAdapters();
    std::map<std::string, size_t> byGuid;
    for (size_t i = 0; i < adapters.size(); ++i) byGuid[normalizeGuid(adapters[i].guid)] = i;

    std::vector<InterfaceInfo> result;
    auto& api = PcapApi::instance();
    if (api.available()) {
        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        pcap_if_t* devs = nullptr;
        if (api.findalldevs(&devs, errbuf) == 0) {
            for (auto* d = devs; d; d = d->next) {
                if (!d->name) continue;
                InterfaceInfo info;
                info.pcapName = d->name;
                info.hasPcap = true;
                if (d->description) info.description = d->description;
                info.loopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
                // \Device\NPF_{GUID}
                std::string pn = info.pcapName;
                size_t brace = pn.find('{');
                if (brace != std::string::npos) info.guid = pn.substr(brace);
                for (auto* a = d->addresses; a; a = a->next) {
                    if (!a->addr) continue;
                    char host[NI_MAXHOST] = {0};
                    socklen_t len = a->addr->sa_family == AF_INET6
                                        ? sizeof(sockaddr_in6)
                                        : static_cast<socklen_t>(sizeof(sockaddr_in));
                    if (getnameinfo(a->addr, len, host, sizeof(host), nullptr, 0, NI_NUMERICHOST) != 0) continue;
                    if (a->addr->sa_family == AF_INET) {
                        info.ipv4.push_back(host);
                    } else if (a->addr->sa_family == AF_INET6) {
                        info.ipv6.push_back(host);
                    }
                }
                auto it = byGuid.find(normalizeGuid(info.guid));
                if (it != byGuid.end()) {
                    const auto& rec = adapters[it->second];
                    info.friendlyName = rec.friendly;
                    if (info.description.empty()) info.description = rec.description;
                    info.mac = rec.macAddr;
                    info.macText = rec.mac;
                    info.gateway = rec.gateway;
                    info.up = rec.up;
                    info.wireless = rec.wireless;
                    if (info.ipv4.empty()) info.ipv4 = rec.ipv4;
                }
                if (info.friendlyName.empty()) {
                    std::string n = info.description;
                    size_t lt = n.find('<');
                    if (lt != std::string::npos) n.resize(lt);
                    info.friendlyName = n.empty() ? "Network adapter" : n;
                }
                result.push_back(std::move(info));
            }
            if (devs) api.freealldevs(devs);
        } else {
            warning = std::string("Npcap device enumeration failed: ") + errbuf;
            NSX_ERROR("{}", warning);
        }
    } else {
        warning = api.error();
    }

    // Fall back to (or merge with) native adapters so the UI always shows hardware.
    for (const auto& rec : adapters) {
        bool exists = std::any_of(result.begin(), result.end(), [&](const InterfaceInfo& i) {
            return !i.guid.empty() && normalizeGuid(i.guid) == normalizeGuid(rec.guid);
        });
        if (exists) continue;
        InterfaceInfo info;
        info.friendlyName = rec.friendly.empty() ? "Network adapter" : rec.friendly;
        info.description = rec.description;
        info.guid = rec.guid;
        info.mac = rec.macAddr;
        info.macText = rec.mac;
        info.ipv4 = rec.ipv4;
        info.ipv6 = rec.ipv6;
        info.gateway = rec.gateway;
        info.up = rec.up;
        info.wireless = rec.wireless;
        info.loopback = rec.ifType == 24;
        result.push_back(std::move(info));
    }
    std::sort(result.begin(), result.end(), [](const InterfaceInfo& a, const InterfaceInfo& b) {
        if (a.hasPcap != b.hasPcap) return a.hasPcap > b.hasPcap;
        return a.friendlyName < b.friendlyName;
    });
    return result;
}

std::vector<MacAddr> localMacAddresses() {
    std::vector<MacAddr> out;
    for (const auto& rec : readAdapters()) {
        if (rec.macAddr.valid) out.push_back(rec.macAddr);
    }
    return out;
}

}  // namespace nsx
