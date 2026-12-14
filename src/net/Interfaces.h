#pragma once
#include "core/Types.h"
#include <string>
#include <vector>

namespace nsx {

struct InterfaceInfo {
    std::string pcapName;      // \Device\NPF_{GUID}, empty when Npcap is absent
    std::string friendlyName;
    std::string description;
    std::string guid;          // {XXXX...}
    std::string macText;
    MacAddr mac;
    std::vector<std::string> ipv4;  // "192.168.1.5/24"
    std::vector<std::string> ipv6;
    std::string gateway;
    bool up{false};
    bool loopback{false};
    bool hasPcap{false};
    bool wireless{false};

    std::string displayName() const;
};

// Enumerates adapters. `warning` receives a user-facing note when Npcap is missing.
std::vector<InterfaceInfo> enumerateInterfaces(std::string& warning);

// Local hardware addresses, used to recognise local devices in captures.
std::vector<MacAddr> localMacAddresses();

}  // namespace nsx
