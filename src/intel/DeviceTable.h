#pragma once
#include "core/Types.h"

#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace nsx {

struct Device {
    MacAddr mac;
    std::set<std::string> ipAddresses;
    std::string hostname;
    std::string vendor;
    std::string osGuess;
    std::string dhcpVendor;
    std::string ja3;
    std::string lastProtocol;
    uint64_t packets{0};
    uint64_t bytes{0};
    TimePoint firstSeen{};
    TimePoint lastSeen{};
    bool local{false};
};

struct DeviceObservation {
    bool newDevice{false};
    bool ipMovedToNewMac{false};
    bool macChangedForKnownIp{false};
    std::string previousMac;
    std::string deviceName;
};

// Learns MAC/IP/hostname bindings from observed traffic.
class DeviceTable {
public:
    explicit DeviceTable(std::vector<MacAddr> localMacs = {});

    DeviceObservation observe(const ParsedPacket& pkt);
    void noteHostname(const std::string& ip, const std::string& hostname, const std::string& nameSource);
    // Binds a DHCP client MAC to its offered address and name. Works for both
    // client requests and server acknowledgements.
    void noteDhcp(const std::string& macStr, const std::string& ip, const std::string& hostname,
                  const std::string& vendor);

    std::vector<Device> snapshot(size_t maxDevices = 2000) const;
    std::set<std::string> knownIpForMac(const std::string& mac) const;
    size_t size() const;
    void clear();

    bool isLocalMac(const MacAddr& mac) const;

private:
    mutable std::mutex mu_;
    std::map<std::string, Device> byMac_;
    std::map<std::string, std::string> ipToMac_;  // last observed MAC for an IP
    std::vector<MacAddr> localMacs_;
};

}  // namespace nsx
