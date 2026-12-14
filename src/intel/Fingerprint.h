#pragma once
#include <cstdint>
#include <string>

namespace nsx {

// Passive OS guess from TCP/IP header fields. This is a heuristic, not proof.
struct TcpFingerprint {
    uint8_t ttl{0};
    uint16_t window{0};
    uint16_t mss{0};
    uint8_t wscale{255};
};

std::string guessOs(const TcpFingerprint& fp);
std::string describeFingerprint(const TcpFingerprint& fp);

}  // namespace nsx
