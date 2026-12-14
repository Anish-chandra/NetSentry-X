#include "intel/Fingerprint.h"

#include <cstdio>

namespace nsx {

std::string guessOs(const TcpFingerprint& fp) {
    if (fp.ttl == 0) return "Unknown";
    // Initial TTL buckets: Linux/Android 64, Windows 128, network gear 255.
    int initial = fp.ttl <= 64 ? 64 : fp.ttl <= 128 ? 128 : 255;
    if (initial == 64) {
        if (fp.window == 64240 || fp.window == 65535 || fp.window == 29200 || fp.window == 65160)
            return "Linux / Android";
        if (fp.window == 5840 || fp.window == 5720) return "Linux 2.4-2.6";
        if (fp.window == 65535 && fp.mss == 1460) return "Linux / BSD";
        return "Unix-like";
    }
    if (initial == 128) {
        if (fp.window == 65535 || fp.window == 64240 || fp.window == 8192) return "Windows";
        return "Windows (variant)";
    }
    if (initial == 255) {
        if (fp.window == 4128 || fp.window == 16384) return "Network device (Cisco/embedded)";
        return "Network device / embedded";
    }
    return "Unknown";
}

std::string describeFingerprint(const TcpFingerprint& fp) {
    char buf[128];
    std::snprintf(buf, sizeof(buf), "ttl=%u win=%u mss=%u ws=%s", fp.ttl, fp.window, fp.mss,
                  fp.wscale == 255 ? "-" : std::to_string(fp.wscale).c_str());
    return buf;
}

}  // namespace nsx
