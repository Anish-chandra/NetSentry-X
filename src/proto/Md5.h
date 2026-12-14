#pragma once
// Minimal MD5 (RFC 1321) used only to compute JA3 fingerprints.
#include <cstddef>
#include <cstdint>
#include <string>

namespace nsx {
std::string md5Hex(const std::string& input);
}
