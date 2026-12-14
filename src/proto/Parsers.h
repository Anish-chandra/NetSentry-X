#pragma once
#include "core/Types.h"
#include <memory>

namespace nsx {

// Parses link, network and transport layers. Never reads outside the captured
// buffer: every length is validated before access.
ParsedPacket parsePacket(std::shared_ptr<const RawPacket> raw);

// Exposed for tests: Internet checksum over a header (returns 0 for a correct header).
uint16_t internetChecksum(const uint8_t* data, size_t len);

}  // namespace nsx
