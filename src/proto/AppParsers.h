#pragma once
#include "core/Types.h"
#include <cstddef>
#include <cstdint>

namespace nsx {

// Application-layer dissection. `data` must point at the L4 payload.
void parseApplication(ParsedPacket& p, const uint8_t* data, size_t len);

}  // namespace nsx
