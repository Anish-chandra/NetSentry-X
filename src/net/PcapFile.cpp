#include "net/PcapFile.h"

#include "core/Log.h"

#include <cstring>
#include <vector>

namespace nsx {
namespace {

constexpr uint32_t kMaxPacket = 262144;      // same ceiling as Npcap's maximum snap length
constexpr uint32_t kMaxNgBlock = 16u << 20;  // largest pcapng block we accept

inline uint32_t le32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
inline uint32_t be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

}  // namespace

PcapReader::~PcapReader() { close(); }

void PcapReader::close() {
    if (f_) {
        std::fclose(f_);
        f_ = nullptr;
    }
}

bool PcapReader::open(const std::string& path, std::string& error) {
    close();
    eof_ = false;
    pcapng_ = false;
    ngFirstBlockSeen_ = false;
    packetsRead_ = 0;
    offset_ = 0;
    f_ = std::fopen(path.c_str(), "rb");
    if (!f_) {
        error = "Cannot open file: " + path;
        return false;
    }
    if (_fseeki64(f_, 0, SEEK_END) != 0) {
        error = "Cannot seek in file";
        close();
        return false;
    }
    fileSize_ = _ftelli64(f_);
    _fseeki64(f_, 0, SEEK_SET);
    if (fileSize_ < 24) {
        error = "File is too small to be a capture";
        close();
        return false;
    }
    uint8_t hdr[24] = {0};
    if (std::fread(hdr, 1, sizeof(hdr), f_) != sizeof(hdr)) {
        error = "Cannot read capture header";
        close();
        return false;
    }
    uint32_t magicLE = le32(hdr);
    if (magicLE == 0x0A0D0D0A) {
        pcapng_ = true;
        format_ = "pcapng";
        _fseeki64(f_, 0, SEEK_SET);
        return true;
    }
    if (magicLE == 0xA1B2C3D4 || magicLE == 0xA1B23C4D) {
        nano_ = (magicLE == 0xA1B23C4D);
        bigEndian_ = false;
    } else if (magicLE == 0xD4C3B2A1 || magicLE == 0x4D3CB2A1) {
        nano_ = (magicLE == 0x4D3CB2A1);
        bigEndian_ = true;
    } else {
        error = "Unknown capture format (not pcap or pcapng)";
        close();
        return false;
    }
    auto rd16 = [&](int off) { return bigEndian_ ? be16(hdr + off) : le16(hdr + off); };
    auto rd32 = [&](int off) { return bigEndian_ ? be32(hdr + off) : le32(hdr + off); };
    uint16_t major = rd16(4);
    if (major != 2) {
        error = "Unsupported pcap version " + std::to_string(major);
        close();
        return false;
    }
    uint32_t snap = rd32(16);
    if (snap == 0 || snap > kMaxPacket) {
        // Tolerate odd but small values; only reject absurd lengths.
        if (snap > kMaxPacket) {
            error = "Capture snap length is invalid";
            close();
            return false;
        }
    }
    uint32_t link = rd32(20);
    link_ = static_cast<LinkType>(link);
    format_ = "pcap";
    offset_ = 24;
    return true;
}

bool PcapReader::readPcapRecord(RawPacket& out, std::string& error) {
    uint8_t rec[16];
    size_t n = std::fread(rec, 1, sizeof(rec), f_);
    if (n == 0) {
        eof_ = true;
        return false;
    }
    if (n != sizeof(rec)) {
        error = "Truncated packet record header";
        eof_ = true;
        return false;
    }
    auto rd32 = [&](int off) { return bigEndian_ ? be32(rec + off) : le32(rec + off); };
    uint32_t tsSec = rd32(0);
    uint32_t tsFrac = rd32(4);
    uint32_t caplen = rd32(8);
    uint32_t origlen = rd32(12);

    if (caplen > kMaxPacket) {
        error = "Packet capture length " + std::to_string(caplen) + " exceeds the safety limit";
        eof_ = true;
        return false;
    }
    if (offset_ + 16 + int64_t(caplen) > fileSize_) {
        error = "Packet record claims more data than the file holds";
        eof_ = true;
        return false;
    }
    out.index = packetsRead_++;
    out.ts_sec = tsSec;
    out.ts_usec = nano_ ? int64_t(tsFrac / 1000) : int64_t(tsFrac);
    out.caplen = caplen;
    out.origlen = origlen;
    out.link = link_;
    out.data.assign(caplen, 0);
    if (caplen > 0 && std::fread(out.data.data(), 1, caplen, f_) != caplen) {
        error = "Truncated packet data";
        eof_ = true;
        return false;
    }
    offset_ += 16 + int64_t(caplen);
    return true;
}

bool PcapReader::readPcapNgBlock(RawPacket& out, std::string& error) {
    while (!eof_) {
        int64_t blockStart = offset_;
        uint8_t hdr[8];
        size_t n = std::fread(hdr, 1, sizeof(hdr), f_);
        if (n == 0) {
            eof_ = true;
            return false;
        }
        if (n != sizeof(hdr)) {
            error = "Truncated pcapng block header";
            eof_ = true;
            return false;
        }
        uint32_t type = le32(hdr);
        uint32_t len = le32(hdr + 4);
        offset_ += 8;
        if (type == 0x0A0D0D0A) {
            // Section header block. Read byte-order magic to confirm little-endian.
            uint8_t bom[4];
            if (std::fread(bom, 1, 4, f_) != 4) {
                error = "Truncated pcapng section header";
                eof_ = true;
                return false;
            }
            offset_ += 4;
            uint32_t magic = le32(bom);
            if (magic == 0x1A2B3C4D) {
                // little-endian, fine
            } else if (magic == 0x4D3C2B1A) {
                error = "Big-endian pcapng files are not supported";
                eof_ = true;
                return false;
            } else {
                error = "Invalid pcapng byte-order magic";
                eof_ = true;
                return false;
            }
            ngFirstBlockSeen_ = true;
            if (len < 28 || len > kMaxNgBlock || blockStart + int64_t(len) > fileSize_) {
                error = "Invalid pcapng section header length";
                eof_ = true;
                return false;
            }
            int64_t skip = int64_t(len) - 12;
            std::vector<uint8_t> rest(static_cast<size_t>(skip));
            if (skip > 0 && std::fread(rest.data(), 1, static_cast<size_t>(skip), f_) != static_cast<size_t>(skip)) {
                error = "Truncated pcapng section header";
                eof_ = true;
                return false;
            }
            offset_ += skip;
            continue;
        }
        if (len < 12 || len > kMaxNgBlock || (len % 4) != 0) {
            error = "Invalid pcapng block length";
            eof_ = true;
            return false;
        }
        if (blockStart + int64_t(len) > fileSize_) {
            error = "pcapng block extends past end of file";
            eof_ = true;
            return false;
        }
        size_t bodyLen = len - 12;
        std::vector<uint8_t> body(bodyLen);
        if (bodyLen && std::fread(body.data(), 1, bodyLen, f_) != bodyLen) {
            error = "Truncated pcapng block body";
            eof_ = true;
            return false;
        }
        uint8_t tail[4];
        if (std::fread(tail, 1, 4, f_) != 4) {
            error = "Truncated pcapng block trailer";
            eof_ = true;
            return false;
        }
        offset_ += int64_t(bodyLen) + 4;

        if (type == 1) {  // Interface Description Block
            if (bodyLen < 8) continue;
            uint16_t lt = le16(body.data());
            ngLinkType_ = lt;
            link_ = static_cast<LinkType>(lt);
            continue;
        }
        if (type == 6) {  // Enhanced Packet Block
            if (bodyLen < 20) {
                error = "Invalid enhanced packet block";
                continue;
            }
            uint32_t ifId = le32(body.data());
            (void)ifId;
            uint32_t tsHigh = le32(body.data() + 4);
            uint32_t tsLow = le32(body.data() + 8);
            uint32_t caplen = le32(body.data() + 12);
            uint32_t origlen = le32(body.data() + 16);
            if (caplen > kMaxPacket || 20ull + caplen > bodyLen) {
                error = "pcapng packet length exceeds block size";
                continue;
            }
            uint64_t ts = (uint64_t(tsHigh) << 32) | tsLow;
            out.index = packetsRead_++;
            out.ts_sec = int64_t(ts / 1000000ull);
            out.ts_usec = int64_t(ts % 1000000ull);
            out.caplen = caplen;
            out.origlen = origlen;
            out.link = link_;
            out.data.assign(body.begin() + 20, body.begin() + 20 + caplen);
            return true;
        }
        if (type == 3) {  // Simple Packet Block
            if (bodyLen < 4) continue;
            uint32_t origlen = le32(body.data());
            uint32_t caplen = static_cast<uint32_t>(std::min<size_t>(origlen, bodyLen - 4));
            if (caplen > kMaxPacket) continue;
            out.index = packetsRead_++;
            out.ts_sec = 0;
            out.ts_usec = 0;
            out.caplen = caplen;
            out.origlen = origlen;
            out.link = link_;
            out.data.assign(body.begin() + 4, body.begin() + 4 + caplen);
            return true;
        }
        // Other block types (NRB, ISB, custom) are skipped.
    }
    return false;
}

bool PcapReader::next(RawPacket& out, std::string& error) {
    error.clear();
    if (!f_) {
        error = "No capture file is open";
        return false;
    }
    if (pcapng_) return readPcapNgBlock(out, error);
    return readPcapRecord(out, error);
}

PcapWriter::~PcapWriter() { close(); }

bool PcapWriter::open(const std::string& path, LinkType link, std::string& error) {
    close();
    f_ = std::fopen(path.c_str(), "wb");
    if (!f_) {
        error = "Cannot create file: " + path;
        return false;
    }
    link_ = link;
    uint8_t hdr[24] = {0};
    uint32_t magic = 0xA1B2C3D4;  // little-endian, microsecond timestamps
    std::memcpy(hdr, &magic, 4);
    uint16_t major = 2, minor = 4;
    std::memcpy(hdr + 4, &major, 2);
    std::memcpy(hdr + 6, &minor, 2);
    uint32_t snap = 262144;
    std::memcpy(hdr + 16, &snap, 4);
    uint32_t lt = static_cast<uint32_t>(link);
    std::memcpy(hdr + 20, &lt, 4);
    if (std::fwrite(hdr, 1, sizeof(hdr), f_) != sizeof(hdr)) {
        error = "Cannot write capture header";
        close();
        return false;
    }
    written_ = 0;
    hadError_ = false;
    return true;
}

bool PcapWriter::write(const RawPacket& pkt) {
    if (!f_ || hadError_) return false;
    uint8_t rec[16];
    uint32_t tsSec = static_cast<uint32_t>(pkt.ts_sec);
    uint32_t tsFrac = static_cast<uint32_t>(pkt.ts_usec);
    uint32_t caplen = static_cast<uint32_t>(pkt.data.size());
    uint32_t origlen = pkt.origlen ? pkt.origlen : caplen;
    if (caplen > kMaxPacket) {
        hadError_ = true;
        return false;
    }
    auto putLe32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xFF);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    };
    putLe32(rec, tsSec);
    putLe32(rec + 4, tsFrac);
    putLe32(rec + 8, caplen);
    putLe32(rec + 12, origlen);
    if (std::fwrite(rec, 1, sizeof(rec), f_) != sizeof(rec) ||
        (caplen && std::fwrite(pkt.data.data(), 1, caplen, f_) != caplen)) {
        hadError_ = true;
        return false;
    }
    ++written_;
    return true;
}

void PcapWriter::close() {
    if (f_) {
        std::fflush(f_);
        std::fclose(f_);
        f_ = nullptr;
    }
}

}  // namespace nsx
