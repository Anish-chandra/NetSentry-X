#pragma once
// Self-contained, bounds-checked PCAP and PCAPNG readers plus a PCAP writer.
// No Npcap dependency, so forensics work on machines without the driver.
#include "core/Types.h"

#include <cstdio>
#include <string>

namespace nsx {

class PcapReader {
public:
    PcapReader() = default;
    ~PcapReader();
    PcapReader(const PcapReader&) = delete;
    PcapReader& operator=(const PcapReader&) = delete;

    bool open(const std::string& path, std::string& error);
    void close();
    bool isOpen() const { return f_ != nullptr; }

    // Returns false at end of file or on unrecoverable error (see error()).
    bool next(RawPacket& out, std::string& error);
    bool eof() const { return eof_; }
    LinkType linkType() const { return link_; }
    bool nanosecondTimestamps() const { return nano_; }
    uint64_t packetsRead() const { return packetsRead_; }
    const std::string& format() const { return format_; }
    double progress() const {
        return fileSize_ > 0 ? static_cast<double>(offset_) / static_cast<double>(fileSize_) : 0.0;
    }

private:
    bool readPcapRecord(RawPacket& out, std::string& error);
    bool readPcapNgBlock(RawPacket& out, std::string& error);

    FILE* f_{nullptr};
    LinkType link_{LinkType::Ethernet};
    bool nano_{false};
    bool bigEndian_{false};
    bool eof_{false};
    bool pcapng_{false};
    bool ngFirstBlockSeen_{false};
    uint32_t ngLinkType_{1};
    uint64_t packetsRead_{0};
    std::string format_{"pcap"};
    int64_t fileSize_{0};
    int64_t offset_{0};
};

class PcapWriter {
public:
    PcapWriter() = default;
    ~PcapWriter();
    bool open(const std::string& path, LinkType link, std::string& error);
    bool write(const RawPacket& pkt);
    void close();
    bool isOpen() const { return f_ != nullptr; }
    uint64_t written() const { return written_; }
    bool error() const { return hadError_; }

private:
    FILE* f_{nullptr};
    LinkType link_{LinkType::Ethernet};
    uint64_t written_{0};
    bool hadError_{false};
};

}  // namespace nsx
