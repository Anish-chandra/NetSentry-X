#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "net/PcapFile.h"

#include <cstdio>
#include <filesystem>

using namespace nsx;
using namespace nstest;

namespace {
std::filesystem::path tempFile(const char* name) {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    auto p = dir / name;
    std::filesystem::remove(p, ec);
    return p;
}

void writeBytes(const std::filesystem::path& p, const std::vector<uint8_t>& bytes) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    ASSERT_NE(f, nullptr);
    std::fwrite(bytes.data(), 1, bytes.size(), f);
    std::fclose(f);
}
}  // namespace

TEST(PcapFile, WriteAndReadRoundTrip) {
    auto path = tempFile("roundtrip.pcap");
    PcapWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open(path.string(), LinkType::Ethernet, err)) << err;
    ASSERT_TRUE(writer.write(*rawPacket(ethernetIpv4Tcp("10.0.0.1", "10.0.0.2", 1111, 80, TH_SYN), 1700000000, 5)));
    ASSERT_TRUE(writer.write(*rawPacket(ethernetIpv4Udp("10.0.0.1", "8.8.8.8", 2222, 53, dnsQuery("a.example")),
                                       1700000001, 999)));
    writer.close();
    EXPECT_EQ(writer.written(), 2u);

    PcapReader reader;
    ASSERT_TRUE(reader.open(path.string(), err)) << err;
    RawPacket a;
    ASSERT_TRUE(reader.next(a, err)) << err;
    EXPECT_EQ(a.ts_sec, 1700000000);
    EXPECT_EQ(a.ts_usec, 5);
    EXPECT_EQ(a.data.size(), a.caplen);
    ParsedPacket pa = parsePacket(std::make_shared<const RawPacket>(a));
    EXPECT_EQ(pa.dst_port, 80);

    RawPacket b;
    ASSERT_TRUE(reader.next(b, err)) << err;
    EXPECT_EQ(b.ts_usec, 999);
    ParsedPacket pb = parsePacket(std::make_shared<const RawPacket>(b));
    EXPECT_EQ(pb.app.dns_query, "a.example");

    RawPacket c;
    EXPECT_FALSE(reader.next(c, err));
    EXPECT_TRUE(reader.eof());
    EXPECT_EQ(reader.format(), "pcap");
}

TEST(PcapFile, RejectsBadMagic) {
    auto path = tempFile("badmagic.pcap");
    std::vector<uint8_t> data(64, 0xAA);
    writeBytes(path, data);
    PcapReader reader;
    std::string err;
    EXPECT_FALSE(reader.open(path.string(), err));
    EXPECT_FALSE(err.empty());
}

TEST(PcapFile, RejectsTooSmallFile) {
    auto path = tempFile("tiny.pcap");
    writeBytes(path, {0x01, 0x02});
    PcapReader reader;
    std::string err;
    EXPECT_FALSE(reader.open(path.string(), err));
}

TEST(PcapFile, OversizedCaplenIsRejected) {
    auto path = tempFile("hugecaplen.pcap");
    std::vector<uint8_t> f = {0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                              0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    // Record header with caplen 0xFFFFFFFF
    std::vector<uint8_t> rec = {0, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0};
    f.insert(f.end(), rec.begin(), rec.end());
    writeBytes(path, f);
    PcapReader reader;
    std::string err;
    ASSERT_TRUE(reader.open(path.string(), err)) << err;
    RawPacket p;
    EXPECT_FALSE(reader.next(p, err));
    EXPECT_FALSE(err.empty());
}

TEST(PcapFile, TruncatedRecordDataIsRejected) {
    auto path = tempFile("truncated.pcap");
    std::vector<uint8_t> f = {0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                              0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    std::vector<uint8_t> rec = {0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0x01, 0x00};
    f.insert(f.end(), rec.begin(), rec.end());
    f.push_back(0xAB);  // only 1 byte of the 256 captured bytes
    writeBytes(path, f);
    PcapReader reader;
    std::string err;
    ASSERT_TRUE(reader.open(path.string(), err));
    RawPacket p;
    EXPECT_FALSE(reader.next(p, err));
    EXPECT_FALSE(err.empty());
}

TEST(PcapFile, NanosecondMagicIsAccepted) {
    auto path = tempFile("nano.pcap");
    std::vector<uint8_t> f = {0x4D, 0x3C, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                              0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    writeBytes(path, f);
    PcapReader reader;
    std::string err;
    ASSERT_TRUE(reader.open(path.string(), err)) << err;
    EXPECT_TRUE(reader.nanosecondTimestamps());
}

TEST(PcapFile, PcapNgSectionHeaderIsValidated) {
    auto path = tempFile("bad.pcapng");
    // Section header block with an impossible length of 0.
    std::vector<uint8_t> f = {0x0A, 0x0D, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x00};
    f.resize(32, 0);
    writeBytes(path, f);
    PcapReader reader;
    std::string err;
    ASSERT_TRUE(reader.open(path.string(), err)) << err;
    EXPECT_EQ(reader.format(), "pcapng");
    RawPacket p;
    EXPECT_FALSE(reader.next(p, err));
    EXPECT_FALSE(err.empty());
}

TEST(PcapFile, TinyFileIsRejected) {
    auto path = tempFile("tiny-magic.pcapng");
    writeBytes(path, {0x0A, 0x0D, 0x0D, 0x0A});
    PcapReader reader;
    std::string err;
    EXPECT_FALSE(reader.open(path.string(), err));
    EXPECT_FALSE(err.empty());
}
