#include <gtest/gtest.h>

#include "db/Database.h"
#include "db/DatabaseWriter.h"

#include <filesystem>

using namespace nsx;

namespace {
std::string dbPath(const char* name) {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    auto p = dir / name;
    std::filesystem::remove(p, ec);
    std::filesystem::remove(p.string() + "-wal", ec);
    std::filesystem::remove(p.string() + "-shm", ec);
    return p.string();
}

Alert makeAlert(const std::string& rule) {
    Alert a;
    a.ts = Clock::now();
    a.severity = Severity::High;
    a.ruleId = rule;
    a.title = "Title " + rule;
    a.detail = "Detail text";
    a.srcIp = "10.0.0.5";
    a.dstIp = "10.0.0.9";
    a.evidence = "evidence";
    return a;
}
}  // namespace

TEST(Database, AlertPersistence) {
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbPath("alerts.db"), err)) << err;
    EXPECT_TRUE(db.isOpen());
    EXPECT_EQ(db.countAlerts(), 0u);

    EXPECT_TRUE(db.insertAlert(makeAlert("PORT_SCAN")));
    EXPECT_TRUE(db.insertAlert(makeAlert("ARP_SPOOF")));
    EXPECT_EQ(db.countAlerts(), 2u);

    auto recent = db.loadRecentAlerts(10);
    ASSERT_EQ(recent.size(), 2u);
    EXPECT_EQ(recent[0].ruleId, "ARP_SPOOF");  // newest first
    EXPECT_EQ(recent[0].severity, Severity::High);
    EXPECT_EQ(recent[0].srcIp, "10.0.0.5");
    EXPECT_EQ(recent[1].title, "Title PORT_SCAN");
}

TEST(Database, DeviceUpsertKeepsOneRow) {
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbPath("devices.db"), err)) << err;
    Device d;
    std::memcpy(d.mac.bytes.data(), "\x02\x11\x22\x33\x44\x55", 6);
    d.mac.valid = true;
    d.ipAddresses = {"192.168.1.20"};
    d.vendor = "Test Vendor";
    d.firstSeen = Clock::now();
    d.lastSeen = Clock::now();
    d.packets = 10;
    d.bytes = 1000;
    EXPECT_TRUE(db.upsertDevice(d));
    d.packets = 20;
    d.bytes = 2000;
    EXPECT_TRUE(db.upsertDevice(d));
    EXPECT_EQ(db.countDevices(), 1u);
}

TEST(Database, SessionLifecycle) {
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbPath("sessions.db"), err)) << err;
    int64_t id = db.startSession("live", "\\Device\\NPF_test", "tcp");
    ASSERT_GT(id, 0);
    EXPECT_TRUE(db.finishSession(id, 42, 4096));
    auto rows = db.loadRecentSessions(5);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].mode, "live");
    EXPECT_EQ(rows[0].iface, "\\Device\\NPF_test");
    EXPECT_EQ(rows[0].packets, 42u);
    EXPECT_GT(rows[0].ended, 0);
}

TEST(Database, FlowInsertAndPurge) {
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbPath("flows.db"), err)) << err;
    Flow f;
    f.clientIp.valid = true;
    f.clientIp.bytes = {10, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    f.serverIp.valid = true;
    f.serverIp.bytes = {93, 184, 216, 34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    f.clientPort = 44000;
    f.serverPort = 443;
    f.proto = 6;
    f.app = "TLS";
    f.sni = "example.com";
    f.packets = 12;
    f.bytesClient = 500;
    f.bytesServer = 8000;
    f.start = Clock::now();
    f.last = Clock::now();
    EXPECT_TRUE(db.insertFlow(f));
    EXPECT_TRUE(db.purgeOlderThan(30));
}

TEST(Database, ReopenKeepsData) {
    std::string path = dbPath("reopen.db");
    {
        Database db;
        std::string err;
        ASSERT_TRUE(db.open(path, err)) << err;
        ASSERT_TRUE(db.insertAlert(makeAlert("DNS_TUNNEL")));
    }
    Database db2;
    std::string err;
    ASSERT_TRUE(db2.open(path, err)) << err;
    EXPECT_EQ(db2.countAlerts(), 1u);
}

TEST(Database, OpenRejectsInvalidPath) {
    Database db;
    std::string err;
    // A directory cannot be used as a database file.
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests";
    EXPECT_FALSE(db.open(dir.string(), err));
    EXPECT_FALSE(err.empty());
    EXPECT_FALSE(db.isOpen());
}

TEST(Database, AsyncWriterPersists) {
    Database db;
    std::string err;
    ASSERT_TRUE(db.open(dbPath("async.db"), err)) << err;
    DatabaseWriter writer(&db, 128);
    writer.start();
    for (int i = 0; i < 10; ++i) writer.enqueueAlert(makeAlert("RULE_" + std::to_string(i)));
    for (int i = 0; i < 100 && db.countAlerts() < 10; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    writer.stop();
    EXPECT_EQ(db.countAlerts(), 10u);
    EXPECT_GE(writer.written(), 10u);
}
