// Regression tests for defects found in the v1.4.0 source audit.
// Each test fails on the old code and passes on the fixed code.
#include <gtest/gtest.h>

#include "PacketBuilder.h"
#include "ai/AiAssistant.h"
#include "behavior/BehaviorEngine.h"
#include "core/Config.h"
#include "core/Secrets.h"
#include "detect/Alert.h"

#include <chrono>

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <thread>

using namespace nsx;
using namespace nstest;

namespace {

MacAddr mac(std::initializer_list<uint8_t> bytes) {
    MacAddr m;
    size_t i = 0;
    for (uint8_t b : bytes) m.bytes[i++] = b;
    m.valid = true;
    return m;
}

std::filesystem::path auditDir() {
    auto dir = std::filesystem::temp_directory_path() / "nsx_tests" / "audit";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

}  // namespace

// The vendor table had a stray entry with a null name and duplicate prefixes.
// A lookup must never depend on list order or return an empty name.
TEST(Audit, VendorTableEntriesAreWellFormed) {
    EXPECT_STREQ(macVendorFor(mac({0x00, 0x15, 0x5D, 0xAA, 0xBB, 0xCC})).c_str(), "Microsoft Hyper-V");
    EXPECT_STREQ(macVendorFor(mac({0x00, 0x24, 0xB2, 0x01, 0x02, 0x03})).c_str(), "Netgear");
    EXPECT_STREQ(macVendorFor(mac({0x00, 0x1C, 0x4A, 0x01, 0x02, 0x03})).c_str(), "AVM (Fritz!Box)");
    EXPECT_EQ(macVendorFor(mac({0x02, 0x11, 0x22, 0x33, 0x44, 0x55})), "Locally administered (private/random)");
    const std::string unknown = macVendorFor(mac({0x00, 0xDE, 0xAD, 0x01, 0x02, 0x03}));
    EXPECT_EQ(unknown.rfind("OUI ", 0), 0u);
    EXPECT_GT(unknown.size(), 4u);
}

// The read cursor of the anomaly list used to be clamped, so the newest
// anomaly was skipped once the 1000-entry cap was reached.
TEST(Audit, AnomalyCursorKeepsEveryNewAnomaly) {
    BehaviorEngine engine;
    DetectionSettings s;
    s.newDestinationAfterPackets = 1;  // a second peer is already suspicious
    s.anomalyCooldownSec = 0;
    engine.configure(s);
    const int64_t base = 1700000000;
    const int hosts = 1010;
    int64_t produced = 0;
    for (int i = 0; i < hosts; ++i) {
        const std::string src = "10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250 + 1);
        engine.observe(parse(ethernetIpv4Udp(src, "10.9.0.1", 40000, 9999, Bytes(8, 1)), base + i));
        engine.observe(parse(ethernetIpv4Udp(src, "10.9.0.2", 40000, 9999, Bytes(8, 1)), base + i));
        ++produced;
        if (produced > 1000) break;
    }
    const auto fresh = engine.takeNewAnomalies();
    // The store keeps 1000 anomalies. All of them must be handed out exactly
    // once, including the newest one.
    EXPECT_EQ(fresh.size(), 1000u);
    EXPECT_TRUE(engine.takeNewAnomalies().empty());
    EXPECT_EQ(engine.anomalies(5000).size(), 1000u);
}

// A failed remote request must be stored, so the window can show the error
// instead of a stale successful explanation.
TEST(Audit, AiFailureIsReported) {
    AiAssistant ai;
    AiSettings s;
    s.enabled = true;
    s.provider = "openai";
    // Closed local port: the request fails fast and never leaves this machine.
    s.endpoint = "http://127.0.0.1:1/v1/chat/completions";
    s.model = "test-model";
    s.timeoutSec = 5;
    ai.configure(s);
    Alert a;
    a.ruleId = "PORT_SCAN";
    a.title = "scan";
    a.severity = Severity::High;

    // Without a key the local explanation is used.
    EXPECT_FALSE(ai.remoteConfigured());
    ai.explainAsync(a);
    const AiResult local = ai.lastResult();
    EXPECT_TRUE(local.ok);
    EXPECT_EQ(local.source, "local");
    EXPECT_FALSE(local.text.empty());

    // With a key the remote path runs and must publish its failure.
    const std::string protectedKey = secrets::protect("test-key-not-real");
    if (protectedKey.empty()) {
        GTEST_SKIP() << "DPAPI is not available in this session";
    }
    s.apiKeyProtected = protectedKey;
    ai.configure(s);
    ASSERT_TRUE(ai.remoteConfigured());
    const TimePoint started = Clock::now();
    ai.explainAsync(a);
    const TimePoint deadline = started + std::chrono::seconds(30);
    AiResult failed;
    while (Clock::now() < deadline) {
        failed = ai.lastResult();
        if (failed.ts > started) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_GT(failed.ts, started) << "the failed request was never published";
    EXPECT_FALSE(failed.ok);
    EXPECT_FALSE(failed.error.empty());
    EXPECT_EQ(failed.source.rfind("remote", 0), 0u);
}

TEST(Audit, AlertStoreReadsAlertById) {
    AlertStore store;
    AlertDraft first;
    first.ruleId = "R1";
    first.title = "first";
    AlertDraft second;
    second.ruleId = "R2";
    second.title = "second";
    const TimePoint ts = Clock::now();
    const uint64_t id1 = store.add(first, ts);
    const uint64_t id2 = store.add(second, ts);
    EXPECT_NE(id1, id2);
    Alert got;
    ASSERT_TRUE(store.get(id1, got));
    EXPECT_EQ(got.id, id1);
    EXPECT_EQ(got.ruleId, "R1");
    EXPECT_EQ(got.title, "first");
    ASSERT_TRUE(store.get(id2, got));
    EXPECT_EQ(got.title, "second");
    EXPECT_FALSE(store.get(9999, got));
    // The newest alert is first in the snapshot.
    const auto snap = store.snapshot(10);
    ASSERT_EQ(snap.size(), 2u);
    EXPECT_EQ(snap.front().id, id2);
}

// Several parse workers add alerts at the same time. Each id must map to the
// alert that the caller wrote, and ids must stay unique.
TEST(Audit, AlertStoreIsSafeForConcurrentWriters) {
    AlertStore store;
    const TimePoint ts = Clock::now();
    constexpr int kThreads = 4;
    constexpr int kPerThread = 200;
    std::vector<std::thread> workers;
    std::vector<std::vector<uint64_t>> ids(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < kPerThread; ++i) {
                AlertDraft d;
                d.ruleId = "T" + std::to_string(t) + "-" + std::to_string(i);
                d.title = d.ruleId;
                const uint64_t id = store.add(d, ts);
                Alert got;
                if (store.get(id, got) && got.ruleId == d.ruleId) ids[t].push_back(id);
            }
        });
    }
    for (auto& w : workers) w.join();
    std::set<uint64_t> unique;
    for (const auto& v : ids) {
        EXPECT_EQ(v.size(), static_cast<size_t>(kPerThread));
        unique.insert(v.begin(), v.end());
    }
    EXPECT_EQ(unique.size(), static_cast<size_t>(kThreads * kPerThread));
    EXPECT_EQ(store.size(), static_cast<size_t>(kThreads * kPerThread));
}

// Config::save used to truncate the file before writing. It now writes a
// temporary file and replaces the old one.
TEST(Audit, ConfigSaveIsAtomicAndLeavesNoTempFile) {
    const auto dir = auditDir();
    const auto file = dir / "config-atomic.json";
    std::error_code ec;
    std::filesystem::remove(file, ec);
    std::filesystem::remove(file.string() + ".tmp", ec);

    Config cfg(file);
    cfg.settings().capture.promiscuous = false;
    cfg.settings().capture.snaplen = 4096;
    ASSERT_TRUE(cfg.save());
    ASSERT_TRUE(std::filesystem::exists(file));
    EXPECT_FALSE(std::filesystem::exists(file.string() + ".tmp"));

    nlohmann::json parsed;
    {
        std::ifstream in(file);
        ASSERT_TRUE(static_cast<bool>(in));
        ASSERT_NO_THROW(in >> parsed);
    }
    EXPECT_EQ(parsed["capture"]["snaplen"].get<int>(), 4096);
    EXPECT_FALSE(parsed["capture"]["promiscuous"].get<bool>());

    // A second save replaces the file with new values.
    cfg.settings().capture.snaplen = 8192;
    ASSERT_TRUE(cfg.save());
    Config reloaded(file);
    EXPECT_TRUE(reloaded.load());
    EXPECT_EQ(reloaded.settings().capture.snaplen, 8192);
    EXPECT_FALSE(reloaded.settings().capture.promiscuous);
    EXPECT_FALSE(std::filesystem::exists(file.string() + ".tmp"));
    std::filesystem::remove(file, ec);
}
