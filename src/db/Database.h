#pragma once
#include "core/Types.h"
#include "detect/Alert.h"
#include "intel/ConnectionTracker.h"
#include "intel/DeviceTable.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct sqlite3;

namespace nsx {

struct SessionRow {
    int64_t id{0};
    std::string mode;
    std::string iface;
    std::string filter;
    int64_t started{0};
    int64_t ended{0};
    uint64_t packets{0};
    uint64_t bytes{0};
};

// Synchronous SQLite store. All methods are thread safe.
class Database {
public:
    Database() = default;
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    bool open(const std::string& path, std::string& error);
    void close();
    bool isOpen() const { return db_ != nullptr; }
    const std::string& path() const { return path_; }
    const std::string& lastError() const { return lastError_; }

    bool insertAlert(const Alert& alert);
    bool upsertDevice(const Device& device);
    bool insertFlow(const Flow& flow);
    int64_t startSession(const std::string& mode, const std::string& iface, const std::string& filter);
    bool finishSession(int64_t id, uint64_t packets, uint64_t bytes);

    std::vector<Alert> loadRecentAlerts(int limit);
    std::vector<SessionRow> loadRecentSessions(int limit);
    uint64_t countAlerts();
    uint64_t countDevices();
    uint64_t countFlows();
    bool purgeOlderThan(int days);
    bool execute(const std::string& sql);

private:
    bool migrate();
    void setError(const std::string& msg);

    sqlite3* db_{nullptr};
    mutable std::mutex mu_;
    std::string path_;
    std::string lastError_;
};

}  // namespace nsx
