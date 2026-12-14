#pragma once
// Moves database writes off the packet-processing threads.
#include "core/Threads.h"
#include "db/Database.h"

#include <atomic>
#include <thread>

namespace nsx {

class DatabaseWriter {
public:
    // `db` may be null; all writes are then dropped safely.
    explicit DatabaseWriter(Database* db, size_t capacity = 8192);
    ~DatabaseWriter();

    void start();
    void stop();

    void enqueueAlert(const Alert& a);
    void enqueueDevice(const Device& d);
    void enqueueFlow(const Flow& f);
    void enqueuePurge(int days);

    uint64_t written() const { return written_.load(); }
    uint64_t failed() const { return failed_.load(); }

private:
    struct Task {
        enum class Kind { Alert, Device, Flow, Purge } kind;
        Alert alert;
        Device device;
        Flow flow;
        int days{0};
    };
    void run();

    Database* db_;
    BoundedQueue<Task> queue_;
    std::thread worker_;
    std::atomic<bool> stop_{false};
    std::atomic<uint64_t> written_{0};
    std::atomic<uint64_t> failed_{0};
};

}  // namespace nsx
