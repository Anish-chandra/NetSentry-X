#pragma once
#include "core/Config.h"
#include "core/Threads.h"
#include "core/Types.h"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

namespace nsx {

struct CaptureStats {
    uint64_t received{0};
    uint64_t droppedByDriver{0};
    uint64_t droppedByInterface{0};
    uint64_t queueDrops{0};
    uint64_t bytes{0};
    bool running{false};
    std::string error;
};

// Reads packets from one authorized Npcap device into a bounded queue.
class CaptureEngine {
public:
    CaptureEngine() = default;
    ~CaptureEngine();

    CaptureEngine(const CaptureEngine&) = delete;
    CaptureEngine& operator=(const CaptureEngine&) = delete;

    bool start(const CaptureSettings& settings, BoundedQueue<RawPacket>& sink, std::string& error);
    void stop();
    bool running() const { return running_.load(); }
    CaptureStats stats() const;

private:
    void run(CaptureSettings cfg);
    void updatePacketStats();

    std::thread worker_;
    std::atomic<bool> stopRequested_{false};
    std::atomic<bool> running_{false};
    mutable std::mutex mu_;
    CaptureStats stats_;
    BoundedQueue<RawPacket>* sink_{nullptr};
    std::string device_;
    uint64_t nextIndex_{0};
    int linkType_{1};
};

}  // namespace nsx
