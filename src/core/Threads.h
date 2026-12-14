#pragma once
// Bounded, blocking, closeable queue used between capture and analysis threads.
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <utility>

namespace nsx {

template <typename T>
class BoundedQueue {
public:
    explicit BoundedQueue(size_t capacity) : cap_(capacity ? capacity : 1) {}

    BoundedQueue(const BoundedQueue&) = delete;
    BoundedQueue& operator=(const BoundedQueue&) = delete;

    // Drops the oldest element when full so a slow consumer never blocks capture
    // for long. Returns false if the queue is closed.
    bool push(T value) {
        {
            std::lock_guard<std::mutex> lk(m_);
            if (closed_) return false;
            if (q_.size() >= cap_) {
                q_.pop_front();
                ++dropped_;
            }
            q_.push_back(std::move(value));
        }
        cv_.notify_one();
        return true;
    }

    bool pushBlocking(T value) {
        std::unique_lock<std::mutex> lk(m_);
        space_.wait(lk, [&] { return closed_ || q_.size() < cap_; });
        if (closed_) return false;
        q_.push_back(std::move(value));
        lk.unlock();
        cv_.notify_one();
        return true;
    }

    // Waits up to `wait` for an item. Returns nullopt on timeout or close.
    template <typename Rep, typename Period>
    std::optional<T> popFor(const std::chrono::duration<Rep, Period>& wait) {
        std::unique_lock<std::mutex> lk(m_);
        if (!cv_.wait_for(lk, wait, [&] { return closed_ || !q_.empty(); })) return std::nullopt;
        if (q_.empty()) return std::nullopt;
        T v = std::move(q_.front());
        q_.pop_front();
        lk.unlock();
        space_.notify_one();
        return v;
    }

    void close() {
        {
            std::lock_guard<std::mutex> lk(m_);
            closed_ = true;
        }
        cv_.notify_all();
        space_.notify_all();
    }

    void reopen() {
        std::lock_guard<std::mutex> lk(m_);
        closed_ = false;
        q_.clear();
        dropped_ = 0;
    }

    bool closed() const {
        std::lock_guard<std::mutex> lk(m_);
        return closed_;
    }
    size_t size() const {
        std::lock_guard<std::mutex> lk(m_);
        return q_.size();
    }
    uint64_t dropped() const {
        std::lock_guard<std::mutex> lk(m_);
        return dropped_;
    }

private:
    mutable std::mutex m_;
    std::condition_variable cv_;
    std::condition_variable space_;
    std::deque<T> q_;
    size_t cap_;
    uint64_t dropped_{0};
    bool closed_{false};
};

}  // namespace nsx
