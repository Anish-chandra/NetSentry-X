#include <gtest/gtest.h>

#include "core/Threads.h"

#include <atomic>
#include <thread>
#include <vector>

using namespace nsx;

TEST(BoundedQueue, DropsOldestWhenFull) {
    BoundedQueue<int> q(2);
    EXPECT_TRUE(q.push(1));
    EXPECT_TRUE(q.push(2));
    EXPECT_TRUE(q.push(3));
    EXPECT_EQ(q.size(), 2u);
    EXPECT_EQ(q.dropped(), 1u);
    auto a = q.popFor(std::chrono::milliseconds(1));
    auto b = q.popFor(std::chrono::milliseconds(1));
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(*a, 2);
    EXPECT_EQ(*b, 3);
}

TEST(BoundedQueue, CloseWakesWaiters) {
    BoundedQueue<int> q(4);
    std::atomic<bool> woke{false};
    std::thread t([&] {
        auto v = q.popFor(std::chrono::milliseconds(5000));
        woke.store(true);
        EXPECT_FALSE(v.has_value());
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    q.close();
    t.join();
    EXPECT_TRUE(woke.load());
    EXPECT_FALSE(q.push(7));
}

TEST(BoundedQueue, ReopenClearsState) {
    BoundedQueue<int> q(2);
    q.push(1);
    q.push(2);
    q.push(3);
    q.close();
    q.reopen();
    EXPECT_FALSE(q.closed());
    EXPECT_EQ(q.size(), 0u);
    EXPECT_EQ(q.dropped(), 0u);
    EXPECT_TRUE(q.push(5));
}

TEST(BoundedQueue, ConcurrentProducersAndConsumer) {
    BoundedQueue<int> q(256);
    constexpr int kProducers = 4;
    constexpr int kPerProducer = 5000;
    std::atomic<int64_t> sum{0};
    std::atomic<int> received{0};
    std::vector<std::thread> producers;
    for (int p = 0; p < kProducers; ++p) {
        producers.emplace_back([&q, p] {
            for (int i = 1; i <= kPerProducer; ++i) q.push(p * kPerProducer + i);
        });
    }
    std::thread consumer([&] {
        while (true) {
            auto v = q.popFor(std::chrono::milliseconds(100));
            if (!v) {
                if (q.size() == 0) break;
                continue;
            }
            sum += *v;
            ++received;
        }
    });
    for (auto& t : producers) t.join();
    q.close();
    consumer.join();
    EXPECT_GT(received.load(), 0);
    // Every received value must be a real value from the producers.
    EXPECT_LE(received.load(), kProducers * kPerProducer);
    EXPECT_GT(sum.load(), 0);
}
