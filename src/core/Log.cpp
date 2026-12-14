#include "core/Log.h"

#include <ctime>
#include <deque>
#include <mutex>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/pattern_formatter.h>

namespace nsx::logging {
namespace {

class RingSink final : public spdlog::sinks::base_sink<std::mutex> {
public:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        spdlog::memory_buf_t formatted;
        formatter_->format(msg, formatted);
        std::string text(formatted.data(), formatted.size());
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        LogRecord rec;
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(msg.time.time_since_epoch());
        std::time_t tt = static_cast<std::time_t>(secs.count());
        tm local{};
        localtime_s(&local, &tt);
        char stamp[16];
        std::snprintf(stamp, sizeof(stamp), "%02d:%02d:%02d", local.tm_hour, local.tm_min, local.tm_sec);
        rec.time = stamp;
        auto lv = spdlog::level::to_string_view(msg.level);
        rec.level = std::string(lv.data(), lv.size());
        rec.text = std::move(text);
        records_.push_back(std::move(rec));
        if (records_.size() > kMax) records_.pop_front();
    }
    void flush_() override {}

    std::vector<LogRecord> snapshot(size_t maxRecords) {
        std::lock_guard<std::mutex> lk(mutex_);
        std::vector<LogRecord> out;
        size_t n = std::min(maxRecords, records_.size());
        out.reserve(n);
        for (auto it = records_.end() - static_cast<std::ptrdiff_t>(n); it != records_.end(); ++it) out.push_back(*it);
        return out;
    }

    void clear() {
        std::lock_guard<std::mutex> lk(mutex_);
        records_.clear();
    }

private:
    static constexpr size_t kMax = 5000;
    std::deque<LogRecord> records_;
};

std::shared_ptr<spdlog::logger> g_logger;
std::shared_ptr<RingSink> g_ring;

}  // namespace

void init(const std::filesystem::path& logDir) {
    if (g_logger) return;
    std::error_code ec;
    std::filesystem::create_directories(logDir, ec);
    g_ring = std::make_shared<RingSink>();
    // The ring keeps the message only; LogRecord carries the time and level.
    g_ring->set_formatter(std::make_unique<spdlog::pattern_formatter>("%v"));

    std::vector<spdlog::sink_ptr> sinks{g_ring};
    try {
        auto file = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
            (logDir / "netsentry.log").string(), 8 * 1024 * 1024, 5);
        file->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] [%t] %v");
        sinks.push_back(file);
    } catch (const std::exception& e) {
        // A missing log directory must never stop the application.
        (void)e;
    }
#ifdef _DEBUG
    auto dbg = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    sinks.push_back(dbg);
#endif
    g_logger = std::make_shared<spdlog::logger>("netsentry", sinks.begin(), sinks.end());
    g_logger->set_level(spdlog::level::info);
    g_logger->flush_on(spdlog::level::warn);
    spdlog::register_logger(g_logger);
}

void shutdown() {
    if (g_logger) g_logger->flush();
    spdlog::drop_all();
    g_logger.reset();
    g_ring.reset();
}

std::shared_ptr<spdlog::logger> get() {
    if (!g_logger) {
        // Tests and early startup paths still need a logger.
        g_ring = std::make_shared<RingSink>();
        g_logger = std::make_shared<spdlog::logger>("netsentry", g_ring);
        g_logger->set_level(spdlog::level::info);
    }
    return g_logger;
}

std::vector<LogRecord> recent(size_t maxRecords) {
    if (!g_ring) return {};
    return g_ring->snapshot(maxRecords);
}

void clearRing() {
    if (g_ring) g_ring->clear();
}

}  // namespace nsx::logging
