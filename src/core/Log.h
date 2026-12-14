#pragma once
#include <filesystem>
#include <spdlog/spdlog.h>
#include <string>
#include <vector>

namespace nsx {

struct LogRecord {
    std::string time;
    std::string level;
    std::string text;
};

namespace logging {

// Creates the rotating file sink and the in-memory ring used by the Logs view.
void init(const std::filesystem::path& logDir);
void shutdown();
std::shared_ptr<spdlog::logger> get();
std::vector<LogRecord> recent(size_t maxRecords = 2000);
void clearRing();

}  // namespace logging
}  // namespace nsx

#define NSX_TRACE(...) ::nsx::logging::get()->trace(__VA_ARGS__)
#define NSX_DEBUG(...) ::nsx::logging::get()->debug(__VA_ARGS__)
#define NSX_INFO(...)  ::nsx::logging::get()->info(__VA_ARGS__)
#define NSX_WARN(...)  ::nsx::logging::get()->warn(__VA_ARGS__)
#define NSX_ERROR(...) ::nsx::logging::get()->error(__VA_ARGS__)
#define NSX_CRIT(...)  ::nsx::logging::get()->critical(__VA_ARGS__)
