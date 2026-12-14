#include "db/Database.h"

#include "core/Log.h"
#include <sqlite3.h>

#include <filesystem>

namespace nsx {
namespace {
int64_t toMillis(const TimePoint& tp) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
}
TimePoint fromMillis(int64_t ms) { return TimePoint(std::chrono::milliseconds(ms)); }

std::string joinIps(const std::set<std::string>& ips) {
    std::string out;
    for (const auto& ip : ips) {
        if (!out.empty()) out += ",";
        out += ip;
    }
    return out;
}

const char* kSchema = R"SQL(
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS schema_info (version INTEGER NOT NULL);
INSERT INTO schema_info(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_info);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    severity INTEGER NOT NULL,
    rule TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    src TEXT,
    dst TEXT,
    evidence TEXT,
    ack INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ips TEXT,
    hostname TEXT,
    vendor TEXT,
    os TEXT,
    packets INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER,
    last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src TEXT, dst TEXT,
    sport INTEGER, dport INTEGER, proto INTEGER,
    app TEXT, sni TEXT,
    packets INTEGER, bytes INTEGER,
    first_seen INTEGER, last_seen INTEGER
);
CREATE INDEX IF NOT EXISTS idx_flows_last ON flows(last_seen);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT, iface TEXT, filter TEXT,
    started INTEGER, ended INTEGER,
    packets INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0
);
)SQL";
}  // namespace

Database::~Database() { close(); }

void Database::setError(const std::string& msg) {
    lastError_ = msg;
    NSX_ERROR("Database: {}", msg);
}

bool Database::open(const std::string& path, std::string& error) {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) return true;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    int rc = sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        error = std::string("Cannot open database: ") + (db_ ? sqlite3_errmsg(db_) : "unknown error");
        setError(error);
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }
    sqlite3_busy_timeout(db_, 5000);
    path_ = path;
    if (!migrate()) {
        error = lastError_;
        // close() locks the same mutex; release the handle directly here.
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    NSX_INFO("Database ready: {}", path);
    error.clear();
    return true;
}

bool Database::migrate() {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, kSchema, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : "schema error";
        sqlite3_free(err);
        setError(msg);
        return false;
    }
    return true;
}

void Database::close() {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Database::insertAlert(const Alert& a) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return false;
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO alerts(ts,severity,rule,title,detail,src,dst,evidence,ack) VALUES(?,?,?,?,?,?,?,?,?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
        setError(sqlite3_errmsg(db_));
        return false;
    }
    sqlite3_bind_int64(st, 1, toMillis(a.ts));
    sqlite3_bind_int(st, 2, static_cast<int>(a.severity));
    sqlite3_bind_text(st, 3, a.ruleId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, a.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, a.detail.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 6, a.srcIp.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, a.dstIp.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 8, a.evidence.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 9, a.acknowledged ? 1 : 0);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    if (!ok) setError(sqlite3_errmsg(db_));
    sqlite3_finalize(st);
    return ok;
}

bool Database::upsertDevice(const Device& d) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return false;
    const char* sql =
        "INSERT INTO devices(mac,ips,hostname,vendor,os,packets,bytes,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(mac) DO UPDATE SET ips=excluded.ips,hostname=excluded.hostname,vendor=excluded.vendor,"
        "os=excluded.os,packets=excluded.packets,bytes=excluded.bytes,last_seen=excluded.last_seen";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
        setError(sqlite3_errmsg(db_));
        return false;
    }
    std::string ips = joinIps(d.ipAddresses);
    sqlite3_bind_text(st, 1, d.mac.str().c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, ips.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, d.hostname.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, d.vendor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, d.osGuess.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 6, static_cast<sqlite3_int64>(d.packets));
    sqlite3_bind_int64(st, 7, static_cast<sqlite3_int64>(d.bytes));
    sqlite3_bind_int64(st, 8, toMillis(d.firstSeen));
    sqlite3_bind_int64(st, 9, toMillis(d.lastSeen));
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    if (!ok) setError(sqlite3_errmsg(db_));
    sqlite3_finalize(st);
    return ok;
}

bool Database::insertFlow(const Flow& f) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return false;
    const char* sql =
        "INSERT INTO flows(src,dst,sport,dport,proto,app,sni,packets,bytes,first_seen,last_seen) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
        setError(sqlite3_errmsg(db_));
        return false;
    }
    sqlite3_bind_text(st, 1, f.clientIp.str().c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, f.serverIp.str().c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 3, f.clientPort);
    sqlite3_bind_int(st, 4, f.serverPort);
    sqlite3_bind_int(st, 5, f.proto);
    sqlite3_bind_text(st, 6, f.app.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 7, f.sni.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 8, static_cast<sqlite3_int64>(f.packets));
    sqlite3_bind_int64(st, 9, static_cast<sqlite3_int64>(f.bytesTotal()));
    sqlite3_bind_int64(st, 10, toMillis(f.start));
    sqlite3_bind_int64(st, 11, toMillis(f.last));
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    if (!ok) setError(sqlite3_errmsg(db_));
    sqlite3_finalize(st);
    return ok;
}

int64_t Database::startSession(const std::string& mode, const std::string& iface, const std::string& filter) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "INSERT INTO sessions(mode,iface,filter,started,ended,packets,bytes) VALUES(?,?,?,?,0,0,0)",
                           -1, &st, nullptr) != SQLITE_OK) {
        setError(sqlite3_errmsg(db_));
        return 0;
    }
    sqlite3_bind_text(st, 1, mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, iface.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, filter.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, toMillis(Clock::now()));
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    if (!ok) setError(sqlite3_errmsg(db_));
    return ok ? sqlite3_last_insert_rowid(db_) : 0;
}

bool Database::finishSession(int64_t id, uint64_t packets, uint64_t bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_ || id <= 0) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "UPDATE sessions SET ended=?,packets=?,bytes=? WHERE id=?", -1, &st, nullptr) !=
        SQLITE_OK) {
        setError(sqlite3_errmsg(db_));
        return false;
    }
    sqlite3_bind_int64(st, 1, toMillis(Clock::now()));
    sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(packets));
    sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(bytes));
    sqlite3_bind_int64(st, 4, id);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

std::vector<Alert> Database::loadRecentAlerts(int limit) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Alert> out;
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT id,ts,severity,rule,title,detail,src,dst,evidence,ack FROM alerts ORDER BY id DESC LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_int(st, 1, limit);
    while (sqlite3_step(st) == SQLITE_ROW) {
        Alert a;
        a.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        a.ts = fromMillis(sqlite3_column_int64(st, 1));
        a.severity = static_cast<Severity>(sqlite3_column_int(st, 2));
        auto text = [&](int col) {
            const unsigned char* t = sqlite3_column_text(st, col);
            return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
        };
        a.ruleId = text(3);
        a.title = text(4);
        a.detail = text(5);
        a.srcIp = text(6);
        a.dstIp = text(7);
        a.evidence = text(8);
        a.acknowledged = sqlite3_column_int(st, 9) != 0;
        out.push_back(std::move(a));
    }
    sqlite3_finalize(st);
    return out;
}

std::vector<SessionRow> Database::loadRecentSessions(int limit) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<SessionRow> out;
    if (!db_) return out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT id,mode,iface,filter,started,ended,packets,bytes FROM sessions ORDER BY id DESC LIMIT ?",
                           -1, &st, nullptr) != SQLITE_OK)
        return out;
    sqlite3_bind_int(st, 1, limit);
    while (sqlite3_step(st) == SQLITE_ROW) {
        SessionRow r;
        r.id = sqlite3_column_int64(st, 0);
        auto text = [&](int col) {
            const unsigned char* t = sqlite3_column_text(st, col);
            return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
        };
        r.mode = text(1);
        r.iface = text(2);
        r.filter = text(3);
        r.started = sqlite3_column_int64(st, 4);
        r.ended = sqlite3_column_int64(st, 5);
        r.packets = static_cast<uint64_t>(sqlite3_column_int64(st, 6));
        r.bytes = static_cast<uint64_t>(sqlite3_column_int64(st, 7));
        out.push_back(std::move(r));
    }
    sqlite3_finalize(st);
    return out;
}

uint64_t Database::countAlerts() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    uint64_t n = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM alerts", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) n = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
    }
    return n;
}

uint64_t Database::countDevices() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    uint64_t n = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM devices", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) n = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
    }
    return n;
}

uint64_t Database::countFlows() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    uint64_t n = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM flows", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) n = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        sqlite3_finalize(st);
    }
    return n;
}

bool Database::purgeOlderThan(int days) {
    if (days <= 0) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return false;
    int64_t cutoff = toMillis(Clock::now() - std::chrono::hours(24) * days);
    const char* stmts[] = {"DELETE FROM alerts WHERE ts < ?", "DELETE FROM flows WHERE last_seen < ?"};
    bool ok = true;
    for (const char* sql : stmts) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK) {
            ok = false;
            continue;
        }
        sqlite3_bind_int64(st, 1, cutoff);
        if (sqlite3_step(st) != SQLITE_DONE) ok = false;
        sqlite3_finalize(st);
    }
    return ok;
}

bool Database::execute(const std::string& sql) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return false;
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "exec error";
        sqlite3_free(err);
        setError(msg);
        return false;
    }
    return true;
}

}  // namespace nsx
