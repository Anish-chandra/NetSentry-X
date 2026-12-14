#include "db/DatabaseWriter.h"

#include "core/Log.h"

#include <chrono>

namespace nsx {

DatabaseWriter::DatabaseWriter(Database* db, size_t capacity) : db_(db), queue_(capacity) {}
DatabaseWriter::~DatabaseWriter() { stop(); }

void DatabaseWriter::start() {
    if (worker_.joinable()) return;
    stop_.store(false);
    queue_.reopen();
    worker_ = std::thread(&DatabaseWriter::run, this);
}

void DatabaseWriter::stop() {
    stop_.store(true);
    queue_.close();
    if (worker_.joinable()) worker_.join();
}

void DatabaseWriter::enqueueAlert(const Alert& a) {
    Task t;
    t.kind = Task::Kind::Alert;
    t.alert = a;
    if (!queue_.push(std::move(t))) ++failed_;
}

void DatabaseWriter::enqueueDevice(const Device& d) {
    Task t;
    t.kind = Task::Kind::Device;
    t.device = d;
    if (!queue_.push(std::move(t))) ++failed_;
}

void DatabaseWriter::enqueueFlow(const Flow& f) {
    Task t;
    t.kind = Task::Kind::Flow;
    t.flow = f;
    if (!queue_.push(std::move(t))) ++failed_;
}

void DatabaseWriter::enqueuePurge(int days) {
    Task t;
    t.kind = Task::Kind::Purge;
    t.days = days;
    queue_.push(std::move(t));
}

void DatabaseWriter::run() {
    while (!stop_.load() || queue_.size() > 0) {
        auto item = queue_.popFor(std::chrono::milliseconds(200));
        if (!item) {
            if (stop_.load()) break;
            continue;
        }
        bool ok = false;
        if (!db_ || !db_->isOpen()) continue;
        switch (item->kind) {
            case Task::Kind::Alert: ok = db_->insertAlert(item->alert); break;
            case Task::Kind::Device: ok = db_->upsertDevice(item->device); break;
            case Task::Kind::Flow: ok = db_->insertFlow(item->flow); break;
            case Task::Kind::Purge: ok = db_->purgeOlderThan(item->days); break;
        }
        if (ok)
            ++written_;
        else
            ++failed_;
    }
    // Drain anything left after close.
    while (db_ && db_->isOpen() && (queue_.size() > 0)) {
        auto item = queue_.popFor(std::chrono::milliseconds(0));
        if (!item) break;
        switch (item->kind) {
            case Task::Kind::Alert: ++written_, db_->insertAlert(item->alert); break;
            case Task::Kind::Device: ++written_, db_->upsertDevice(item->device); break;
            case Task::Kind::Flow: ++written_, db_->insertFlow(item->flow); break;
            case Task::Kind::Purge: ++written_, db_->purgeOlderThan(item->days); break;
        }
    }
    NSX_INFO("Database writer stopped ({} writes, {} failed)", written_.load(), failed_.load());
}

}  // namespace nsx
