#include "net/CaptureEngine.h"

#include "core/Log.h"
#include "net/PcapApi.h"

#include <chrono>

namespace nsx {

CaptureEngine::~CaptureEngine() { stop(); }

void CaptureEngine::updatePacketStats() {
    // Merge driver counters; called at most a few times per second.
    std::lock_guard<std::mutex> lk(mu_);
    // pcap_stats is read in run(); nothing extra to do here.
}

CaptureStats CaptureEngine::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    CaptureStats s = stats_;
    s.queueDrops = sink_ ? sink_->dropped() : 0;
    s.running = running_.load();
    return s;
}

bool CaptureEngine::start(const CaptureSettings& settings, BoundedQueue<RawPacket>& sink, std::string& error) {
    if (running_.load()) {
        error = "Capture is already running";
        return false;
    }
    auto& api = PcapApi::instance();
    if (!api.available()) {
        error = api.error();
        return false;
    }
    if (settings.interfaceDevice.empty()) {
        error = "No interface selected";
        return false;
    }
    sink_ = &sink;
    device_ = settings.interfaceDevice;
    stopRequested_.store(false);
    {
        std::lock_guard<std::mutex> lk(mu_);
        stats_ = CaptureStats{};
    }
    nextIndex_ = 0;
    worker_ = std::thread(&CaptureEngine::run, this, settings);
    // Wait briefly so a failed open reports synchronously.
    for (int i = 0; i < 300; ++i) {
        if (running_.load()) return true;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!stats_.error.empty()) {
                error = stats_.error;
                if (worker_.joinable()) worker_.join();
                return false;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    error = "Capture did not start in time";
    stop();
    return false;
}

void CaptureEngine::stop() {
    stopRequested_.store(true);
    if (worker_.joinable()) worker_.join();
    running_.store(false);
    if (sink_) sink_->close();
}

void CaptureEngine::run(CaptureSettings cfg) {
    auto& api = PcapApi::instance();
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* handle = api.open_live(device_.c_str(), cfg.snaplen, cfg.promiscuous ? 1 : 0, cfg.readTimeoutMs, errbuf);
    if (!handle) {
        std::lock_guard<std::mutex> lk(mu_);
        stats_.error = std::string("Cannot open interface: ") + errbuf;
        NSX_ERROR("{}", stats_.error);
        return;
    }
    linkType_ = api.datalink(handle);
    if (!cfg.bpfFilter.empty()) {
        bpf_program prog{};
        if (api.compile(handle, &prog, cfg.bpfFilter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
            std::string msg = std::string("Invalid capture filter: ") + api.geterr(handle);
            api.close(handle);
            std::lock_guard<std::mutex> lk(mu_);
            stats_.error = msg;
            NSX_ERROR("{}", msg);
            return;
        }
        if (api.setfilter(handle, &prog) != 0) {
            std::string msg = std::string("Cannot apply capture filter: ") + api.geterr(handle);
            api.freecode(&prog);
            api.close(handle);
            std::lock_guard<std::mutex> lk(mu_);
            stats_.error = msg;
            NSX_ERROR("{}", msg);
            return;
        }
        api.freecode(&prog);
    }
    LinkType lt = LinkType::Ethernet;
    if (linkType_ == 101) lt = LinkType::Raw;
    else if (linkType_ == 113) lt = LinkType::LinuxSll;
    else if (linkType_ == 0) lt = LinkType::Null;

    running_.store(true);
    NSX_INFO("Capture started on {} (link type {}, filter '{}')", device_, linkType_, cfg.bpfFilter);

    auto lastStats = std::chrono::steady_clock::now();
    while (!stopRequested_.load()) {
        pcap_pkthdr* hdr = nullptr;
        const u_char* data = nullptr;
        int rc = api.next_ex(handle, &hdr, &data);
        if (rc == 1 && hdr && data) {
            if (hdr->caplen > 0 && hdr->caplen <= static_cast<bpf_u_int32>(262144)) {
                RawPacket pkt;
                pkt.index = nextIndex_++;
                pkt.ts_sec = hdr->ts.tv_sec;
                pkt.ts_usec = hdr->ts.tv_usec;
                pkt.caplen = hdr->caplen;
                pkt.origlen = hdr->len;
                pkt.link = lt;
                try {
                    pkt.data.assign(data, data + hdr->caplen);
                } catch (const std::exception& e) {
                    NSX_ERROR("Packet copy failed: {}", e.what());
                    continue;
                }
                if (sink_) {
                    // Drops are counted by the queue itself.
                    sink_->push(std::move(pkt));
                }
                std::lock_guard<std::mutex> lk(mu_);
                ++stats_.received;
                stats_.bytes += hdr->caplen;
            }
        } else if (rc == -1) {
            std::string msg = std::string("Capture error: ") + api.geterr(handle);
            api.close(handle);
            {
                std::lock_guard<std::mutex> lk(mu_);
                stats_.error = msg;
            }
            running_.store(false);
            NSX_ERROR("{}", msg);
            return;
        } else if (rc == -2) {
            break;  // savefile EOF, should not happen for live capture
        }
        auto now = std::chrono::steady_clock::now();
        if (now - lastStats >= std::chrono::milliseconds(500)) {
            pcap_stat ps{};
            if (api.stats(handle, &ps) == 0) {
                std::lock_guard<std::mutex> lk(mu_);
                stats_.droppedByDriver = ps.ps_drop;
                stats_.droppedByInterface = ps.ps_ifdrop;
            }
            lastStats = now;
        }
    }
    pcap_stat ps{};
    if (api.stats(handle, &ps) == 0) {
        std::lock_guard<std::mutex> lk(mu_);
        stats_.droppedByDriver = ps.ps_drop;
        stats_.droppedByInterface = ps.ps_ifdrop;
    }
    api.close(handle);
    running_.store(false);
    NSX_INFO("Capture stopped on {}", device_);
}

}  // namespace nsx
