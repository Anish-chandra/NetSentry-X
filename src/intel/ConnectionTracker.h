#pragma once
#include "core/Types.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace nsx {

struct FlowKey {
    IpAddress a, b;      // a = lower endpoint
    uint16_t pa{0}, pb{0};
    uint8_t proto{0};

    bool operator==(const FlowKey& o) const noexcept {
        return proto == o.proto && pa == o.pa && pb == o.pb && a == o.a && b == o.b;
    }
};

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        size_t h = IpAddressHash{}(k.a);
        h = h * 31 + IpAddressHash{}(k.b);
        h = h * 31 + k.pa;
        h = h * 31 + k.pb;
        h = h * 31 + k.proto;
        return h;
    }
};

// Per-protocol idle limits. A flow is expired after its limit without packets.
struct FlowTimeouts {
    int tcpEstablishedSec{300};
    int tcpHalfOpenSec{30};
    int udpSec{60};
    int otherSec{60};
    int closedSec{15};
};

enum class TcpState : uint8_t {
    None = 0,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    Closed,
    Reset,
};

const char* tcpStateName(TcpState s);

struct Flow {
    IpAddress clientIp, serverIp;
    uint16_t clientPort{0};
    uint16_t serverPort{0};
    uint8_t proto{0};
    TimePoint start{}, last{};
    uint64_t packets{0};
    uint64_t packetsClient{0};
    uint64_t packetsServer{0};
    uint64_t bytesClient{0};
    uint64_t bytesServer{0};
    uint32_t synCount{0};
    uint32_t rstCount{0};
    uint32_t finCount{0};
    bool finClient{false};
    bool finServer{false};
    bool established{false};
    bool closed{false};
    TcpState state{TcpState::None};
    std::string app;
    std::string sni;
    std::string httpHost;
    std::string dnsQuery;
    std::string ja3;

    uint64_t bytesTotal() const { return bytesClient + bytesServer; }
    bool shortLived() const { return packets <= 1; }
    std::string stateLabel() const;
    std::string serviceLabel() const;
    int idleLimitSec(const FlowTimeouts& t) const;
};

class ConnectionTracker {
public:
    explicit ConnectionTracker(size_t maxFlows = 200000, FlowTimeouts timeouts = {});

    void observe(const ParsedPacket& pkt);
    // Active flows plus recently finished ones, newest first. Used by the UI
    // and the report so a finished capture still lists its connections.
    std::vector<Flow> snapshot(size_t maxFlows = 5000) const;
    // Active flows only. Used for persistence at the end of a session.
    std::vector<Flow> activeSnapshot(size_t maxFlows = 200000) const;
    size_t size() const;
    size_t totalCount() const;
    size_t activeCount(const TimePoint& now, int idleSeconds = 120) const;
    void clear();
    // Expires idle flows with their protocol specific limits.
    void expire(const TimePoint& now);
    // Expires everything older than idleSeconds regardless of protocol.
    void reap(const TimePoint& now, int idleSeconds = 300);
    // Moves every tracked flow to the finished list (session end).
    void flush();
    // Flows removed by expiry or flush (used to persist finished connections).
    std::vector<Flow> drainClosed();
    size_t finishedCount() const;

private:
    static FlowKey keyFor(const ParsedPacket& pkt);
    static bool sourceIsClient(const ParsedPacket& pkt);
    void closeFlow(Flow& f);

    mutable std::mutex mu_;
    std::unordered_map<FlowKey, Flow, FlowKeyHash> flows_;
    size_t maxFlows_;
    FlowTimeouts timeouts_;
    TimePoint lastExpire_{};
    std::vector<Flow> closed_;
    std::vector<Flow> finishedHistory_;
};

}  // namespace nsx
