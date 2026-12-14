#include "intel/ConnectionTracker.h"

#include <algorithm>

namespace nsx {
namespace {
constexpr size_t kMaxFinishedFlows = 16384;

uint64_t wireLength(const ParsedPacket& pkt) {
    if (!pkt.raw) return 0;
    return pkt.raw->origlen ? pkt.raw->origlen : pkt.raw->caplen;
}

bool wellKnownPair(uint16_t a, uint16_t b) {
    return (a < 1024 && b >= 1024) || (b < 1024 && a >= 1024);
}
}  // namespace

const char* tcpStateName(TcpState s) {
    switch (s) {
        case TcpState::SynSent: return "syn-sent";
        case TcpState::SynReceived: return "syn-received";
        case TcpState::Established: return "established";
        case TcpState::FinWait: return "fin-wait";
        case TcpState::Closed: return "closed";
        case TcpState::Reset: return "reset";
        default: return "new";
    }
}

std::string Flow::stateLabel() const {
    if (proto != 6) return "datagram";
    if (state == TcpState::Reset) return "reset";
    if (state == TcpState::Closed) return "closed";
    if (state == TcpState::Established) return "established";
    return tcpStateName(state);
}

std::string Flow::serviceLabel() const {
    if (!app.empty()) return app;
    switch (serverPort) {
        case 22: return "SSH";
        case 23: return "Telnet";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67:
        case 68: return "DHCP";
        case 80: return "HTTP";
        case 123: return "NTP";
        case 139:
        case 445: return "SMB";
        case 443: return "TLS";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 5432: return "PostgreSQL";
        case 8080: return "HTTP-alt";
        default: return "-";
    }
}

int Flow::idleLimitSec(const FlowTimeouts& t) const {
    if (proto == 6) {
        if (state == TcpState::Closed || state == TcpState::Reset) return t.closedSec;
        return state == TcpState::Established ? t.tcpEstablishedSec : t.tcpHalfOpenSec;
    }
    if (proto == 17) return t.udpSec;
    return t.otherSec;
}

ConnectionTracker::ConnectionTracker(size_t maxFlows, FlowTimeouts timeouts)
    : maxFlows_(maxFlows), timeouts_(timeouts) {}

FlowKey ConnectionTracker::keyFor(const ParsedPacket& pkt) {
    FlowKey k;
    k.proto = pkt.ip_proto;
    if (pkt.src_ip < pkt.dst_ip) {
        k.a = pkt.src_ip;
        k.pa = pkt.src_port;
        k.b = pkt.dst_ip;
        k.pb = pkt.dst_port;
    } else {
        k.a = pkt.dst_ip;
        k.pa = pkt.dst_port;
        k.b = pkt.src_ip;
        k.pb = pkt.src_port;
    }
    return k;
}

// Decides the client side for a new flow. The SYN flag is the strongest
// signal. Without a handshake the well-known port is the server.
bool ConnectionTracker::sourceIsClient(const ParsedPacket& pkt) {
    if (pkt.ip_proto == 6) {
        if (pkt.isSynOnly()) return true;
        if ((pkt.tcp_flags & TH_SYN) && (pkt.tcp_flags & TH_ACK)) return false;
    }
    if (wellKnownPair(pkt.src_port, pkt.dst_port)) return pkt.dst_port < 1024;
    return pkt.src_ip < pkt.dst_ip;
}

void ConnectionTracker::closeFlow(Flow& f) {
    f.closed = true;
    // An unfinished handshake keeps its state so the UI can show "syn-sent".
    if (f.proto == 6 && (f.state == TcpState::Established || f.state == TcpState::FinWait))
        f.state = TcpState::Closed;
    if (closed_.size() >= kMaxFinishedFlows) closed_.erase(closed_.begin());
    closed_.push_back(f);
    if (finishedHistory_.size() >= 4096) finishedHistory_.erase(finishedHistory_.begin());
    finishedHistory_.push_back(f);
}

void ConnectionTracker::observe(const ParsedPacket& pkt) {
    if (!pkt.l4 || !pkt.src_ip.valid || !pkt.dst_ip.valid) return;
    const bool clientIsSrc = sourceIsClient(pkt);
    FlowKey key = keyFor(pkt);
    std::lock_guard<std::mutex> lk(mu_);
    const TimePoint now = pkt.ts();
    auto it = flows_.find(key);
    if (it == flows_.end()) {
        if (flows_.size() >= maxFlows_) {
            expire(now);
            if (flows_.size() >= maxFlows_) {
                // Drop the oldest finished-less entry: memory safety beats completeness.
                auto victim = std::min_element(flows_.begin(), flows_.end(),
                                               [](const auto& a, const auto& b) {
                                                   return a.second.last < b.second.last;
                                               });
                if (victim != flows_.end()) {
                    closeFlow(victim->second);
                    flows_.erase(victim);
                }
            }
        }
        Flow f;
        if (clientIsSrc) {
            f.clientIp = pkt.src_ip;
            f.clientPort = pkt.src_port;
            f.serverIp = pkt.dst_ip;
            f.serverPort = pkt.dst_port;
        } else {
            f.clientIp = pkt.dst_ip;
            f.clientPort = pkt.dst_port;
            f.serverIp = pkt.src_ip;
            f.serverPort = pkt.src_port;
        }
        f.proto = pkt.ip_proto;
        f.start = now;
        it = flows_.emplace(key, std::move(f)).first;
    }
    Flow& f = it->second;
    f.last = now;
    f.packets += 1;

    const bool fromClient = (pkt.src_ip == f.clientIp && pkt.src_port == f.clientPort);
    if (fromClient)
        f.packetsClient += 1;
    else
        f.packetsServer += 1;

    if (pkt.ip_proto == 6) {
        if (pkt.tcp_flags & TH_SYN) ++f.synCount;
        if (pkt.tcp_flags & TH_RST) {
            ++f.rstCount;
            f.state = TcpState::Reset;
            f.closed = true;
        } else if (pkt.tcp_flags & TH_FIN) {
            ++f.finCount;
            if (fromClient)
                f.finClient = true;
            else
                f.finServer = true;
            if (f.state != TcpState::Closed) f.state = TcpState::FinWait;
            if (f.finClient && f.finServer) {
                f.state = TcpState::Closed;
                f.closed = true;
            }
        }
        if (!f.closed && (pkt.tcp_flags & TH_ACK)) {
            if ((pkt.tcp_flags & TH_SYN) && !fromClient) {
                f.state = TcpState::SynReceived;
            } else if (f.state == TcpState::None) {
                // Mid-stream capture: an ACK without a seen handshake is open.
                f.state = TcpState::Established;
                f.established = true;
            } else if (f.state == TcpState::SynSent || f.state == TcpState::SynReceived ||
                       f.state == TcpState::FinWait) {
                if (f.state != TcpState::FinWait) {
                    f.state = TcpState::Established;
                    f.established = true;
                }
            }
        }
        if (!f.closed && pkt.isSynOnly()) f.state = TcpState::SynSent;
        if (f.state == TcpState::Established) f.established = true;
    }

    const uint64_t len = wireLength(pkt);
    if (fromClient)
        f.bytesClient += len;
    else
        f.bytesServer += len;

    if (f.app.empty() && pkt.app.proto != AppProto::Unknown) f.app = appProtoName(pkt.app.proto);
    if (f.sni.empty() && !pkt.app.tls_sni.empty()) f.sni = pkt.app.tls_sni;
    if (f.httpHost.empty() && !pkt.app.http_host.empty()) f.httpHost = pkt.app.http_host;
    if (f.dnsQuery.empty() && !pkt.app.dns_query.empty()) f.dnsQuery = pkt.app.dns_query;
    if (f.ja3.empty() && !pkt.app.ja3_digest.empty()) f.ja3 = pkt.app.ja3_digest;

    // Expiry is O(n); two seconds is enough resolution for idle limits.
    if (now - lastExpire_ > std::chrono::seconds(2) || now < lastExpire_) {
        lastExpire_ = now;
        expire(now);
    }
}

void ConnectionTracker::expire(const TimePoint& now) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        Flow& f = it->second;
        const auto limit = std::chrono::seconds(f.idleLimitSec(timeouts_));
        if (now - f.last > limit) {
            closeFlow(f);
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

void ConnectionTracker::reap(const TimePoint& now, int idleSeconds) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        if (now - it->second.last > std::chrono::seconds(idleSeconds)) {
            closeFlow(it->second);
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

void ConnectionTracker::flush() {
    for (auto& [key, f] : flows_) closeFlow(f);
    flows_.clear();
}

std::vector<Flow> ConnectionTracker::drainClosed() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Flow> out;
    out.swap(closed_);
    return out;
}

size_t ConnectionTracker::finishedCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    return closed_.size();
}

std::vector<Flow> ConnectionTracker::snapshot(size_t maxFlows) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Flow> out;
    out.reserve(flows_.size() + finishedHistory_.size());
    for (const auto& [k, v] : flows_) out.push_back(v);
    for (const auto& f : finishedHistory_) out.push_back(f);
    std::sort(out.begin(), out.end(), [](const Flow& a, const Flow& b) { return a.last > b.last; });
    if (out.size() > maxFlows) out.resize(maxFlows);
    return out;
}

std::vector<Flow> ConnectionTracker::activeSnapshot(size_t maxFlows) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Flow> out;
    out.reserve(std::min(flows_.size(), maxFlows));
    for (const auto& [k, v] : flows_) out.push_back(v);
    std::sort(out.begin(), out.end(), [](const Flow& a, const Flow& b) { return a.last > b.last; });
    if (out.size() > maxFlows) out.resize(maxFlows);
    return out;
}

size_t ConnectionTracker::totalCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    return flows_.size() + finishedHistory_.size();
}

size_t ConnectionTracker::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return flows_.size();
}

size_t ConnectionTracker::activeCount(const TimePoint& now, int idleSeconds) const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto& [k, f] : flows_) {
        if (now - f.last <= std::chrono::seconds(idleSeconds)) ++n;
    }
    return n;
}

void ConnectionTracker::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    flows_.clear();
    closed_.clear();
    finishedHistory_.clear();
}

}  // namespace nsx
