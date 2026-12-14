// Generates a deterministic demo capture used for offline testing and the
// forensics walkthrough. It never touches a real network interface.
#include "PacketBuilder.h"

#include "net/PcapFile.h"

#include <filesystem>
#include <iostream>

using namespace nstest;
using namespace nsx;

int main(int argc, char** argv) {
    std::filesystem::path out = argc > 1 ? std::filesystem::path(argv[1])
                                         : std::filesystem::path("samples/netsentry-demo.pcap");
    std::error_code ec;
    std::filesystem::create_directories(out.parent_path(), ec);
    PcapWriter writer;
    std::string err;
    if (!writer.open(out.string(), LinkType::Ethernet, err)) {
        std::cerr << "Cannot write " << out << ": " << err << "\n";
        return 1;
    }
    int64_t t = 1700000000;
    auto put = [&](const Bytes& frame, int64_t offset) {
        writer.write(*rawPacket(frame, t + offset, 0));
    };

    // ARP for the gateway, then a DHCP handshake.
    put(arpPacket(1, macBytes(0x20), "192.168.1.20", "192.168.1.1"), 0);
    put(ethernetIpv4Udp("0.0.0.0", "255.255.255.255", 68, 67, dhcpDiscover("DESKTOP-ALPHA")), 1);

    // Normal web browsing: DNS, HTTP, TLS 1.2.
    put(ethernetIpv4Udp("192.168.1.20", "192.168.1.1", 50000, 53, dnsQuery("www.example.com")), 2);
    put(ethernetIpv4Udp("192.168.1.1", "192.168.1.20", 53, 50000, dnsResponseA("www.example.com", "93.184.216.34")), 2);
    put(ethernetIpv4Tcp("192.168.1.20", "93.184.216.34", 50001, 80, TH_PSH | TH_ACK,
                        httpGet("www.example.com", "/index.html", "Mozilla/5.0 (Windows NT 10.0)")),
        3);
    put(ethernetIpv4Tcp("192.168.1.20", "93.184.216.34", 50002, 443, TH_SYN, {}, 64240, 64, true), 4);
    put(ethernetIpv4Tcp("192.168.1.20", "93.184.216.34", 50002, 443, TH_PSH | TH_ACK,
                        tlsClientHello("www.example.com")),
        5);

    // Plain-text credentials on an internal appliance (detection: CLEARTEXT_CREDENTIALS).
    put(ethernetIpv4Tcp("192.168.1.20", "192.168.1.1", 50003, 80, TH_PSH | TH_ACK,
                        httpGet("192.168.1.1", "/admin", "curl/8.0", "Authorization: Basic YWRtaW46YWRtaW4=")),
        8);

    // An obsolete TLS version (detection: WEAK_TLS).
    put(ethernetIpv4Tcp("192.168.1.20", "203.0.113.40", 50004, 443, TH_PSH | TH_ACK,
                        tlsClientHello("legacy.example.com", 0x0301)),
        9);

    // A host that scans the file server (detection: PORT_SCAN).
    for (int port = 0; port < 30; ++port) {
        put(ethernetIpv4Tcp("192.168.1.66", "192.168.1.10", 40000 + port, static_cast<uint16_t>(20 + port), TH_SYN),
            20 + port / 10);
    }

    // A long, high-entropy DNS name repeated three times (detection: DNS_TUNNEL).
    for (int i = 0; i < 3; ++i) {
        put(ethernetIpv4Udp("192.168.1.50", "192.168.1.1", 50100 + i, 53,
                            dnsQuery("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678.exfil.example.com")),
            40 + i);
    }

    // Periodic connections to one destination (behaviour: BEACONING).
    for (int i = 0; i < 8; ++i) {
        put(ethernetIpv4Tcp("192.168.1.50", "198.51.100.9", 46000 + i, 8443, TH_SYN), 60 + i * 60);
    }

    // ARP cache poisoning: the gateway IP answers from a second MAC (detection: ARP_SPOOF).
    put(arpPacket(2, macBytes(0x01), "192.168.1.1", "192.168.1.20"), 120);
    put(arpPacket(2, macBytes(0x77), "192.168.1.1", "192.168.1.20"), 125);

    writer.close();
    std::cout << "Wrote " << writer.written() << " packets to " << out.string() << "\n";
    return 0;
}
