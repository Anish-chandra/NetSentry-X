#pragma once
// Npcap is loaded at runtime. The application starts and works offline even
// when the Npcap driver is not installed; only live capture is unavailable.
#include <winsock2.h>
#include <windows.h>
#include <pcap.h>

#include <string>

namespace nsx {

class PcapApi {
public:
    static PcapApi& instance();

    bool available() const { return loaded_; }
    const std::string& error() const { return error_; }
    std::string libraryVersion() const;

    // Function pointers (nullptr when Npcap is absent).
    pcap_t* (*open_live)(const char*, int, int, int, char*){nullptr};
    int (*next_ex)(pcap_t*, pcap_pkthdr**, const u_char**){nullptr};
    void (*close)(pcap_t*){nullptr};
    char* (*geterr)(pcap_t*){nullptr};
    int (*compile)(pcap_t*, bpf_program*, const char*, int, bpf_u_int32){nullptr};
    int (*setfilter)(pcap_t*, bpf_program*){nullptr};
    void (*freecode)(bpf_program*){nullptr};
    int (*datalink)(pcap_t*){nullptr};
    int (*stats)(pcap_t*, pcap_stat*){nullptr};
    int (*findalldevs)(pcap_if_t**, char*){nullptr};
    void (*freealldevs)(pcap_if_t*){nullptr};
    const char* (*lib_version)(){nullptr};
    int (*setdirection)(pcap_t*, int){nullptr};
    int (*setnonblock)(pcap_t*, int){nullptr};

private:
    PcapApi();
    bool loaded_{false};
    std::string error_;
    HMODULE module_{nullptr};
};

}  // namespace nsx
