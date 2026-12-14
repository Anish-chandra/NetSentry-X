#include "net/PcapApi.h"

#include "core/Log.h"

namespace nsx {
namespace {
template <typename T>
bool bindFn(HMODULE mod, const char* name, T& fn, std::string& missing) {
    fn = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
    if (!fn) {
        if (!missing.empty()) missing += ", ";
        missing += name;
        return false;
    }
    return true;
}
}  // namespace

PcapApi::PcapApi() {
    module_ = LoadLibraryW(L"wpcap.dll");
    if (!module_) {
        error_ =
            "Npcap is not installed (wpcap.dll not found). Install Npcap from https://npcap.com/#download "
            "to enable live capture. Offline PCAP investigation works without Npcap.";
        NSX_INFO("Live capture unavailable: {}", error_);
        return;
    }
    std::string missing;
    bool ok = true;
    ok &= bindFn(module_, "pcap_open_live", open_live, missing);
    ok &= bindFn(module_, "pcap_next_ex", next_ex, missing);
    ok &= bindFn(module_, "pcap_close", close, missing);
    ok &= bindFn(module_, "pcap_geterr", geterr, missing);
    ok &= bindFn(module_, "pcap_compile", compile, missing);
    ok &= bindFn(module_, "pcap_setfilter", setfilter, missing);
    ok &= bindFn(module_, "pcap_freecode", freecode, missing);
    ok &= bindFn(module_, "pcap_datalink", datalink, missing);
    ok &= bindFn(module_, "pcap_stats", stats, missing);
    ok &= bindFn(module_, "pcap_findalldevs", findalldevs, missing);
    ok &= bindFn(module_, "pcap_freealldevs", freealldevs, missing);
    bindFn(module_, "pcap_lib_version", lib_version, missing);
    bindFn(module_, "pcap_setdirection", setdirection, missing);
    bindFn(module_, "pcap_setnonblock", setnonblock, missing);
    if (!ok) {
        error_ = "wpcap.dll is present but incomplete. Missing exports: " + missing;
        NSX_ERROR("{}", error_);
        FreeLibrary(module_);
        module_ = nullptr;
        return;
    }
    loaded_ = true;
    // Loading the driver may need administrator rights; this call reports it.
    NSX_INFO("Npcap loaded: {}", libraryVersion());
}

PcapApi& PcapApi::instance() {
    static PcapApi api;
    return api;
}

std::string PcapApi::libraryVersion() const {
    if (!loaded_ || !lib_version) return "unavailable";
    const char* v = lib_version();
    return v ? v : "unknown";
}

}  // namespace nsx
