#include "analytics/Report.h"

#include "core/Log.h"

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace nsx {
namespace {

std::string esc(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::string csvQuote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

std::string stampForFile(const TimePoint& tp) {
    std::string s = formatTimeLocal(tp);
    for (char& c : s) {
        if (c == ':' || c == ' ' || c == '.') c = '-';
    }
    return s;
}

const char* sevColor(Severity s) {
    switch (s) {
        case Severity::Critical: return "#ff4d4f";
        case Severity::High: return "#ff9f40";
        case Severity::Medium: return "#ffd666";
        case Severity::Low: return "#7ec8e3";
        default: return "#8c8c8c";
    }
}

void tableRows(std::ostringstream& os, const std::vector<std::pair<std::string, uint64_t>>& rows,
               const char* col1, const char* col2) {
    os << "<table><thead><tr><th>" << col1 << "</th><th>" << col2 << "</th></tr></thead><tbody>";
    for (const auto& [name, value] : rows) {
        os << "<tr><td>" << esc(name) << "</td><td>" << formatCount(value) << "</td></tr>";
    }
    if (rows.empty()) os << "<tr><td colspan=\"2\">No data</td></tr>";
    os << "</tbody></table>";
}

}  // namespace

std::string reportHtml(const ReportSnapshot& s) {
    std::ostringstream os;
    os << "<!doctype html><html><head><meta charset=\"utf-8\"><title>NetSentry X Security Report</title>";
    os << "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#12151c;color:#dfe4ee;margin:32px;}"
          "h1{font-size:26px;margin-bottom:4px;}h2{font-size:18px;margin-top:32px;border-bottom:1px solid #2a3040;"
          "padding-bottom:6px;}table{border-collapse:collapse;width:100%;margin-top:8px;font-size:13px;}"
          "th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #232a38;}th{color:#8fa3c0;"
          "font-weight:600;}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-top:18px;}"
          ".card{background:#1a1f2b;border:1px solid #2a3040;border-radius:8px;padding:12px 18px;min-width:140px;}"
          ".card .v{font-size:22px;font-weight:600;}.card .l{color:#8fa3c0;font-size:12px;}"
          ".muted{color:#8fa3c0;font-size:12px;}code{background:#1a1f2b;padding:2px 4px;border-radius:3px;}"
          "</style></head><body>";
    os << "<h1>NetSentry X Security Report</h1>";
    os << "<div class=\"muted\">Generated " << esc(formatTimeLocal(s.generated)) << " &middot; mode: " << esc(s.mode)
       << " &middot; source: " << esc(s.sourceLabel) << " &middot; NetSentry X " << NSX_VERSION << "</div>";

    os << "<div class=\"cards\">";
    auto card = [&](const std::string& label, const std::string& value) {
        os << "<div class=\"card\"><div class=\"v\">" << esc(value) << "</div><div class=\"l\">" << esc(label)
           << "</div></div>";
    };
    card("Packets analysed", formatCount(s.packets));
    card("Traffic volume", formatBytes(s.bytes));
    card("Devices", std::to_string(s.deviceCount));
    card("Connections", std::to_string(s.flowCount));
    card("Alerts", std::to_string(s.alertCount));
    os << "</div>";

    os << "<h2>Protocol distribution</h2><table><thead><tr><th>Application protocol</th><th>Packets</th></tr></thead><tbody>";
    for (const auto& [name, count] : s.appProtocols)
        os << "<tr><td>" << esc(name) << "</td><td>" << formatCount(count) << "</td></tr>";
    if (s.appProtocols.empty()) os << "<tr><td colspan=\"2\">No data</td></tr>";
    os << "</tbody></table>";

    os << "<h2>Top talkers</h2><div style=\"display:flex;gap:32px;flex-wrap:wrap\"><div style=\"flex:1;min-width:300px\">";
    os << "<div class=\"muted\">Sources</div>";
    tableRows(os, s.topSources, "Source", "Packets");
    os << "</div><div style=\"flex:1;min-width:300px\"><div class=\"muted\">Destinations</div>";
    tableRows(os, s.topDestinations, "Destination", "Packets");
    os << "</div></div>";

    os << "<h2>Alerts</h2><table><thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Title</th><th>Source</th>"
          "<th>Destination</th><th>Evidence</th></tr></thead><tbody>";
    for (const auto& a : s.alerts) {
        os << "<tr><td>" << esc(formatTimeLocal(a.ts)) << "</td><td style=\"color:" << sevColor(a.severity) << "\">"
           << severityName(a.severity) << "</td><td><code>" << esc(a.ruleId) << "</code></td><td>" << esc(a.title)
           << "</td><td>" << esc(a.srcIp) << "</td><td>" << esc(a.dstIp) << "</td><td>" << esc(a.evidence)
           << "</td></tr>";
    }
    if (s.alerts.empty()) os << "<tr><td colspan=\"7\">No alerts in this session</td></tr>";
    os << "</tbody></table>";

    os << "<h2>Behaviour anomalies</h2><table><thead><tr><th>Time</th><th>Host</th><th>Category</th><th>Observation</th>"
          "<th>Score</th></tr></thead><tbody>";
    for (const auto& b : s.anomalies) {
        os << "<tr><td>" << esc(formatTimeLocal(b.ts)) << "</td><td>" << esc(b.host) << "</td><td>" << esc(b.kind)
           << "</td><td>" << esc(b.detail) << "</td><td>" << b.score << "</td></tr>";
    }
    if (s.anomalies.empty()) os << "<tr><td colspan=\"5\">No anomalies</td></tr>";
    os << "</tbody></table>";

    os << "<h2>Devices</h2><table><thead><tr><th>MAC</th><th>IP addresses</th><th>Hostname</th><th>Vendor</th>"
          "<th>OS guess</th><th>Packets</th></tr></thead><tbody>";
    for (const auto& d : s.devices) {
        std::string ips;
        for (const auto& ip : d.ipAddresses) {
            if (!ips.empty()) ips += ", ";
            ips += ip;
        }
        os << "<tr><td>" << esc(d.mac.str()) << "</td><td>" << esc(ips) << "</td><td>" << esc(d.hostname)
           << "</td><td>" << esc(d.vendor) << "</td><td>" << esc(d.osGuess) << "</td><td>" << formatCount(d.packets)
           << "</td></tr>";
    }
    if (s.devices.empty()) os << "<tr><td colspan=\"6\">No devices</td></tr>";
    os << "</tbody></table>";

    os << "<h2>Connections</h2><table><thead><tr><th>Client</th><th>Server</th><th>Service</th><th>Encryption</th>"
          "<th>Packets</th><th>Bytes</th><th>State</th></tr></thead><tbody>";
    for (const auto& f : s.topFlows) {
        os << "<tr><td>" << esc(f.clientIp.str() + ":" + std::to_string(f.clientPort)) << "</td><td>"
           << esc(f.serverIp.str() + ":" + std::to_string(f.serverPort)) << "</td><td>" << esc(f.serviceLabel())
           << "</td><td>" << esc(f.sni.empty() ? (f.app == "TLS" ? "yes" : "-") : ("SNI " + f.sni)) << "</td><td>"
           << formatCount(f.packets) << "</td><td>" << formatBytes(f.bytesTotal()) << "</td><td>"
           << esc(f.stateLabel()) << "</td></tr>";
    }
    if (s.topFlows.empty()) os << "<tr><td colspan=\"7\">No connections</td></tr>";
    os << "</tbody></table>";

    os << "<p class=\"muted\" style=\"margin-top:28px\">NetSentry X analyses only metadata and protocol headers of "
          "traffic captured on interfaces you selected. Encrypted payloads are never decrypted.</p>";
    os << "</body></html>";
    return os.str();
}

std::string reportJson(const ReportSnapshot& s) {
    nlohmann::json j;
    j["tool"] = "NetSentry X";
    j["version"] = NSX_VERSION;
    j["generated"] = formatTimeLocal(s.generated);
    j["mode"] = s.mode;
    j["source"] = s.sourceLabel;
    j["totals"] = {{"packets", s.packets}, {"bytes", s.bytes}, {"devices", s.deviceCount},
                   {"connections", s.flowCount}, {"alerts", s.alertCount}};
    j["protocols"] = s.appProtocols;
    j["l4Protocols"] = s.l4Protocols;
    for (const auto& [name, count] : s.topSources) j["topSources"].push_back({{"name", name}, {"packets", count}});
    for (const auto& [name, count] : s.topDestinations)
        j["topDestinations"].push_back({{"name", name}, {"packets", count}});
    for (const auto& a : s.alerts) {
        j["alerts"].push_back({{"time", formatTimeLocal(a.ts)},
                               {"severity", severityName(a.severity)},
                               {"rule", a.ruleId},
                               {"title", a.title},
                               {"detail", a.detail},
                               {"source", a.srcIp},
                               {"destination", a.dstIp},
                               {"evidence", a.evidence}});
    }
    for (const auto& d : s.devices) {
        std::vector<std::string> ips(d.ipAddresses.begin(), d.ipAddresses.end());
        j["devices"].push_back({{"mac", d.mac.str()}, {"ips", ips}, {"hostname", d.hostname},
                                {"vendor", d.vendor}, {"os", d.osGuess}, {"packets", d.packets}, {"bytes", d.bytes}});
    }
    for (const auto& f : s.topFlows) {
        j["connections"].push_back({{"client", f.clientIp.str()}, {"clientPort", f.clientPort},
                                    {"server", f.serverIp.str()}, {"serverPort", f.serverPort},
                                    {"service", f.serviceLabel()}, {"sni", f.sni}, {"state", f.stateLabel()},
                                    {"packets", f.packets}, {"bytes", f.bytesTotal()}});
    }
    for (const auto& b : s.anomalies) {
        j["anomalies"].push_back({{"time", formatTimeLocal(b.ts)}, {"host", b.host}, {"kind", b.kind},
                                  {"detail", b.detail}, {"score", b.score}});
    }
    return j.dump(2);
}

std::string reportCsv(const ReportSnapshot& s) {
    std::ostringstream os;
    os << "type,time,severity,rule,title,source,destination,evidence\n";
    for (const auto& a : s.alerts) {
        os << "alert," << csvQuote(formatTimeLocal(a.ts)) << "," << csvQuote(severityName(a.severity)) << ","
           << csvQuote(a.ruleId) << "," << csvQuote(a.title) << "," << csvQuote(a.srcIp) << ","
           << csvQuote(a.dstIp) << "," << csvQuote(a.evidence) << "\n";
    }
    for (const auto& b : s.anomalies) {
        os << "anomaly," << csvQuote(formatTimeLocal(b.ts)) << "," << csvQuote(b.kind) << ","
           << csvQuote(b.host) << ",\"" << b.score << "\"," << csvQuote(b.detail) << ",,\n";
    }
    return os.str();
}

bool writeReports(const std::string& dir, const ReportSnapshot& s, std::vector<std::string>& files,
                  std::string& error) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        error = "Cannot create report folder: " + ec.message();
        return false;
    }
    std::string base = (std::filesystem::path(dir) / (stampForFile(s.generated) + "-report")).string();
    // Never overwrite an earlier report. A second report in the same second gets
    // a numeric suffix, so both sets of evidence stay on disk.
    auto baseExists = [](const std::string& b) {
        std::error_code e;
        return std::filesystem::exists(b + ".html", e) || std::filesystem::exists(b + ".json", e) ||
               std::filesystem::exists(b + ".csv", e);
    };
    if (baseExists(base)) {
        bool found = false;
        for (int i = 2; i < 1000; ++i) {
            const std::string candidate = base + "-" + std::to_string(i);
            if (!baseExists(candidate)) {
                base = candidate;
                found = true;
                break;
            }
        }
        if (!found) {
            error = "Too many reports with the same timestamp in " + dir;
            return false;
        }
    }
    std::ofstream html(base + ".html");
    std::ofstream json(base + ".json");
    std::ofstream csv(base + ".csv");
    if (!html || !json || !csv) {
        error = "Cannot write report files in " + dir;
        return false;
    }
    html << reportHtml(s);
    json << reportJson(s);
    csv << reportCsv(s);
    html.close();
    json.close();
    csv.close();
    files = {base + ".html", base + ".json", base + ".csv"};
    for (const auto& f : files) {
        std::error_code sizeEc;
        const auto size = std::filesystem::file_size(f, sizeEc);
        if (sizeEc || size == 0) {
            error = "Report file is missing or empty: " + f;
            return false;
        }
    }
    NSX_INFO("Report written: {}.html/.json/.csv", base);
    return true;
}

}  // namespace nsx
