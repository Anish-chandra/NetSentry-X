#include "proto/AppParsers.h"

#include "proto/Md5.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>
#include <winsock2.h>
#include <ws2tcpip.h>

namespace nsx {
namespace {

inline uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

// RFC 5952 style text form. Kept local so the parser does not need Winsock
// initialization and gives the same result in tests and in the application.
std::string ipv6Text(const uint8_t* a) {
    uint16_t groups[8];
    for (int i = 0; i < 8; ++i) groups[i] = static_cast<uint16_t>((a[i * 2] << 8) | a[i * 2 + 1]);
    int bestStart = -1, bestLen = 1;
    for (int i = 0; i < 8;) {
        if (groups[i] != 0) {
            ++i;
            continue;
        }
        int j = i;
        while (j < 8 && groups[j] == 0) ++j;
        if (j - i > bestLen) {
            bestLen = j - i;
            bestStart = i;
        }
        i = j;
    }
    std::string out;
    char buf[8];
    for (int i = 0; i < 8; ++i) {
        if (i == bestStart) {
            out += "::";
            i += bestLen - 1;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(buf, sizeof(buf), "%x", groups[i]);
        out += buf;
    }
    return out;
}

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool startsWith(const uint8_t* d, size_t n, const char* prefix) {
    size_t plen = std::strlen(prefix);
    return n >= plen && std::memcmp(d, prefix, plen) == 0;
}

bool iequalsPrefix(const uint8_t* d, size_t n, const char* prefix) {
    size_t plen = std::strlen(prefix);
    if (n < plen) return false;
    for (size_t i = 0; i < plen; ++i) {
        if (std::tolower(d[i]) != std::tolower(static_cast<unsigned char>(prefix[i]))) return false;
    }
    return true;
}

// ------------------------------------------------------------------- DNS
bool readDnsName(const uint8_t* d, size_t n, size_t off, std::string& out, size_t& endOff) {
    out.clear();
    endOff = off;
    size_t pos = off;
    bool jumped = false;
    int jumps = 0;
    while (true) {
        if (pos >= n) return false;
        uint8_t len = d[pos];
        if (len == 0) {
            if (!jumped) endOff = pos + 1;
            return !out.empty();
        }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= n) return false;
            if (++jumps > 8) return false;  // loop guard
            size_t ptr = (size_t(len & 0x3F) << 8) | d[pos + 1];
            if (ptr >= n) return false;
            if (!jumped) endOff = pos + 2;
            pos = ptr;
            jumped = true;
            continue;
        }
        if (len > 63) return false;
        if (pos + 1 + len > n) return false;
        if (!out.empty()) out.push_back('.');
        out.append(reinterpret_cast<const char*>(d + pos + 1), len);
        if (out.size() > 255) return false;
        pos += 1 + len;
    }
}

const char* dnsTypeName(uint16_t t) {
    switch (t) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 35: return "NAPTR";
        case 43: return "DS";
        case 46: return "RRSIG";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 255: return "ANY";
        default: return "OTHER";
    }
}

void parseDns(ParsedPacket& p, const uint8_t* d, size_t n, bool tcp) {
    size_t base = 0;
    if (tcp) {
        if (n < 2) return;
        uint16_t mlen = rd16(d);
        if (mlen > n - 2) return;
        base = 2;
        n = size_t(mlen) + 2;
    }
    if (n - base < 12) return;
    const uint8_t* m = d + base;
    size_t mlen = n - base;

    p.app.proto = AppProto::DNS;
    p.app.dns_response = (m[2] & 0x80) != 0;
    p.app.dns_rcode = m[3] & 0x0F;
    uint16_t qd = rd16(m + 4), an = rd16(m + 6);

    size_t off = 12;
    for (uint16_t i = 0; i < qd && i < 4; ++i) {
        std::string name;
        size_t end = 0;
        if (!readDnsName(m, mlen, off, name, end)) break;
        if (off + 4 > mlen) break;
        if (i == 0) {
            p.app.dns_query = name;
            p.app.dns_type = dnsTypeName(rd16(m + end));
        }
        if (end + 4 > mlen) break;
        off = end + 4;
    }
    for (uint16_t i = 0; i < an && i < 32; ++i) {
        std::string name;
        size_t end = 0;
        if (!readDnsName(m, mlen, off, name, end)) break;
        if (end + 10 > mlen) break;
        uint16_t rtype = rd16(m + end);
        uint16_t rdlen = rd16(m + end + 8);
        size_t rdata = end + 10;
        if (rdata + rdlen > mlen) break;
        std::string val;
        if (rtype == 1 && rdlen == 4) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", m[rdata], m[rdata + 1], m[rdata + 2], m[rdata + 3]);
            val = buf;
        } else if (rtype == 28 && rdlen == 16) {
            val = ipv6Text(m + rdata);
        } else if (rtype == 5 || rtype == 2 || rtype == 12) {
            std::string tmp;
            size_t e2 = 0;
            if (readDnsName(m, mlen, rdata, tmp, e2)) val = tmp;
        } else if (rtype == 15 && rdlen >= 3) {
            std::string tmp;
            size_t e2 = 0;
            if (readDnsName(m, mlen, rdata + 2, tmp, e2)) val = tmp;
        }
        if (!val.empty()) {
            if (!p.app.dns_answer.empty()) p.app.dns_answer += ", ";
            p.app.dns_answer += val;
            if (p.app.dns_answer.size() > 200) break;
        }
        off = rdata + rdlen;
    }
    if (p.app.dns_query.empty()) p.app.proto = AppProto::Unknown;
}

// ------------------------------------------------------------------- HTTP
void parseHttp(ParsedPacket& p, const uint8_t* d, size_t n) {
    size_t scan = std::min<size_t>(n, 4096);
    std::string text(reinterpret_cast<const char*>(d), scan);
    size_t lineEnd = text.find("\r\n");
    if (lineEnd == std::string::npos) lineEnd = text.find('\n');
    if (lineEnd == std::string::npos || lineEnd > 1024) return;
    std::string requestLine = text.substr(0, lineEnd);
    if (requestLine.size() < 5) return;

    static const char* methods[] = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"};
    bool isRequest = false;
    for (const char* m : methods) {
        size_t ml = std::strlen(m);
        if (requestLine.compare(0, ml, m) == 0 && requestLine.size() > ml && requestLine[ml] == ' ') {
            p.app.proto = AppProto::HTTP;
            p.app.http_method = m;
            size_t sp2 = requestLine.find(' ', ml + 1);
            p.app.http_uri = requestLine.substr(ml + 1, sp2 == std::string::npos ? std::string::npos : sp2 - ml - 1);
            size_t q = p.app.http_uri.find('?');
            if (q != std::string::npos) p.app.http_uri.resize(q);
            isRequest = true;
            break;
        }
    }
    if (!isRequest) {
        if (iequalsPrefix(d, n, "HTTP/1.") || iequalsPrefix(d, n, "HTTP/2")) {
            p.app.proto = AppProto::HTTP;
            if (requestLine.size() >= 12) {
                p.app.http_status = std::atoi(requestLine.c_str() + 9);
            }
        } else {
            return;
        }
    }

    // Headers
    size_t pos = lineEnd + (text.compare(lineEnd, 2, "\r\n") == 0 ? 2 : 1);
    while (pos < text.size() && pos < 3000) {
        size_t e = text.find("\r\n", pos);
        if (e == std::string::npos) e = text.find('\n', pos);
        if (e == std::string::npos) break;
        std::string line = text.substr(pos, e - pos);
        if (line.empty()) break;
        std::string lower = toLower(line);
        if (lower.rfind("host:", 0) == 0) {
            std::string v = line.substr(5);
            v.erase(0, v.find_first_not_of(" \t") == std::string::npos ? v.size() : v.find_first_not_of(" \t"));
            p.app.http_host = v;
        } else if (lower.rfind("user-agent:", 0) == 0) {
            std::string v = line.substr(11);
            v.erase(0, v.find_first_not_of(" \t") == std::string::npos ? v.size() : v.find_first_not_of(" \t"));
            p.app.http_agent = v.substr(0, 160);
        } else if (lower.rfind("authorization:", 0) == 0 || lower.rfind("proxy-authorization:", 0) == 0) {
            p.app.has_credentials = true;
            p.app.cred_note = "HTTP Authorization header sent in clear text";
        }
        pos = e + (text.compare(e, 2, "\r\n") == 0 ? 2 : 1);
    }

    // Very small POST body heuristic for form credentials (bounded).
    if (scan > 0) {
        std::string body = toLower(std::string(reinterpret_cast<const char*>(d), scan));
        for (const char* key : {"password=", "passwd=", "pwd=", "login="}) {
            if (body.find(key) != std::string::npos) {
                p.app.has_credentials = true;
                if (p.app.cred_note.empty()) p.app.cred_note = std::string("HTTP form field '") + key + "' in clear text";
                break;
            }
        }
    }
    if (p.app.http_uri.empty()) p.app.http_uri = "/";
}

// -------------------------------------------------------------------- TLS
std::string tlsVersionName(uint16_t v) {
    switch (v) {
        case 0x0300: return "SSL 3.0";
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
        default: break;
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%04x", v);
    return buf;
}

struct TlsExtInfo {
    std::string sni;
    std::string alpn;
    std::vector<uint16_t> groups;
    std::vector<uint8_t> formats;
    std::vector<uint16_t> extTypes;
};

bool parseClientHello(const uint8_t* d, size_t n, AppInfo& app, TlsExtInfo& ext) {
    if (n < 43) return false;
    size_t off = 4;  // handshake: type(1) + length(3)
    if (d[0] != 1) return false;
    uint16_t legacyVersion = rd16(d + off);
    app.tls_version = tlsVersionName(legacyVersion);
    off += 2 + 32;  // version + random
    if (off >= n) return false;
    uint8_t sidLen = d[off];
    off += 1 + sidLen;
    if (off + 2 > n) return false;
    uint16_t cipherLen = rd16(d + off);
    off += 2;
    if (off + cipherLen > n || cipherLen % 2) return false;
    std::ostringstream cipherList;
    for (uint16_t i = 0; i < cipherLen; i += 2) {
        if (i) cipherList << "-";
        cipherList << rd16(d + off + i);
    }
    off += cipherLen;
    if (off >= n) return false;
    uint8_t compLen = d[off];
    off += 1 + compLen;
    if (off + 2 > n) return false;
    uint16_t extLen = rd16(d + off);
    off += 2;
    size_t extEnd = std::min(n, off + size_t(extLen));
    uint16_t negotiatedGroupsVersion = 0;
    (void)negotiatedGroupsVersion;

    while (off + 4 <= extEnd) {
        uint16_t type = rd16(d + off);
        uint16_t len = rd16(d + off + 2);
        off += 4;
        if (off + len > extEnd) break;
        ext.extTypes.push_back(type);
        const uint8_t* e = d + off;
        if (type == 0 && len >= 5) {  // server_name
            uint16_t listLen = rd16(e);
            size_t p = 2;
            while (p + 3 <= len && p + 3 <= size_t(listLen) + 2) {
                uint8_t nameType = e[p];
                uint16_t nameLen = rd16(e + p + 1);
                p += 3;
                if (p + nameLen > len) break;
                if (nameType == 0) {
                    ext.sni.assign(reinterpret_cast<const char*>(e + p), nameLen);
                    break;
                }
                p += nameLen;
            }
        } else if (type == 16 && len >= 3) {  // ALPN
            uint16_t listLen = rd16(e);
            size_t p = 2;
            while (p + 1 <= len && p < size_t(listLen) + 2) {
                uint8_t l = e[p];
                p++;
                if (p + l > len) break;
                if (!ext.alpn.empty()) ext.alpn += ",";
                ext.alpn.append(reinterpret_cast<const char*>(e + p), l);
                p += l;
            }
        } else if (type == 10 && len >= 2) {  // supported_groups
            uint16_t gl = rd16(e);
            for (size_t p = 2; p + 2 <= len && p < size_t(gl) + 2; p += 2) ext.groups.push_back(rd16(e + p));
        } else if (type == 11 && len >= 1) {  // ec_point_formats
            const uint8_t fl = e[0];
            // p < len keeps the read inside this extension; e[len] is out of bounds.
            for (size_t p = 1; p <= size_t(fl) && p < len; ++p) ext.formats.push_back(e[p]);
        }
        off += len;
    }

    // JA3: version,ciphers,extensions,curves,point formats
    std::ostringstream ja3;
    ja3 << legacyVersion << ",";
    for (uint16_t i = 0; i < cipherLen; i += 2) {
        if (i) ja3 << "-";
        ja3 << rd16(d + 4 + 2 + 32 + 1 + sidLen + 2 + i);
    }
    ja3 << ",";
    for (size_t i = 0; i < ext.extTypes.size(); ++i) {
        if (i) ja3 << "-";
        ja3 << ext.extTypes[i];
    }
    ja3 << ",";
    for (size_t i = 0; i < ext.groups.size(); ++i) {
        if (i) ja3 << "-";
        ja3 << ext.groups[i];
    }
    ja3 << ",";
    for (size_t i = 0; i < ext.formats.size(); ++i) {
        if (i) ja3 << "-";
        ja3 << int(ext.formats[i]);
    }
    app.ja3_string = ja3.str();
    app.ja3_digest = md5Hex(app.ja3_string);
    return true;
}

void parseTls(ParsedPacket& p, const uint8_t* d, size_t n) {
    size_t off = 0;
    bool sawHandshake = false;
    while (off + 5 <= n && (d[off] == 20 || d[off] == 21 || d[off] == 22 || d[off] == 23)) {
        uint8_t type = d[off];
        uint16_t ver = rd16(d + off + 1);
        uint16_t len = rd16(d + off + 3);
        if (off + 5 + len > n) break;
        if (type == 22 && len >= 4) {
            uint8_t hs = d[off + 5];
            if (hs == 1) {
                TlsExtInfo ext;
                if (parseClientHello(d + off + 5, len, p.app, ext)) {
                    p.app.tls_sni = ext.sni;
                    p.app.tls_alpn = ext.alpn;
                    p.app.proto = AppProto::TLS;
                    sawHandshake = true;
                }
            } else if (hs == 2) {
                if (len >= 6) p.app.tls_version = tlsVersionName(rd16(d + off + 9));
                p.app.proto = AppProto::TLS;
                sawHandshake = true;
            } else if (hs == 11) {
                p.app.proto = AppProto::TLS;
                sawHandshake = true;
            }
        }
        if (!sawHandshake && (type == 20 || type == 21 || type == 23)) {
            p.app.proto = AppProto::TLS;
            if (p.app.tls_version.empty()) p.app.tls_version = tlsVersionName(ver);
            sawHandshake = true;
        }
        off += 5 + len;
    }
    if (p.app.proto == AppProto::TLS && p.app.tls_version.empty()) p.app.tls_version = "unknown";
}

// -------------------------------------------------------------------- DHCP
void parseDhcp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 240) return;
    if (!(d[236] == 0x63 && d[237] == 0x82 && d[238] == 0x53 && d[239] == 0x63)) return;
    p.app.proto = AppProto::DHCP;
    // yiaddr (offset 16) is the address the server offers or confirms.
    char ipbuf[32];
    if (d[16] || d[17] || d[18] || d[19]) {
        std::snprintf(ipbuf, sizeof(ipbuf), "%u.%u.%u.%u", d[16], d[17], d[18], d[19]);
        p.app.dhcp_yiaddr = ipbuf;
    }
    // chaddr (offset 28) identifies the client even in server-to-client frames.
    if (d[2] == 6) {
        bool any = false;
        for (int i = 0; i < 6; ++i) any = any || d[28 + i] != 0;
        if (any) {
            std::snprintf(ipbuf, sizeof(ipbuf), "%02x:%02x:%02x:%02x:%02x:%02x", d[28], d[29], d[30],
                          d[31], d[32], d[33]);
            p.app.dhcp_client_mac = ipbuf;
        }
    }
    size_t off = 240;
    while (off < n) {
        uint8_t code = d[off];
        if (code == 255) break;
        if (code == 0) {
            ++off;
            continue;
        }
        if (off + 1 >= n) break;
        uint8_t len = d[off + 1];
        if (off + 2 + len > n) break;
        const uint8_t* v = d + off + 2;
        if (code == 53 && len >= 1) {
            switch (v[0]) {
                case 1: p.app.dhcp_type = "DISCOVER"; break;
                case 2: p.app.dhcp_type = "OFFER"; break;
                case 3: p.app.dhcp_type = "REQUEST"; break;
                case 4: p.app.dhcp_type = "DECLINE"; break;
                case 5: p.app.dhcp_type = "ACK"; break;
                case 6: p.app.dhcp_type = "NAK"; break;
                case 7: p.app.dhcp_type = "RELEASE"; break;
                case 8: p.app.dhcp_type = "INFORM"; break;
                default: p.app.dhcp_type = "TYPE" + std::to_string(v[0]); break;
            }
        } else if (code == 12) {
            p.app.dhcp_hostname.assign(reinterpret_cast<const char*>(v), len);
        } else if (code == 60) {
            p.app.dhcp_vendor.assign(reinterpret_cast<const char*>(v), len);
        } else if (code == 55) {
            for (uint8_t i = 0; i < len && i < 8; ++i) {
                if (i) p.app.dhcp_requested += ",";
                p.app.dhcp_requested += std::to_string(v[i]);
            }
        }
        off += 2 + len;
    }
}

// --------------------------------------------------------------- others
void parseSsh(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (!startsWith(d, n, "SSH-") && !startsWith(d, n, "SSH2")) return;
    size_t len = 0;
    while (len < n && len < 128 && d[len] != '\r' && d[len] != '\n') ++len;
    p.app.proto = AppProto::SSH;
    p.app.ssh_banner.assign(reinterpret_cast<const char*>(d), len);
}

void parseNtp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 48) return;
    uint8_t mode = d[0] & 0x07;
    if (mode == 0 || mode > 5) return;
    p.app.proto = AppProto::NTP;
    p.app.note = "NTP mode " + std::to_string(mode);
}

void parseQuicIfMatch(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 7) return;
    if ((d[0] & 0x80) == 0) return;  // long header form
    uint32_t version = rd32(d + 1);
    if (version == 0) return;
    p.app.proto = AppProto::QUIC;
    p.app.note = "QUIC (payload encrypted)";
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", version);
    p.app.tls_version = std::string("QUIC v") + buf;
}

void parseSmtpOrFtp(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (n < 4) return;
    if (startsWith(d, n, "220 ") || startsWith(d, n, "EHLO") || startsWith(d, n, "MAIL FROM") ||
        startsWith(d, n, "RCPT TO")) {
        p.app.proto = AppProto::SMTP;
        size_t len = 0;
        while (len < n && len < 96 && d[len] != '\r' && d[len] != '\n') ++len;
        p.app.note.assign(reinterpret_cast<const char*>(d), len);
    } else if (startsWith(d, n, "USER ") || startsWith(d, n, "RETR ") || startsWith(d, n, "PASS ")) {
        p.app.proto = AppProto::FTP;
        if (startsWith(d, n, "PASS ")) {
            p.app.has_credentials = true;
            p.app.cred_note = "FTP password sent in clear text";
        }
    }
}

}  // namespace

void parseApplication(ParsedPacket& p, const uint8_t* d, size_t n) {
    if (!d || n == 0) return;
    const uint16_t sp = p.src_port, dp = p.dst_port;
    const bool udp = p.ip_proto == 17;
    const bool tcp = p.ip_proto == 6;

    if (udp) {
        if (sp == 53 || dp == 53) {
            parseDns(p, d, n, false);
        } else if (sp == 5353 || dp == 5353) {
            parseDns(p, d, n, false);
            if (p.app.proto == AppProto::DNS) p.app.proto = AppProto::MDNS;
        } else if (sp == 67 || dp == 67 || sp == 68 || dp == 68) {
            parseDhcp(p, d, n);
        } else if (sp == 123 || dp == 123) {
            parseNtp(p, d, n);
        } else if (sp == 443 || dp == 443 || sp == 80 || dp == 80) {
            parseQuicIfMatch(p, d, n);
        }
        return;
    }
    if (!tcp) return;

    if (sp == 443 || dp == 443 || sp == 8443 || dp == 8443) parseTls(p, d, n);
    if (p.app.proto == AppProto::Unknown && (sp == 80 || dp == 80 || sp == 8080 || dp == 8080 || sp == 8000 ||
                                             dp == 8000 || sp == 8888 || dp == 8888)) {
        parseHttp(p, d, n);
    }
    if (p.app.proto == AppProto::Unknown && (sp == 53 || dp == 53)) parseDns(p, d, n, true);
    if (p.app.proto == AppProto::Unknown && (sp == 22 || dp == 22)) parseSsh(p, d, n);
    if (p.app.proto == AppProto::Unknown && (sp == 25 || dp == 25 || sp == 587 || dp == 587 || sp == 465 || dp == 465))
        parseSmtpOrFtp(p, d, n);
    if (p.app.proto == AppProto::Unknown && (sp == 21 || dp == 21)) parseSmtpOrFtp(p, d, n);
    if (p.app.proto == AppProto::Unknown && (sp == 445 || dp == 445 || sp == 139 || dp == 139)) {
        if (n >= 4 && (d[0] == 0xFE || d[0] == 0xFF || d[0] == 0x00) && d[1] == 'S' && d[2] == 'M' && d[3] == 'B')
            p.app.proto = AppProto::SMB;
    }
    if (p.app.proto == AppProto::Unknown && (sp == 161 || dp == 161)) p.app.proto = AppProto::SNMP;
    if (p.app.proto == AppProto::Unknown && (sp == 137 || dp == 137 || sp == 138 || dp == 138))
        p.app.proto = AppProto::NetBIOS;

    // Content-based detection for traffic on unexpected ports.
    if (p.app.proto == AppProto::Unknown && n >= 3) {
        if (d[0] == 0x16 && d[1] == 0x03 && d[2] <= 0x04) {
            parseTls(p, d, n);
        } else if (startsWith(d, n, "SSH-")) {
            parseSsh(p, d, n);
        } else if (n >= 7 && (iequalsPrefix(d, n, "GET /") || iequalsPrefix(d, n, "POST /") ||
                              iequalsPrefix(d, n, "HEAD /") || iequalsPrefix(d, n, "HTTP/1."))) {
            parseHttp(p, d, n);
        }
    }
}

}  // namespace nsx
