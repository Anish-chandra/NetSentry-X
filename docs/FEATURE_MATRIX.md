# Feature coverage matrix

NetSentry X 1.5.0. This matrix is based on the code, the automated tests, the
fixture set and the GUI page and interaction runs recorded in `qa/QA_REPORT.md`.

Verification layers used below: 172 GoogleTest cases, 20 replayed fixtures, 12 page
screenshots in two themes, 4 scripted interaction scenarios, AddressSanitizer and
MSVC `/analyze`. Code coverage is BLOCKED: no coverage tool is installed.

The 1.5.0 interface work is described in `docs/RELEASE_NOTES_v1.5.0.md` and
`docs/FINAL_REPORT_v1.5.0.md`.

The v1.4.0 source audit is in `docs/ARCHITECTURE_AUDIT.md`; the fixed defects are in
`docs/BUG_TRACKER.md`.

Status values:

- **PASS** - implemented and checked by an automated test or by the GUI run.
- **PARTIAL** - implemented, but only part of the behaviour is checked.
- **NOT TESTED** - implemented or present, but no automated or visual check exists.
- **BLOCKED** - cannot be checked in this environment.

## Summary

| Area | Implemented | Automated check | Visual check | Main limit |
| --- | --- | --- | --- | --- |
| Design system (shell, panels, pills, glyphs) | Yes | Yes | Yes, 2 themes | Glyphs are drawn shapes, not an icon font |
| Light theme | Yes | Yes | Yes | The app starts in the dark theme |
| Dark theme | Yes | Yes | Yes | - |
| Theme persistence | Yes | Yes | Yes | - |
| Dashboard | Yes | Yes | Yes | No time-range selector |
| Live capture | Yes | No | Missing-driver state only | Npcap not installed |
| DPI and parsers | Yes | Yes | Via pages | App protocols, fragments and link types are tested |
| Device explorer | Yes | Yes | Yes | Vendor is a local OUI style hint |
| Topology | Yes | Indirect | Yes | Large-network layout not tested |
| Threat detection | Yes | Yes, per rule | Yes | Heuristic rules are indicators |
| Behaviour intelligence | Yes | Yes | Yes | No measured false-positive rate |
| Fingerprinting | Yes | Partly | Via pages | No cross-version consistency test |
| Connection tracker | Yes | Yes | Yes | Very large flow tables not measured |
| DNS intelligence | Yes | Yes | Via pages | AAAA and CNAME answers are tested |
| Forensics | Yes | Yes | Yes | Native file dialog not automated |
| PCAP analyzer | Yes | Yes | Yes | NULL, SLL and raw link types are tested |
| Rule manager | Config based | Yes | Yes | No user-defined rule editor |
| Alert center | Yes | Yes | Yes | Remote AI is not tested; buttons are scripted clicks |
| Analytics and reports | Yes | Yes | Yes | Disk-full writes are not tested |
| Settings, logs and AI | Yes | Yes | Yes | Remote AI, log rotation not tested |

## Module 1 - Dashboard

| Feature | Status | Check |
| --- | --- | --- |
| Packet count | PASS | `AnalysisHub.ConsumeUpdatesAllStores`, dashboard screenshot |
| Total bytes | PASS | Same test, dashboard screenshot |
| Active devices | PASS | Device count in dashboard and device page |
| Connections | PASS | 47 flows in dashboard and connection page |
| Alerts by severity | PASS | Alert severity counts in dashboard |
| Protocol distribution | PASS | Protocol mix in dashboard and analytics |
| Traffic chart | PASS | Dashboard screenshot, rate history |
| Top talkers | PASS | Analytics page, report JSON |
| Recent events | PASS | Recent alerts list |
| Time-range filter | NOT TESTED | No UI control found on the dashboard |
| Empty state | PARTIAL | Empty fixture analysed; empty page not captured |
| Database totals | PASS | Analytics page, `Database` tests |

## Module 2 - Live network monitor

| Feature | Status | Check |
| --- | --- | --- |
| Adapter discovery | PASS | Capture screenshot shows 6 real adapters |
| Adapter addresses | PASS | Capture screenshot |
| Capture start/stop | BLOCKED | Npcap is not installed |
| Pause and resume | NOT TESTED | Depends on live capture |
| Received and dropped counters | BLOCKED | Depends on live capture |
| BPF filter | PARTIAL | Stored and validated; not applied without Npcap |
| Promiscuous setting | PARTIAL | Stored and passed to the API; not exercised |
| Missing Npcap handling | PASS | Capture screenshot, startup log, Start button path |
| Safe shutdown | PASS | 12 GUI runs exit with code 0 |

## Module 3 - DPI engine

| Feature | Status | Check |
| --- | --- | --- |
| Ethernet | PASS | Parser tests |
| VLAN | PASS | `Parsers.VlanTaggedFrame` |
| ARP | PASS | `Parsers.ArpRequestAndGratuitous` |
| IPv4 | PASS | Parser tests and checksum test |
| IPv6 | PASS | `Parsers.Ipv6UdpDns`, `Parsers.Ipv6TcpFlagsAndPorts` |
| IPv6 extension headers | PASS | Hop-by-hop, routing, destination and fragment chains |
| TCP | PASS | Flags, ports, options, data offset tests |
| UDP | PASS | Length boundary test |
| ICMP | PASS | `Parsers.IcmpEchoFields`, ICMP flood test |
| DNS | PASS | Query, answer, compression loop |
| DHCP | PASS | Discover and ACK tests |
| HTTP | PASS | Request, Basic auth, form password |
| TLS ClientHello | PASS | SNI, version and JA3 tests |
| SNI extraction | PASS | TLS test and fixture |
| JA3 | PASS | Digest length and version string test |
| SSH | PASS | Valid banner, non-standard port, truncated and wrong input |
| QUIC | PASS | Long header, short header, zero version, truncated |
| NTP | PASS | Mode 3, reserved mode and short packet |
| SMB | PASS | SMB1/2 signature on 445 and 139, wrong bytes |
| FTP | PASS | USER, RETR, PASS with credential flag, unrelated and truncated |
| SMTP | PASS | 220, EHLO, MAIL FROM, unrelated reply |
| TCP options | PASS | MSS and window scale test |
| Fragments | PASS | IPv4 first and later, IPv6 fragment header, truncated header |
| Malformed input | PASS | Truncated, bad length and 200 random records |
| Bounds safety | PASS | All length checks; no crash in fuzz tests |

Encrypted payloads are never decrypted. Only metadata is read.

## Module 4 - Device explorer

| Feature | Status | Check |
| --- | --- | --- |
| MAC identification | PASS | Device table tests and screenshot |
| IP learning | PASS | Device table tests |
| DHCP client identification | PASS | `DeviceTable.DhcpAckBindsClientAddress` |
| DHCP hostname | PASS | Device table and fixture |
| DNS hostname | PASS | `AnalysisHub.DhcpAndDnsIdentifyDevices` |
| Vendor hint | PASS | Device table test |
| Device history | PASS | Stored sessions page |
| OS fingerprint hint | PASS | `Fingerprint.OsGuess` |
| Multiple IP addresses | PASS | Device screenshot shows two plus a count |
| Last seen | PASS | Device screenshot |
| Persistence | PASS | Database tests, stored sessions |
| Unknown device | PASS | Learned from first packet |
| Duplicate prevention | PASS | `Database.DeviceUpsertKeepsOneRow` |

The vendor value is a local hint, not a vendor database lookup. The OS guess is a
hint from TCP parameters, not a definitive identity.

## Module 5 - Network topology

| Feature | Status | Check |
| --- | --- | --- |
| Device discovery | PASS | Topology screenshot, 3 nodes |
| Relationships | PASS | Lines derived from flows |
| Local node | PASS | Topology screenshot |
| Unknown devices | PASS | Shown as address labels |
| Device count consistency | PASS | 3 devices in sidebar and 3 nodes |
| Updates during capture | NOT TESTED | Depends on live capture |
| Empty network | NOT TESTED | No empty topology capture |
| Large network | NOT TESTED | No large topology capture |
| Missing device data | PARTIAL | Labels fall back to MAC or address |

## Module 6 - Threat detection

| Rule | Positive | Negative | Boundary | Malformed | Cooldown | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Port scan | PASS | PASS | PASS | N/A | PASS | PASS |
| SYN flood | PASS | PARTIAL | NOT TESTED | N/A | PASS | PASS |
| ICMP flood | PASS | PASS | PASS | N/A | PASS | PASS |
| ARP spoof / MAC change | PASS | PASS | N/A | N/A | PASS | PASS |
| DNS tunnelling | PASS | PASS | NOT TESTED | PASS | PASS | PASS |
| DGA domain | PASS | PASS | N/A | N/A | PASS | PASS |
| Cleartext credentials | PASS | PASS | N/A | N/A | PASS | PASS |
| Weak TLS | PASS | PASS | N/A | N/A | PASS | PASS |
| DHCP starvation | PASS | PASS | PASS | N/A | PASS | PASS |
| Risky port | PASS | PASS | N/A | N/A | PASS | PASS |
| Blocklist | PASS | PASS | PASS | N/A | PASS | PASS |
| Malformed packet | PASS | PASS | N/A | PASS | PASS | PASS |

Alert acknowledgement, severity filter, persistence and the local explanation are
covered. Remote AI explanation is not tested. No rule blocks traffic.

## Module 7 - Behaviour intelligence

| Feature | Status | Check |
| --- | --- | --- |
| Per-host baseline | PASS | Behaviour tests and screenshot |
| Welford mean and variance | PASS | Anomaly score tests |
| Z-score anomaly | PASS | Configurable threshold test |
| Minimum volume | PASS | Threshold test |
| Warm-up samples | PASS | Threshold test |
| First contact | PASS | New destination test |
| New destination | PASS | `BehaviorEngine.NewDestinationRecorded` |
| Beaconing | PASS | Fixed interval test |
| Beacon interval and jitter | PASS | Detail text test |
| Cooldown | PASS | `CooldownSuppressesRepeatAlerts` |
| Previous session summary | PASS | `SessionHistoryIsKeptAcrossReset` |
| Network mean comparison | PASS | Behaviour screenshot shows ratio |
| Evidence in alert | PASS | Test checks baseline and threshold text |
| Settings persistence | PASS | Config round trip and screenshot |

No false-positive or false-negative rate is claimed. The fixtures are
deterministic and the rules are heuristics.

## Module 8 - Protocol fingerprinting

| Feature | Status | Check |
| --- | --- | --- |
| TCP fingerprint fields | PASS | MSS, window, TTL and window scale |
| TCP options | PASS | Parser test |
| TLS ClientHello metadata | PASS | SNI and version tests |
| JA3 generation | PASS | Digest test |
| SNI | PASS | TLS tests |
| Protocol identification | PASS | Parser suite |
| Fingerprint consistency | NOT TESTED | No repeatability test |
| Unknown fingerprint | PASS | `guessOs` returns Unknown |

## Module 9 - Connection tracker

| Feature | Status | Check |
| --- | --- | --- |
| Bidirectional matching | PASS | Accounting test, IPv6 fixture |
| SYN orientation | PASS | Handshake test |
| Well-known port fallback | PASS | Mid-stream test |
| Address-order fallback | PASS | Implicit in key tests |
| TCP states | PASS | FIN and RST test |
| UDP tracking | PASS | DNS flow test |
| Single-packet flows | PASS | Session-end test and fixture |
| Short-lived flows | PASS | Fixture set |
| Packet and byte counters | PASS | Accounting test |
| Directional counters | PASS | Packets client/server test |
| Flow expiration | PASS | Idle reap test |
| Per-protocol timeouts | PASS | `ProtocolSpecificTimeouts` |
| Packet clock | PASS | File analysis uses packet timestamps |
| Finished-flow visibility | PASS | Connections screenshot, 47 flows |
| Database persistence | PASS | `FinishedFlowsArePersistedIncludingSinglePacket` |
| Exactly-once persistence | PASS | 47 rows for 47 flows |

## Module 10 - DNS intelligence

| Feature | Status | Check |
| --- | --- | --- |
| Query parsing | PASS | DNS question test |
| Answer parsing | PASS | DNS answer test |
| A record | PASS | Answer address test |
| AAAA record | PASS | RFC 5952 text, zero-run and full forms |
| CNAME record | PASS | Canonical name in the answer |
| Query and response association | PASS | Device naming test |
| Hostname learning | PASS | Device and fixture tests |
| Compression pointers | PASS | Answer test uses a pointer |
| Compression loops | PASS | `DnsCompressionLoopIsRejected` |
| Invalid lengths | PASS | Parser boundary tests |
| Tunnelling heuristic | PASS | Rule test and fixture |
| Unrelated answer protection | PARTIAL | Only the asking client is named; no cross-client test |

## Module 11 - Network forensics

| Feature | Status | Check |
| --- | --- | --- |
| PCAP loading | PASS | Reader tests and fixtures |
| PCAPNG loading | PASS | Three-packet pcapng fixture |
| File validation | PASS | Bad magic, short file, bad block length |
| Size boundaries | PASS | Oversized capture length test |
| Malformed files | PASS | Fuzz and truncation tests |
| Packet timestamps | PASS | Round-trip test |
| Packet ordering | PASS | Reader preserves order |
| Packet filtering | PASS | Filter tests and GUI |
| Session reconstruction | PASS | Flows and stored sessions |
| Evidence preservation | PASS | Export round trip, no in-place edit |
| Stored session history | PASS | Forensics screenshot |
| Repeated file loading | PASS | `RepeatedFileAnalysisDoesNotAccumulatePackets` |

## Module 12 - PCAP analyzer

| Feature | Status | Check |
| --- | --- | --- |
| Classic PCAP | PASS | Fixtures and reader tests |
| PCAPNG | PASS | Fixture |
| Ethernet link type | PASS | All fixtures |
| Other link types | PASS | NULL and SLL fixtures, raw IP test, unknown type error |
| Truncated files | PASS | Truncated header and record tests |
| Invalid headers | PASS | Bad magic and bad version tests |
| Invalid record lengths | PASS | Oversized length test |
| Large capture | PASS | 5000-packet fixture and benchmark |
| Empty capture | PASS | Empty fixture |
| Packet inspection | PASS | Packets screenshot |
| Hex dump | PASS | Packets page has a Bytes tab |
| Protocol filters | PASS | Filter tests |
| IP and port filters | PARTIAL | IP filter tested; port filter not separately tested |
| Time filters | NOT TESTED | No time-range control |
| Filtered export | PASS | Export test and verification tool |

## Module 13 - Rule manager

NetSentry X does not have user-authored rules. It has a fixed rule set with
per-rule switches and thresholds.

| Feature | Status | Check |
| --- | --- | --- |
| Rule loading | PASS | Rule engine construction |
| Rule validation | PASS | Config clamping |
| Enable and disable | PASS | `DisabledRulesStayQuiet` |
| Rule configuration | PASS | Threshold tests |
| Invalid rule configuration | PASS | Clamped config test |
| Rule persistence | PASS | Config round trip |
| Reload | PARTIAL | Settings apply to the next session |
| Duplicate rules | N/A | Fixed rule set |
| Default rules | PASS | Default settings |
| Recovery | PASS | Corrupt config falls back to defaults |

## Module 14 - Alert center

| Feature | Status | Check |
| --- | --- | --- |
| Alert generation | PASS | Rule and integration tests |
| Severity filter | PASS | Scripted click on High and above; 11 alerts become 6 |
| Category filter | NOT TESTED | No category control found |
| Alert details | PASS | Alerts page and report |
| Acknowledge | PASS | Scripted button click; 1 acknowledged, hub test |
| Local explanation | PASS | Scripted Explain click; 471 characters, local source |
| AI explanation | BLOCKED | Needs a key and network access |
| Cooldown | PASS | Rule and behaviour tests |
| Duplicate suppression | PASS | Port scan cooldown test |
| Persistence | PASS | Database tests |
| Historical alerts | PASS | Stored session counts |
| Empty state | NOT TESTED | No empty alert capture |

## Module 15 - Analytics and reporting

| Feature | Status | Check |
| --- | --- | --- |
| Packet statistics | PASS | Analytics screenshot |
| Protocol distribution | PASS | Analytics and report JSON |
| Top talkers | PASS | Analytics screenshot |
| Device statistics | PASS | Report HTML and JSON |
| Connection statistics | PASS | Report HTML and JSON |
| Alert statistics | PASS | Report HTML and JSON |
| Time-based analysis | PARTIAL | Report timestamps only |
| Database totals | PASS | Analytics screenshot |
| HTML export | PASS | Verification tool |
| JSON export | PASS | Parsed and checked in tests |
| CSV export | PASS | Header and quoting tests |
| Exported data matches records | PASS | Verification tool counts |
| Empty exports | PASS | Empty report still has a header |
| Invalid paths | PASS | Unwritable folder test |
| Unwritable folders | PASS | Report and export failure tests |
| Existing files | PASS | Same-second reports get a numeric suffix |
| Interrupted writes | NOT TESTED | Disk-full path not tested |
| File integrity | PASS | Size check after write |
| Zero-byte prevention | PASS | Writer rejects empty files |

## Module 16 - Settings, logs and AI

| Feature | Status | Check |
| --- | --- | --- |
| General settings | PASS | Settings screenshot |
| Detection thresholds | PASS | Config round trip and screenshot |
| Capture settings | PASS | Settings screenshot |
| Database path | PASS | Analytics and settings screenshots |
| Theme | PASS | Dark theme rendered |
| Logging settings | PARTIAL | Log level is fixed; display filter works |
| Validation | PASS | Clamping test |
| Save and load | PASS | Config tests |
| Restart persistence | PASS | Scripted change, Save, then a new process loads it |
| Missing configuration | PASS | Defaults test |
| Corrupt configuration | PASS | Fallback test |
| Default recovery | PASS | Fallback test |
| Startup and shutdown logs | PASS | Logs screenshot |
| Capture and detection logs | PASS | Logs screenshot |
| Parser and database errors | PASS | Error paths tested |
| Log filtering | PASS | Logs page filter control |
| Log rotation | PARTIAL | Configured in code; not exercised |
| Coverage measurement | BLOCKED | OpenCppCoverage is not installed |
| AddressSanitizer | PASS | 172 tests, 0 reports |
| MSVC static analysis | PASS | 0 warnings in `src/` |
| Ring buffer | PASS | In-memory log sink |
| AI disabled | PASS | Local explanation test |
| Missing key | PASS | `remoteConfigured` false |
| Invalid key | NOT TESTED | Needs a remote endpoint |
| Network unavailable | NOT TESTED | Needs a remote endpoint |
| Timeout | NOT TESTED | Needs a remote endpoint |
| API errors | NOT TESTED | Needs a remote endpoint |
| Valid remote response | NOT TESTED | Needs a key |
| Local fallback | PASS | Local explanation test |

Core detection and analysis work without AI. No raw payload is sent to an AI
endpoint; only alert metadata is used.
