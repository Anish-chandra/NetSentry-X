<p align="center">
  <img src="docs/assets/netsentry-hero.gif" alt="NetSentry X — animated network visibility banner" width="100%">
</p>

<h1 align="center">NetSentry X</h1>

<p align="center"><strong>Native Windows network security intelligence and deep packet inspection (DPI).</strong></p>
<p align="center">Network visibility. Deep packet inspection. Threat intelligence.</p>

<p align="center">
  <a href="https://github.com/Anish-chandra/NetSentry-X/actions/workflows/windows-ci.yml"><img alt="Windows CI" src="https://github.com/Anish-chandra/NetSentry-X/actions/workflows/windows-ci.yml/badge.svg?branch=master"></a>
  <img alt="Version 1.5.0" src="https://img.shields.io/badge/version-1.5.0-blue">
  <img alt="Platform Windows 10/11 x64" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey">
  <img alt="C++20" src="https://img.shields.io/badge/C%2B%2B-20-blue">
  <img alt="License: none specified yet" src="https://img.shields.io/badge/license-all%20rights%20reserved-lightgrey">
</p>

<p align="center">
  A native C++20 / Win32 / Dear ImGui / DirectX 11 desktop application. No Electron, no web view, no Python at run time.
  It reads live traffic or a recorded capture, identifies devices and protocols, tracks connections,
  raises explainable alerts and writes reports. It only observes: it never blocks, modifies or injects traffic.
</p>

---

## Contents

- [Status](#status) · [Screenshots](#screenshots) · [Why NetSentry X exists](#why-netsentry-x-exists)
- [Key features](#key-features) · [How DPI works](#how-deep-packet-inspection-works)
- [Technology stack](#technology-stack) · [Architecture](#architecture) · [Installation](#installation)
- [Npcap and live capture](#npcap-and-live-capture) · [Build instructions](#build-instructions) · [Usage examples](#usage-examples)
- [Example workflow](#example-workflow) · [Testing and QA evidence](#testing-and-qa-evidence)
- [Security and privacy](#security-and-privacy) · [Limitations](#limitations) · [Roadmap](#roadmap)
- [Contributing](#contributing) · [Licence](#licence) · [Documentation](#documentation)

## Status

| Item | State |
| --- | --- |
| Version | **1.5.0** (`CMakeLists.txt`), package `dist/NetSentryX-1.5.0-win64.zip` (5,501,620 bytes) with a SHA-256 checksum file |
| Automated tests | **172 tests in 26 suites pass** locally (Release, MSVC) |
| Sanitizer / static analysis | AddressSanitizer: 172 tests, 0 reports. MSVC `/analyze`: 0 warnings in `src/` |
| GUI checks | 12 of 12 pages and 4 interaction scenarios pass locally |
| Hosted GitHub Actions | **BLOCKED for reading.** The repository is private, so the API returns 404 without a token and `gh` is not installed on this machine. The last known hosted run failed the GUI screenshot comparisons; the local causes are fixed and the next hosted run must be read by the owner. See [docs/GITHUB_READINESS_REPORT.md](docs/GITHUB_READINESS_REPORT.md) |
| Live capture | **BLOCKED.** Npcap is not installed. Offline PCAP analysis works without it |
| Code coverage | **BLOCKED.** No coverage tool is installed, so no percentage is claimed |
| Licence | **None specified yet.** There is no `LICENSE` file; all rights are reserved by the author. Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |

> **Hosted-run failure, stated plainly:** in run `49355856974` the build and the unit tests
> passed, and all 12 GUI screenshot comparisons failed. Those pages are not yet fixed in code
> unless the local fixes below clear the next run. The GUI step now records DPI, window size,
> frame size and baseline size, and CI uploads the actual screenshots on failure.

## Screenshots

Real captures of the running application (`--shot` mode, `samples/netsentry-demo.pcap`), dark theme.
The same 12 pages in the light theme are in `docs/screenshots/v1.5.0/light/`.

<p align="center"><img src="docs/screenshots/nsx-dashboard.png" alt="Dashboard" width="860"></p>

| Capture | Alerts |
| --- | --- |
| ![Capture](docs/screenshots/nsx-capture.png) | ![Alerts](docs/screenshots/nsx-alerts.png) |
| Devices | Topology |
| ![Devices](docs/screenshots/nsx-devices.png) | ![Topology](docs/screenshots/nsx-topology.png) |

<details>
<summary>More pages: packets, connections, behaviour, forensics, analytics, settings, logs</summary>

| Packet inspector | Connections |
| --- | --- |
| ![Packets](docs/screenshots/nsx-packets.png) | ![Connections](docs/screenshots/nsx-connections.png) |
| Behaviour intelligence | Forensics |
| ![Behaviour](docs/screenshots/nsx-behaviour.png) | ![Forensics](docs/screenshots/nsx-forensics.png) |
| Analytics | Settings |
| ![Analytics](docs/screenshots/nsx-analytics.png) | ![Settings](docs/screenshots/nsx-settings.png) |
| Logs | Comparison 1.4.0 vs 1.5.0 |
| ![Logs](docs/screenshots/nsx-logs.png) | ![Before / after](docs/screenshots/v1.5.0/comparison-before-after.png) |

</details>

## Why NetSentry X exists

- "Which devices are on my network, and what are they talking to?"
- "Is this traffic normal, or does it look like scanning, tunnelling or beaconing?"
- "I need evidence I can read, not a raw hex dump."
- "I need this to work on an isolated network with no internet access."

| Basic network monitor | NetSentry X |
| --- | --- |
| Packet list only | Packet list, device inventory, connections, topology, alerts and reports |
| Raw ports | Application protocols: DNS, TLS with SNI and JA3, HTTP, DHCP, QUIC, SMB, SSH, NTP, FTP, SMTP |
| No memory | Learns devices, hostnames and vendor hints over time; stores sessions in SQLite |
| Silent | Every alert carries a rule id, evidence and a plain-English explanation |
| Dashboard only | Twelve pages plus offline capture analysis and export |

## Key features

**Implemented and tested** (details and evidence in [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md))

- **Capture and input** — live capture through Npcap (loaded at run time, so the app still starts
  without it), offline `.pcap` / `.pcapng` analysis, Ethernet / VLAN / raw IP / Linux SLL / NULL link types.
- **DPI** — layers 2 to 4 plus DNS, HTTP, TLS (SNI, version, ALPN, JA3), DHCP, SSH banner, QUIC, NTP, SMB, FTP, SMTP.
  Malformed and truncated input is rejected safely.
- **Intelligence** — device table (MAC, IPs, DHCP/DNS hostnames, vendor hint, OS hint), a bidirectional
  connection tracker with TCP state and per-protocol timeouts, 12 deterministic rules plus 3 behaviour
  checks, per-host behaviour baselines with warm-up and cooldown, DNS intelligence.
- **Presentation and output** — 12 pages, packet detail with hex view, alert centre with severity filter,
  explanation and acknowledgement, HTML/JSON/CSV reports built from stored data, SQLite storage,
  light and dark themes with one design system.

**Partially implemented**

- BPF filter and promiscuous mode: stored and passed to the capture API; not exercised (no Npcap here).
- Remote AI explanation: request path, failure path and DPAPI key protection are implemented and tested;
  a successful call to a real model was not run (needs a key and network access).
- Topology layout: a radial layout of observed devices; large-network layout is not tuned or measured.

**Experimental**

- AI-assisted explanation. Optional, off by default. It sends alert metadata only, never packet payloads.

**Not available**

- Decryption of TLS or QUIC payloads. Encrypted bytes are never decrypted.
- Traffic blocking, quarantine or firewall changes. NetSentry X is read-only by design.

## How deep packet inspection works

Each frame is decoded layer by layer, with a bounds check on every field before it is read:

1. **Link layer** — Ethernet, double VLAN, raw IP, Linux SLL and NULL/loopback.
2. **Network layer** — IPv4 (with fragmentation reassembly state), IPv6 with extension-header chains, ARP, ICMP.
3. **Transport layer** — TCP (flags, options, MSS, window scale), UDP. Fragments are tracked, not silently dropped.
4. **Application layer** — DNS (A/AAAA/CNAME, compression pointers, loop rejection), DHCP (hostname and client binding), HTTP (method, host, user agent), TLS ClientHello (SNI, version, ALPN, JA3 hash), SSH banner, QUIC long/short header, NTP, SMB1/2, FTP and SMTP.

Malformed or truncated input is rejected per packet and counted; it never crashes the parser
(200 random-record fuzz cases pass). Encrypted payloads are never decrypted: for TLS and QUIC only
clear-text metadata (SNI, version, fingerprint) is read.

<details>
<summary>What each alert rule means (12 rules + 3 behaviour checks)</summary>

| Rule | What it means | Evidence shown |
| --- | --- | --- |
| Port scan | One host touched many ports on a target in a short window | Target, port count, window |
| SYN flood | Many SYNs without completed handshakes | Rate, target, threshold |
| ICMP flood | ICMP volume far above the host baseline | Rate vs baseline |
| ARP spoof / MAC change | The same IP announced by a new MAC | Old/new MAC, IP |
| DNS tunnelling | Long or high-entropy DNS names in volume | Name lengths, labels, count |
| DGA domain | Domain name shape matches domain-generation patterns | Name, entropy/length score |
| Cleartext credentials | Credentials sent unencrypted (HTTP Basic, FTP PASS, form password) | Protocol, endpoint — never the value |
| Weak TLS | Old TLS version or weak cipher signal in the ClientHello | Version, SNI |
| DHCP starvation | Many distinct client IDs requesting leases | Client count, rate |
| Risky port | Traffic on a port that commonly carries remote-control or tunnelling tools | Port, protocol guess |
| Blocklist | Endpoint matches the configured blocklist | Matched entry |
| Malformed packet | Frame structure invalid for its claimed protocol | Field and reason |
| Behaviour: spike | Byte/packet rate far above the host's own baseline (z-score) | Baseline mean, deviation, samples |
| Behaviour: beaconing | Regular-interval connections to one destination | Interval, jitter |
| Behaviour: new destination | First contact with a destination after warm-up | Destination, first-seen time |

Rules are indicators for a human analyst, not verdicts. No false-positive rate is claimed.

</details>

## Technology stack

| Layer | Used |
| --- | --- |
| Language | C++20 |
| Compiler | MSVC v143, Visual Studio 2022 or 2026, x64 |
| Build system | CMake 3.24 or later (generator detected by `scripts/configure.ps1`) |
| Windowing | Win32 API |
| User interface | Dear ImGui with the DirectX 11 backend |
| Graphics | DirectX 11 |
| Capture | Npcap (optional at run time, required for live capture) |
| Sockets and adapters | Winsock2, IP Helper API |
| Storage | SQLite 3, compiled in |
| JSON | nlohmann/json |
| Logging | spdlog |
| Tests | GoogleTest, CTest |
| AI (optional) | Any OpenAI-compatible chat completions endpoint, over WinHTTP |
| Key protection | Windows DPAPI |

All dependencies are in `third_party/` (pinned versions in [docs/INSTALLATION.md](docs/INSTALLATION.md)).
The release build links the static MSVC runtime, so no Visual C++ redistributable is needed.

## Architecture

`CaptureEngine` (or the file reader) feeds a bounded queue to parse workers. `Parsers` decodes one frame
at a time with bounds checks on every field; `AppParsers` fills the application layer. `AnalysisHub` is the
single owner of live state and fans each packet to the device table, the connection tracker, the rule engine,
the behaviour engine and the database writer. The UI reads snapshots only, twice per second.

```mermaid
flowchart LR
    A[Npcap adapter] --> B[CaptureEngine]
    F[PCAP file] --> G[PcapFile reader]
    B --> Q[Bounded queue]
    G --> Q
    Q --> P[Parse workers]
    P --> H[AnalysisHub]
    H --> D[DeviceTable]
    H --> C[ConnectionTracker]
    H --> R[RuleEngine]
    H --> E[BehaviorEngine]
    H --> W[DatabaseWriter]
    W --> S[(SQLite)]
    S --> U[ImGui UI]
    S --> RP[Report writer]
    U --> AI[Optional AI explainer]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Source audit: [docs/ARCHITECTURE_AUDIT.md](docs/ARCHITECTURE_AUDIT.md)

## Installation

Requirements: Windows 10 or 11 x64. Npcap 1.15 or later for live capture; offline analysis needs nothing else.
NetSentry X does not install Npcap or any driver.

```powershell
Get-FileHash .\dist\NetSentryX-1.5.0-win64.zip -Algorithm SHA256
```

Extract the zip to a folder you own, then start `NetSentryX.exe`. Data stays in
`%LOCALAPPDATA%\NetSentryX` (`config.json`, SQLite database, `logs`). Set `NSX_DATA_DIR` to use another folder.
Full steps: [docs/INSTALLATION.md](docs/INSTALLATION.md)

## Npcap and live capture

Live capture needs [Npcap](https://npcap.com) 1.15 or later installed by you (administrator rights, and the "WinPcap API-compatible mode" option). NetSentry X loads it at run time and never installs a driver itself — without Npcap the app still starts and offline analysis works.

**Current state: live capture is BLOCKED for verification.** Npcap is not installed on the development machine, so adapter capture, drop counters, the BPF filter and promiscuous mode are implemented but not exercised. Offline PCAP/PCAPNG analysis is fully tested.

## Build instructions

```powershell
git clone https://github.com/Anish-chandra/NetSentry-X.git
cd NetSentry-X
python scripts\fetch_deps.py
powershell -ExecutionPolicy Bypass -File scripts\configure.ps1 -BuildDir build
cmake --build build --config Release --parallel
```

`configure.ps1` asks `vswhere` which Visual Studio is installed and picks the matching generator
(Fallback: `Ninja Multi-Config`). Binaries: `build\bin\Release\NetSentryX.exe`, `build\Release\nsx_tests.exe`.

## Usage examples

```powershell
NetSentryX.exe samples\netsentry-demo.pcap                      # open a capture
NetSentryX.exe samples\netsentry-demo.pcap --page=alerts        # open on a page
NetSentryX.exe samples\netsentry-demo.pcap --page=dashboard --shot=out.bmp   # one frame, then exit
```

Pages: `dashboard`, `capture`, `packets`, `devices`, `connections`, `topology`, `alerts`,
`behaviour`, `forensics`, `analytics`, `settings`, `logs`. Keys: `F5` start/stop capture, `Ctrl+O` open a capture.

## Example workflow

1. Open `samples\netsentry-demo.pcap` — 52 packets, 3 devices, 47 flows, 11 alerts (synthetic).
2. Dashboard shows the totals; **Threat Alerts** shows 11 alerts with severity, rule and evidence.
3. Filter to *High and above* (6 remain), select a row, and click **Explain** for the local explanation (no network needed).
4. **Devices** shows the learned MACs/IPs/hostnames; **Topology** shows who talked to whom.
5. **Analytics** → export an HTML/JSON/CSV report, or export the filtered packets as a new PCAP.

## Testing and QA evidence

One pipeline runs build, fixtures, unit and integration tests, CTest, export verification, benchmark,
GUI screenshots, GUI interactions, AddressSanitizer, static analysis, packaging and a clean-folder run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

Latest local results (recorded in [docs/QA_REPORT.md](docs/QA_REPORT.md), regenerated by the pipeline):

| Check | Result |
| --- | --- |
| Unit and integration tests | 172 passed, 0 failed, 26 suites |
| AddressSanitizer | 172 passed, 0 reports |
| MSVC static analysis (`/analyze`) | 0 warnings in project code |
| GUI pages | 12 of 12, 12 distinct frames, pinned 1482x903 client area |
| GUI interactions | 4 scenarios, 0 failed checks |

Known limits of this test setup: live capture is not tested (no Npcap), coverage is not measured
(no coverage tool), one real AI response is not tested, and native file dialogs are manual checks.
The GUI screenshots are compared with stored baselines in `qa/baseline/`; comparison is **not** disabled
to make a run green. Before a push, run `python scripts\audit_secrets.py`.

## Security and privacy

- **Authorised monitoring only.** Capture traffic on networks you own or are permitted to monitor.
- **Read-only.** No blocking, dropping, injecting or modifying of traffic; no firewall or adapter changes; no drivers installed.
- **Encryption is not broken.** TLS and QUIC payloads stay encrypted; only clear-text metadata is read.
- **Local by default.** Database, settings and logs stay on this computer. No upload, no telemetry.
- **AI is optional and off by default.** It receives alert metadata only (rule id, severity, addresses, ports, rule text) — never packet payloads or credentials.
- **API keys** are encrypted with Windows DPAPI for the current user and are never written to logs.
- **Never commit** `.env` files, keys, certificates, personal databases, user configuration, real captures or real logs. Test fixtures are synthetic (built by `tools/make_fixtures.cpp`).

Report a problem in an issue without sensitive detail, or follow [SECURITY.md](SECURITY.md). Design details: [docs/SECURITY.md](docs/SECURITY.md).

## Limitations

- Live capture needs Npcap and could not be verified here.
- Heuristic rules are indicators for a human, not a verdict; no false-positive rate is claimed.
- The vendor and OS values are local hints, not definitive identification.
- The database is not encrypted at rest. Use BitLocker or file permissions if you need that.

## Roadmap

### Next (1.6.x candidates, in this order)

1. **Verify the hosted CI GUI step** and read the next GitHub Actions run end to end.
2. **Live capture validation** with Npcap installed by the user: adapter discovery, drop counters, BPF and promiscuous mode on a real adapter.
3. **Detection quality**: rule regression fixtures, configurable thresholds, measured false-positive behaviour on synthetic traffic.
4. **Investigation experience**: alert workspace with related flows, evidence timeline, notes and export.
5. **Reporting**: richer HTML reports, session comparison.
6. **Application quality**: keyboard navigation checks, larger-network topology layout, installer and upgrade path.

### Later

Rule editor for user-defined detections, dashboard time-range selection, device inventory import/export.

The 1.5.0 interface release (design system, shell, all 12 pages, light and dark themes) is complete; see [docs/RELEASE_NOTES_v1.5.0.md](docs/RELEASE_NOTES_v1.5.0.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Keep the native stack, add a test for each behaviour change, and use synthetic data only.

## Licence

**No licence is specified for this project yet.** The repository has no `LICENSE` file, so default copyright
rules apply and all rights are reserved by the author. Do not redistribute modified builds until a licence is
chosen; contact the author for a specific use. Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Documentation

- [Installation](docs/INSTALLATION.md) · [User guide](docs/USER_GUIDE.md) · [Architecture](docs/ARCHITECTURE.md)
- [Architecture audit](docs/ARCHITECTURE_AUDIT.md) · [Feature matrix](docs/FEATURE_MATRIX.md) · [Bug tracker](docs/BUG_TRACKER.md)
- [Security](docs/SECURITY.md) · [Testing](docs/TESTING.md) · [QA report](docs/QA_REPORT.md)
- [Repository security audit](docs/REPOSITORY_SECURITY_AUDIT.md) · [GitHub readiness](docs/GITHUB_READINESS_REPORT.md) · [Final project status](docs/FINAL_PROJECT_STATUS.md)
- [Release notes 1.5.0](docs/RELEASE_NOTES_v1.5.0.md) · [Changelog](CHANGELOG.md)
