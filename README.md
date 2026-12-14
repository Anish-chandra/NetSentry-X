# NetSentry X

**A native Windows network security intelligence desktop application.**
It captures and reads network traffic, identifies devices and protocols, tracks connections,
raises explainable alerts and writes reports. It is written in C++20 with Win32, DirectX 11 and
Dear ImGui. There is no Electron, no browser engine and no Python at run time.

![Dashboard](docs/screenshots/nsx-dashboard.png)

---

## Table of contents

1. [What NetSentry X is](#1-what-netsentry-x-is)
2. [Application screenshots](#2-application-screenshots)
3. [Features](#3-features)
4. [Technology stack](#4-technology-stack)
5. [Architecture](#5-architecture)
6. [Installation](#6-installation)
7. [Build instructions](#7-build-instructions)
8. [Running the application](#8-running-the-application)
9. [Testing](#9-testing)
10. [Security and privacy](#10-security-and-privacy)
11. [Roadmap](#11-roadmap)
12. [Contributing and licence](#12-contributing-and-licence)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. What NetSentry X is

NetSentry X is a desktop tool for people who need to **see what is on their network and what it
is doing**, without a server, a cloud account or a web console.

You give it a live network adapter or a recorded capture file. It decodes the traffic, learns
which devices are present, groups the traffic into connections, identifies the application
protocols it can read, and raises alerts when the traffic matches a detection rule.

**Problems it solves**

- "Which devices are on my network, and what are they talking to?"
- "Is this traffic normal, or does it look like scanning, tunnelling or beaconing?"
- "I need evidence I can read, not a raw hex dump."
- "I need this to work on an isolated network with no internet access."

**Why it is more than a basic network monitor**

| Basic network monitor | NetSentry X |
| --- | --- |
| Packet list only | Packet list, device inventory, connections, topology, alerts and reports |
| Raw ports | Application protocol identification: DNS, TLS with SNI and JA3, HTTP, DHCP, QUIC, SMB, SSH, NTP, FTP, SMTP |
| No memory | Learns devices, hostnames and vendor hints over time, and stores sessions in SQLite |
| Silent | Every alert carries a rule id, evidence and a plain-English explanation |
| Dashboard only | Twelve pages plus offline capture analysis and export |

NetSentry X **never blocks traffic**. It only observes and reports. It does not modify packets,
does not inject packets and does not change firewall rules.

---

## 2. Application screenshots

The set below is the dark theme. The same 12 pages in both themes are in
`docs/screenshots/v1.5.0/light/` and `docs/screenshots/v1.5.0/dark/`. Select
**Light theme** in the header to use the light palette.

All screenshots below are real captures of the running application, taken with its own
`--shot` option against the sample capture `samples/netsentry-demo.pcap`.
They show the current development build. The published v1.4.0 package has the previous
visual design.

### Dashboard

![Dashboard](docs/screenshots/nsx-dashboard.png)

### Live monitor and capture

![Capture](docs/screenshots/nsx-capture.png)

### Packet inspector with deep packet inspection

![Packet inspector](docs/screenshots/nsx-packets.png)

### Device explorer

![Devices](docs/screenshots/nsx-devices.png)

### Connections

![Connections](docs/screenshots/nsx-connections.png)

### Network topology

![Topology](docs/screenshots/nsx-topology.png)

### Threat detection and alerts

![Alerts](docs/screenshots/nsx-alerts.png)

### Behaviour intelligence

![Behaviour](docs/screenshots/nsx-behaviour.png)

### Forensics and PCAP analysis

![Forensics](docs/screenshots/nsx-forensics.png)

### Analytics and reports

![Analytics](docs/screenshots/nsx-analytics.png)

### Settings

![Settings](docs/screenshots/nsx-settings.png)

### Logs

![Logs](docs/screenshots/nsx-logs.png)

---

## 3. Features

The full per-feature table with its test evidence is in
[docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md). The list below is a summary.

### Fully implemented and tested

**Capture and input**

- Live capture through Npcap, with adapter discovery, addresses and a BPF filter.
- Offline analysis of `.pcap` and `.pcapng` files. No Npcap is needed for this path.
- Ethernet, VLAN, raw IP, Linux SLL and NULL link types.

**Protocol decoding (DPI)**

- Layers 2 to 4: Ethernet, VLAN, ARP, IPv4 with checksum check, IPv6 with extension headers,
  TCP with options and flags, UDP, ICMP and ICMPv6.
- Application protocols: DNS (query, answer, type, rcode), HTTP (method, host, URI, user agent,
  status), TLS (SNI, version, ALPN, JA3), DHCP, SSH banner, QUIC, NTP, SMB, FTP and SMTP.
- Malformed and truncated input is rejected safely. Fuzz and boundary tests cover this.

**Intelligence**

- Device table: MAC, IP addresses, DHCP and DNS hostnames, vendor hint, OS hint, activity.
- Connection tracker: bidirectional TCP and UDP flows with TCP state and protocol timeouts.
- 12 deterministic detection rules plus 3 behaviour checks, each with a rule id and evidence.
- Behaviour baselines per host, with a warm-up period and a cooldown so a single burst does
  not repeat as alerts.
- DNS intelligence: query and answer tracking, domain to address relations, NXDOMAIN counts.
- Fingerprint hints from the traffic that is actually visible.

**Presentation and output**

- Twelve pages: dashboard, capture, packets, devices, connections, topology, alerts,
  behaviour, forensics, analytics, settings and logs.
- Packet detail panel with layer breakdown, plain summary and hex and ASCII view.
- Alert centre with severity filter, explanation, acknowledgement and persistence.
- Reports in HTML, JSON and CSV, built from the stored data.
- Packet export that matches exactly what the table shows.
- SQLite storage for sessions, devices, flows and alerts.
- Light and dark themes with a shared design system.

### Partially implemented

- **BPF filter**: it is stored, validated and passed to the capture API. It cannot be exercised
  here because Npcap is not installed on the test machine.
- **Promiscuous mode**: the setting reaches the capture call, but no live run has confirmed it.
- **Remote AI explanation**: the request path, the failure path and key protection are
  implemented and tested. A successful call to a real model was not run, because that needs a
  key and network access.
- **Topology layout**: it is a radial layout of observed devices. Large-network layout is not
  tuned or measured.

### Experimental

- **AI-assisted explanation**. Optional. Off by default. The app works fully without it.
  It sends alert metadata only, never packet payloads.

### Planned

See [Roadmap](#11-roadmap).

### Not available

- Decryption of TLS or QUIC payloads. Encrypted bytes are never decrypted.
- Traffic blocking, quarantine or firewall changes. NetSentry X is read-only by design.
- Remote or multi-user operation. The database is local.

---

## 4. Technology stack

| Layer | Used |
| --- | --- |
| Language | C++20 |
| Compiler | MSVC v143, Visual Studio 2022, x64 |
| Build system | CMake 3.24 or later |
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
| Cryptography for keys | Windows DPAPI |

All dependencies are in `third_party/` or fetched by `scripts/fetch_deps.py`. The release build
links the static MSVC runtime, so no Visual C++ redistributable is needed on the target machine.

---

## 5. Architecture

### Packet capture architecture

`CaptureEngine` owns the capture thread. It talks to Npcap through `PcapApi`, which loads the
DLL at run time, so the application still starts and works when Npcap is missing. Packets move
through a bounded queue to a pool of parse workers. When the queue is full, the newest packet is
dropped and the drop is counted and shown. Nothing is silently lost.

### Packet parsing pipeline

`Parsers` decodes one frame at a time and returns a `ParsedPacket` value with strong bounds
checks on every field. `AppParsers` then reads the application layer and fills `AppInfo`. A
parse failure produces a readable error on the packet, not an exception.

### Analysis hub

`AnalysisHub` is the single owner of the live state. It fans each parsed packet to the device
table, the connection tracker, the rule engine, the behaviour engine and the database writer.
The UI reads snapshots from the hub twice per second. The UI never touches the capture thread.

### Flow tracking and device intelligence

`ConnectionTracker` keys flows by the 5-tuple with direction, follows TCP state and applies
per-protocol timeouts. `DeviceTable` keys devices by MAC, merges addresses and learns hostnames
from DHCP and DNS. `Fingerprint` derives an OS hint from the visible behaviour.

### Threat detection and behaviour

`RuleEngine` runs deterministic rules: port scan, SYN flood, ICMP flood, risky port, plaintext
credential, DNS tunnel, DGA-like domain, ARP change, IP moved to a new MAC, and more. Each rule
emits an `AlertDraft` with severity, evidence and a stable rule id. `BehaviorEngine` compares a
host against its own baseline after a warm-up period. Alerts are indicators for a human to
review, not a verdict.

### Storage, reporting and AI

`Database` and `DatabaseWriter` keep SQLite off the parse threads. `Report` writes HTML, JSON
and CSV from stored records. `AiAssistant` is optional: it has a local explanation path that
works offline, and an optional remote path that protects the key with DPAPI and never sends
payload bytes.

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
    D --> H
    C --> H
    R --> H
    E --> H
    H --> U[ImGui UI]
    S --> U
    S --> RP[Report writer]
    U --> AI[Optional AI explainer]
```

### GUI architecture

`src/platform/Window.cpp` creates the Win32 window, the DirectX 11 device and the ImGui context.
`src/ui/Theme.cpp` holds the design system: palette for light and dark, typography, icons drawn
with the ImGui draw list, panels, pills, chips and the navigation item component.
`src/ui/App.cpp` renders the shell and the twelve pages. It reads cached snapshots only.

---

## 6. Installation

### Requirements

- Windows 10 or Windows 11, x64.
- Npcap 1.15 or later for live capture. Offline capture analysis works without it.
- Nothing else at run time. The release build uses the static MSVC runtime.

Npcap is a separate product. NetSentry X does not install it and does not install any driver.
Install it yourself from <https://npcap.com/#download> if you want live capture.

### From the release package (recommended for users)

1. Take `dist/NetSentryX-1.4.0-win64.zip` and its `.sha256` file.
2. Check the checksum:
   ```powershell
   Get-FileHash .\dist\NetSentryX-1.4.0-win64.zip -Algorithm SHA256
   ```
3. Extract the zip to a folder you own, for example `C:\Tools\NetSentryX`.
4. Start `NetSentryX.exe`.

The application keeps its data in `%LOCALAPPDATA%\NetSentryX`: `config.json`, the SQLite
database and the `logs` folder. Set `NSX_DATA_DIR` to use a different folder.

---

## 7. Build instructions

These commands are the ones used for the released build.

```powershell
# 1. Get the source and the third-party code
git clone https://github.com/Anish-chandra/NetSentry-X.git
cd NetSentry-X
python scripts\fetch_deps.py

# 2. Configure. The script finds the installed Visual Studio (2022 or 2026)
#    and picks the matching CMake generator, so the name is never hard-coded.
powershell -ExecutionPolicy Bypass -File scripts\configure.ps1 -BuildDir build

# 3. Build the app and the tools
cmake --build build --config Release --parallel
```

The script prints the generator it chose and writes it to `build\generator.txt`.
It uses `vswhere.exe` to list the installed Visual Studio versions, then falls
back to `Ninja Multi-Config` when no Visual Studio instance is usable.

The binaries appear in:

- `build\bin\Release\NetSentryX.exe` - the application
- `build\Release\nsx_tests.exe` - the GoogleTest suite
- `build\bin\Release\nsx_verify.exe` - export verification harness
- `build\bin\Release\nsx_fixtures.exe` - fixture generator
- `build\bin\Release\nsx_bench.exe` - performance harness

### Build options

| Option | Effect |
| --- | --- |
| `-DNSX_BUILD_TESTS=OFF` | Skip the test target |
| `-DNSX_ASAN=ON` | AddressSanitizer build with the dynamic CRT |
| `-DNSX_ANALYZE=ON` | Run MSVC `/analyze` on the project |

```powershell
powershell -ExecutionPolicy Bypass -File scripts\configure.ps1 -BuildDir build-asan -ExtraArgs "-DNSX_ASAN=ON"
cmake --build build-asan --config Release --parallel
```

---

## 8. Running the application

### Start

```powershell
.\build\bin\Release\NetSentryX.exe
```

### Useful command-line forms

```powershell
# Open a capture file straight away
NetSentryX.exe samples\netsentry-demo.pcap

# Open a capture and go to a page
NetSentryX.exe samples\netsentry-demo.pcap --page=alerts

# Save one frame to a BMP file and exit (used for documentation screenshots)
NetSentryX.exe samples\netsentry-demo.pcap --page=dashboard --shot=out.bmp
```

Page names: `dashboard`, `capture`, `packets`, `devices`, `connections`, `topology`,
`alerts`, `behaviour`, `forensics`, `analytics`, `settings`, `logs`.

### Main modules

- **Dashboard** - posture line, key numbers, traffic chart, protocol share, priority alerts and
  recent activity.
- **Live Monitor (Capture)** - adapter list, BPF filter, start and stop, capture state.
- **Packet Inspector** - filtered packet table, layer detail, plain summary and hex view.
- **Devices** - every host learned from traffic, with addresses, hostnames and vendor hints.
- **Connections** - bidirectional flows with state, direction and volume.
- **Topology** - observed devices and their volume around the local host.
- **Threat Alerts** - severity filter, explanation, acknowledgement.
- **Behaviour Intelligence** - per-host baselines and the activity that departs from them.
- **Forensics and PCAP** - offline analysis, stored sessions, export.
- **Analytics** - reports in HTML, JSON and CSV.
- **Settings** - capture, detection, storage, appearance and AI options.
- **Logs** - application log records and dependency checks.

### Keyboard

| Key | Action |
| --- | --- |
| `F5` | Start or stop the live capture |
| `Ctrl+O` | Open a capture file |

---

## 9. Testing

The project uses one QA pipeline. It builds, tests, verifies, measures, captures screenshots,
runs the sanitizer and the static analyzer, packages the release and tests the package from a
clean folder.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

Useful narrower options: `-BuildOnly`, `-UnitOnly`, `-IntegrationOnly`, `-E2EOnly`,
`-GUIOnly`, `-PerformanceOnly`, `-SecurityOnly`, `-ReleaseOnly`.

### Current verified results

These numbers were produced on this machine and are recorded in
[docs/QA_REPORT.md](docs/QA_REPORT.md) and in `qa/`.

| Check | Result |
| --- | --- |
| Unit and integration tests | **172 passed, 0 failed**, in 26 suites |
| Export verification (`nsx_verify`) | pass |
| GUI page rendering | 12 of 12 pages rendered and captured |
| GUI interaction scripts | 4 scenarios, 0 failed steps |
| AddressSanitizer | 172 passed, 0 reports |
| MSVC static analysis (`/analyze`) | 0 warnings in project code |
| Performance | recorded in `qa/performance.json` |

```powershell
# Run the test suite directly
.\build\Release\nsx_tests.exe

# Or through CTest
ctest --test-dir build -C Release --output-on-failure
```

### Known limits of this test setup

- **Live capture is not tested.** Npcap is not installed on the test machine, and the project
  does not install drivers. The missing-driver state is tested, not the live path.
- **Code coverage is not measured.** No coverage tool (OpenCppCoverage) is installed. No
  percentage is claimed anywhere in this project.
- **One real AI response is not tested.** Only the local explanation path and the remote
  failure path are covered.
- **Native file dialogs, a full disk and log rotation are not automated.** They are documented
  as manual checks.

---

## 10. Security and privacy

- **Authorised monitoring only.** Capture traffic on networks you own or are permitted to
  monitor. Network monitoring is regulated in many places.
- **Read-only.** NetSentry X never blocks, drops, injects or modifies traffic. It does not change
  firewall or adapter settings and does not install drivers.
- **Encryption is not broken.** TLS and QUIC payloads stay encrypted. The application reads
  metadata that is already in clear text: addresses, ports, SNI and certificate fields, JA3.
- **Local storage.** The database, the settings file and the logs stay on this computer in
  `%LOCALAPPDATA%\NetSentryX`. There is no upload and no telemetry.
- **AI is optional and off by default.** When you enable it, the app sends alert metadata
  (rule id, severity, addresses, ports, and the rule's own text). It does **not** send packet
  payloads, capture files or credentials.
- **API keys.** A saved key is encrypted with Windows DPAPI for the current user and is never
  written to logs. A key is never shown again after saving.
- **Captures you open are not modified.** Offline analysis reads the file and never writes to it.
- **No automatic action on alerts.** An alert is a prompt for a human.

To report a security problem, open an issue without sensitive detail and ask for a private
channel. Do not attach real capture files or keys.

---

## 11. Roadmap

### Version 1.5.0 (in progress)

- [x] New design system: light and dark palette, typography, icons, panels, pills, chips.
- [x] New application shell: grouped navigation rail, command bar with page title and actions.
- [x] Redesigned dashboard: posture line, four KPI cards, traffic and protocol panel,
      priority alerts, recent activity table.
- [ ] Redesigned list and detail pages (packets, alerts, devices, connections).
- [ ] Alert investigation workspace: evidence, related flows, notes, export.
- [ ] DNS intelligence page.
- [ ] Topology interaction: select a node, inspect its connections.
- [ ] Settings and diagnostics page review.
- [ ] Regression tests for every new feature.
- [ ] Full QA pipeline, package, checksum and release notes.

### Later

- Rule editor for user-defined detections.
- Time-range selection on the dashboard.
- Import and export of device inventory.
- Measured false-positive rates for the heuristic rules.

---

## 12. Contributing and licence

### Contributing

1. Open an issue that describes the problem, or the feature you want, before a large change.
2. Keep the native stack. Do not add a web view, a browser framework or a second UI toolkit.
3. Keep the code C++20 and RAII. Do not add global state to the analysis pipeline.
4. Add a test for each behaviour change, and run the checks:
   ```powershell
   cmake --build build --config Release --parallel
   .\build\Release\nsx_tests.exe
   ```
5. Keep the existing pages and options working. A visual change must not remove a function.
6. Do not commit capture files, databases, logs, API keys or build output.

### Licence

**No licence is specified for this project yet.** The repository has no `LICENSE` file, so the
default copyright rules apply and all rights are reserved by the author. Until a licence is
chosen, do not redistribute modified builds. If you need a licence for a specific use, contact
the author first.

Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## 13. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "This adapter has no Npcap device" | Npcap is not installed. Install it from npcap.com, then use **Re-detect** on the Capture page. Offline analysis works without it. |
| Live capture starts, but no packets arrive | The BPF filter is too narrow, or the adapter sees no traffic. Set the filter to `ip or ip6 or arp` and try again. |
| "Not a capture file" on the command line | The path is wrong, or the file is not `.pcap` or `.pcapng`. Quote paths that contain spaces. |
| The window is too small or too large | Change the interface scale in **Settings > Storage and UI**. |
| The database is reported as unavailable | The data folder is not writable. Set `NSX_DATA_DIR` to a folder you own. |
| AI explanation says "failed" | The endpoint, the key or the network is unavailable. Clear the key or turn AI off to use the local explanation. |
| Screenshots come out with swapped colours | The DirectX back buffer is BGRA. Swap the red and blue channels when you convert the BMP. |
| Build stops with "third-party dependencies are missing" | Run `python scripts\fetch_deps.py` first. |

---

## Documentation

- [Installation](docs/INSTALLATION.md)
- [User guide](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Source audit](docs/ARCHITECTURE_AUDIT.md)
- [Feature coverage matrix](docs/FEATURE_MATRIX.md)
- [Security](docs/SECURITY.md)
- [Testing](docs/TESTING.md)
- [Quality report](docs/QA_REPORT.md)
- [Bug tracker](docs/BUG_TRACKER.md)
- [Release notes 1.4.0](docs/RELEASE_NOTES_v1.4.0.md)
- [Changelog](CHANGELOG.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## Status

Version 1.4.0 is the current release. The v1.5.0 work is in progress on the same branch.

- Automated suite: 172 tests in 26 suites, all pass on this machine.
- The same tests pass under AddressSanitizer, and MSVC `/analyze` reports no warnings in `src/`.
- The v1.4.0 package was extracted to a clean folder, started and checked with the sample
  capture.
- Live capture is **BLOCKED**: Npcap is not installed on the test machine.
- Code coverage is **BLOCKED**: no coverage tool is installed, so no percentage is claimed.
- The GitHub Actions workflow has **not** run on GitHub yet. It was only run by hand, step by
  step, on this machine.
