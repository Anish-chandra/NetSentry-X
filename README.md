# NetSentry X

NetSentry X is a Windows desktop application for network traffic capture, protocol analysis and alert-only threat detection.
It is a native C++20 program. It uses Win32, DirectX 11 and Dear ImGui. It does not use Electron, a browser or Python at run time.

![Dashboard](docs/screenshots/nsx-dashboard.png)

## What it does

- Captures live traffic with Npcap (optional).
- Opens offline `.pcap` and `.pcapng` files without Npcap.
- Parses Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP and ICMP.
- Identifies DNS, HTTP, TLS (SNI, version, JA3), DHCP, SSH, QUIC, NTP, SMB, FTP and SMTP.
- Learns devices (MAC, IP, hostname from DHCP and DNS, vendor, OS hint).
- Tracks bidirectional TCP and UDP connections with protocol timeouts and TCP state.
- Raises alerts with 12 deterministic rules and 3 behaviour checks.
- Uses configurable behaviour thresholds, a baseline warm-up and an alert cooldown.
- Explains alerts locally, or with an optional OpenAI-compatible endpoint.
- Stores alerts, devices, flows and sessions in SQLite.
- Exports packets, and writes HTML, JSON and CSV reports.

NetSentry X never blocks traffic. It only observes and reports.

## Quick start

1. Unzip `dist\NetSentryX-1.4.0-win64.zip`, or build the app. See [docs/INSTALLATION.md](docs/INSTALLATION.md).
2. Start `NetSentryX.exe`.
3. Click **Open PCAP (Ctrl+O)** and select a capture, or start a live capture.
4. For a demo, open `samples/netsentry-demo.pcap`.

You can also pass a file on the command line:

```
NetSentryX.exe samples\netsentry-demo.pcap
NetSentryX.exe --page=alerts
```

## Requirements

- Windows 10 or 11, x64.
- Npcap 1.15 or later for live capture. Offline analysis works without it.
- No extra runtime is needed. The build uses the static MSVC runtime.

## Quality checks

One command builds the project, runs 172 automated tests, verifies the exports, measures
performance, launches all 12 pages, clicks through the main interactions, runs
AddressSanitizer and the static analyzer, packages the release and tests the package from
a clean folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

Useful options: `-BuildOnly`, `-UnitOnly`, `-IntegrationOnly`, `-E2EOnly`, `-GUIOnly`,
`-PerformanceOnly`, `-SecurityOnly`, `-ReleaseOnly`.

The run writes `qa\results.json`, `qa\performance.json`, `qa\gui-results.json`,
`qa\gui-interaction-results.json`, `qa\sanitizer.json`, `qa\static-analysis.json`,
`qa\coverage.json` and `qa\QA_REPORT.md`. See [docs/TESTING.md](docs/TESTING.md).

## Documentation

- [Installation](docs/INSTALLATION.md)
- [User guide](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Feature coverage matrix](docs/FEATURE_MATRIX.md)
- [Security](docs/SECURITY.md)
- [Testing](docs/TESTING.md)
- [Quality report](docs/QA_REPORT.md)
- [Changelog](CHANGELOG.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## Status

Version 1.4.0. The automated suite has 172 tests in 26 suites, and all pass. The same tests
pass under AddressSanitizer, and MSVC `/analyze` reports no warnings in `src/`.
The release package was extracted to a clean folder, launched and checked with the sample capture.

Four scripted GUI scenarios click real controls: alert severity filter, explanation and
acknowledgement, packet search, and settings save with restart persistence.

Code coverage is not measured: OpenCppCoverage is not installed on the test machine. No
percentage is claimed.

Live capture is implemented but was not tested: Npcap is not installed on the test machine.
The Capture page lists the real adapters and explains the missing driver.
See [docs/QA_REPORT.md](docs/QA_REPORT.md) for the recorded run and the known limits.
