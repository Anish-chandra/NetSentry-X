# Changelog

## Unreleased - completion audit on `feature/project-completion-audit`

Branch work, not yet a release. No version change.

### Changed

- `windows-ci.yml`: the PR #3 display step is brought onto this branch (set and verify
  1920x1080 before the GUI tests). PR #3 itself is still open on GitHub; the threshold and
  all 12 GUI comparisons are unchanged.
- `scripts/audit_secrets.py`: connection-string and Supabase-key patterns and a private-IP
  count added. The scan found no confirmed secret in the tree or in 13 commits.
- `.gitignore`: `*.sqlite`, `*.sqlite3`, `*.dmp`, `*.bak`, `*.7z`, `*.rar`, `*.tar`,
  `*.tar.gz`, `*.suo`, `*.sln.docstates`, `$RECYCLE.BIN/` added.
- README: table of contents, DPI and threat-detection sections, example workflow and an
  Npcap note added.

### Reports added

- `docs/SECURITY_AUDIT_REPORT.md`, `docs/CI_VALIDATION_REPORT.md`,
  `docs/FEATURE_COMPLETENESS_REPORT.md`. `docs/GITHUB_READINESS_REPORT.md` and
  `docs/FINAL_PROJECT_STATUS.md` updated.
  
## 1.5.0 — 2026-12-14

Interface release. The whole application now uses one native design system that follows the
supplied interface reference, and the Windows CI configuration is repaired.

### Added

- `src/ui/Theme.h` / `Theme.cpp`: one design system for the shell and every page. Palette members
  are filled at runtime, so a light and a dark theme share the same call sites. It provides
  panels, pills, chips, an overline, a large number style, a divider, 18 vector glyphs and the
  navigation button.
- Application shell: a 236 px navigation rail with grouped modules, a branded header with the
  page title, the page subtitle, the capture state, the capture controls and a theme toggle that
  saves the choice.
- Dashboard: posture strip, four key figures, a traffic chart with protocol share, priority alert
  cards and a recent activity table.
- Light and dark themes for all 12 pages. The theme is stored in `config.json`.
- `scripts/configure.ps1`: the CMake generator is detected instead of hard-coded.

### Changed

- All 12 pages use the shared panels, typography and tables. The Threat Alerts table no longer
  clips its last column. The Capture page keeps its statistics inside the settings panel. The
  Settings page has a fixed save bar. The alert detail panel opens on the newest alert.
- The visual baselines in `qa/baseline` were refreshed for the new interface.

### Fixed

- Windows CI failed at configure time: the runner no longer has Visual Studio 2022. The generator
  is now chosen from the installed Visual Studio, with `Ninja Multi-Config` as the fallback.
- `scripts/run_sanitizer.ps1` looked for the AddressSanitizer DLL in a fixed VS 2022 folder and
  turned a warning on stderr into a fatal error. It now searches every Visual Studio version and
  reports real sanitizer results.
- `scripts/run_gui_tests.ps1` lost the error text of a failed page in its JSON, and now retries a
  blank frame once. `scripts/run_full_qa.ps1` failed its report step when no package was built.

## 1.4.0 — 2026-12-14

Audit release. The full source tree was read and eight defects were fixed. Each fix has a
regression test in `tests/test_audit.cpp`. See `docs/BUG_TRACKER.md` and
`docs/ARCHITECTURE_AUDIT.md`.

### Fixed

- The MAC vendor table had one entry with a null name and three duplicate OUIs. The junk entry
  and the duplicates are removed.
- The behaviour engine lost the newest anomaly when its 1000-entry list was trimmed, because the
  read cursor was clamped instead of moved back. A behaviour alert could therefore never become
  an alert.
- A stored alert was read back with `snapshot(1)`. With several parse workers another thread can
  add first, so SQLite could receive the fields of a different alert. Added
  `AlertStore::get(id, out)` and used it in `AnalysisHub::emitAlert`.
- `Config::save` truncated `config.json` before writing. It now writes `config.json.tmp` and
  replaces the file with `MoveFileExW`, so a failure keeps the old settings.
- A failed remote AI request was not stored, so the window kept "Waiting for the AI endpoint..."
  or an older answer. The failure is stored and shown as an error.
- If DPAPI failed while saving an API key, the saved key was replaced with an empty value without
  a message. The old key is now kept and the error is shown.
- "Export visible" ignored the app-protocol filter. One filter builder now drives the packet table,
  the count and the export.
- Adapter name conversion wrote the terminating null one byte past the string body.

### Added

- Six audit regression tests: vendor table, anomaly cursor, alert read-by-id, concurrent alert
  writers, atomic config save, and the AI failure path.
- `docs/ARCHITECTURE_AUDIT.md`, `docs/BUG_TRACKER.md` and `docs/RELEASE_NOTES_v1.4.0.md`.

### Changed

- Version 1.4.0. Test count 172 in 26 suites. AddressSanitizer and MSVC `/analyze` stay clean.

## 1.3.0 — 2026-12-14

Coverage and reliability release. Every change below is backed by an automated test or by a
scripted GUI run that the QA pipeline executes.

### Fixed (found by the new tests)

- TLS `ec_point_formats` parsing read one byte past the extension. AddressSanitizer reported it
  as a heap-buffer-overflow; the loop now stays inside the extension.
- Exported PCAP files listed packets newest-last instead of newest-first after reversal, so a
  re-read capture had the wrong order. Export now keeps the original chronological order.
- A corrupt database file made `Database::open` lock the same mutex twice and throw. It now
  closes the handle directly and returns a clean error.
- Alerts from an earlier session stayed in memory when a new capture or file started. The alert
  store is now reset with the rest of the session; persisted alerts stay in SQLite.
- The NULL/loopback link type read the address-family field big-endian. Little-endian (the
  common case) is now read first, with a big-endian fallback.
- Two reports generated in the same second overwrote each other. A numeric suffix keeps both
  report sets.
- `Config::defaultDataDir` used a 64 KB stack buffer for the environment path. It uses the heap now.
- `IpAddress::sameSubnet` now bounds the partial-byte index explicitly.

### Added

- Protocol coverage tests: DNS AAAA and CNAME, SSH, QUIC, NTP, SMB, FTP, SMTP, IPv4 and IPv6
  fragmentation, IPv6 extension header chains, extra TCP options, NULL, raw and Linux SLL link
  types, double VLAN, and truncated, invalid and boundary inputs for each parser (40 tests).
- Capture and report reliability tests: unsupported link type, out-of-range timestamps, truncated
  records, empty and large captures, PCAPNG with two interfaces, interrupted analysis, export
  round trip and order, evidence preservation, repeated analysis, report name collisions,
  existing report files (12 tests).
- Database reliability tests: corrupt file, restart persistence, concurrent readers and writers,
  writer stop with a full queue, repeated open (5 tests).
- Five new fixtures: application protocols, DNS records, fragments, NULL link type and SLL link
  type. The fixture set now has 20 files and the manifest records the real pipeline output.
- Scripted GUI interaction mode: `--ui-script=<file>` and `--ui-result=<file>`. A script clicks
  real widget rectangles through the Dear ImGui input path and can type text, take screenshots and
  dump application state. `scripts/run_gui_interactions.ps1` runs four scenarios with 21 checks:
  alert severity filter, row selection, local explanation and acknowledgement; packet search;
  settings change and save; settings persistence after a restart.
- `scripts/run_sanitizer.ps1` with `-DNSX_ASAN=ON` (dynamic CRT) and a 166-test AddressSanitizer run.
- `scripts/run_static_analysis.ps1` with MSVC `/analyze` on the core library.
- `scripts/run_coverage.ps1` for OpenCppCoverage. It reports BLOCKED when the tool is absent.
- The QA pipeline runs the sanitizer, static analysis and coverage step, and fails on a sanitizer
  report or a project analyzer warning.

### Verification

- 166 automated tests in 25 suites pass in Release.
- AddressSanitizer with the dynamic CRT: 166 tests pass, 0 reports.
- MSVC `/analyze` on `src/`: 0 project warnings.
- GUI: 12 of 12 pages and 4 of 4 interaction scenarios pass, with 21 checks.
- Code coverage: BLOCKED. OpenCppCoverage is not installed on this machine.

### Limits

- Live capture is still not tested. Npcap is not installed on the test machine.
- Native file dialogs still cannot be automated. The manual procedure is in `docs/TESTING.md`.
- The remote AI path is not tested. It needs a key and network access.
- Windows events cannot provide line coverage without a coverage tool, so no percentage is claimed.

## 1.2.0 — 2026-12-14

Quality, automation and release-verification release. No detection rule or capture behaviour changed.

### Added

- `nsx_fixtures` generator and 15 deterministic fixtures with `manifest.json`. The fixtures cover
  TCP, DNS, DHCP, HTTP, TLS, ARP, port scan, beaconing, IPv6, ICMP flood, malformed frames, empty
  and invalid files, a large capture and PCAPNG.
- Fixture replay suite that fails when packet, byte, device, flow, alert, rule, anomaly or malformed
  counts change.
- Security and robustness suite: corrupt and out-of-range configuration, HTML and CSV escaping,
  unwritable paths, invalid database location, random PCAP records, PCAPNG block overflow,
  repeated file analysis and database writer saturation.
- IPv6 and ICMP builders and parser tests.
- Boundary tests for port scan, ICMP flood, DHCP starvation, blocklist, DGA and weak TLS.
- `nsx_bench` performance harness with JSON output for parsing, file analysis, flow tracking,
  rule evaluation, behaviour evaluation, SQLite writes, report generation and peak memory.
- QA screenshot mode: `--shot=<file.bmp>` renders one frame, copies the Direct3D back buffer and
  exits. It works on a locked or headless desktop.
- `NSX_DATA_DIR` environment override, so tests can keep their database and configuration
  separate from the user's data.
- `scripts/run_gui_tests.ps1`: window title, clean exit, frame size, brightness, colour count,
  distinct-page check and baseline comparison for all 12 pages.
- `scripts/run_full_qa.ps1`: one-command build, test, benchmark, GUI, package and clean-folder run,
  with JSON and Markdown reports and a nonzero exit code on failure.
- `docs/FEATURE_MATRIX.md`, generated `docs/QA_REPORT.md` and a Windows CI workflow.

### Verification

- 104 automated tests in 16 suites pass in Release.
- Export verification: 52 packets, 3 devices, 47 flows, 11 alerts; all checks pass.
- GUI run: 12 of 12 pages pass, 12 distinct frames, baseline difference at most 0.36.
- Performance results are recorded in `qa/performance.json` and the QA report.
- Release package is extracted to a clean folder, launched and checked with the sample capture.

### Limits

- Live capture is still not tested. Npcap is not installed on the test machine.
- Native file dialogs, remote AI requests, log rotation and a few application protocol parsers
  have no automated check. They are listed in the feature matrix.

## 1.1.0 — 2026-12-14

Reliability and verification release.

### Fixes

- Removed the C4244 warning in the application (`FileAnalysisState::progress` is now `float`)
  and in the rule tests.
- Single-packet connections were dropped from the database. Every flow is now saved once,
  including one-packet and short-lived TCP flows.
- Finished flows disappeared from the Connections page and from reports at the end of a capture.
  The page now shows active and recently finished flows.
- DHCP acknowledgements did not bind the client MAC to the offered address. The client hardware
  address and `yiaddr` are now parsed, so a device is identified even when only the server frame is seen.
- DNS answers did not give a hostname to the client. The client that asked the question now gets the name.
- A DHCP server frame could give the server the client hostname.
- The Connections page showed a completed handshake as `closed` when a flow expired, and a
  one-packet SYN as `closed`. It now keeps `syn-sent` and the real TCP state.
- Device IP lists were clipped in the table. They show two addresses plus a count.
- Behaviour times included six fractional digits.
- A negative anomaly score was shown as a negative number.
- The Capture page warning was clipped at the column edge; it now wraps.
- A failed filtered export left an empty PCAP file behind. The file is now removed.
- Report writing now checks that all three files exist and are not empty.
- An empty database was possible when report writing silently failed part way.

### Flow tracking

- Per-protocol idle limits: 300 s for established TCP, 30 s for half-open TCP, 60 s for UDP
  and other protocols, 15 s for a closed flow.
- TCP state machine: `syn-sent`, `syn-received`, `established`, `fin-wait`, `closed`, `reset`.
- Bidirectional matching by sorted endpoints, with the SYN flag and the well-known port as
  orientation signals for mid-stream captures.
- Separate packet and byte counters per direction. Byte counts use the on-wire length.
- Expiry now runs on a two-second schedule, not on every packet.

### Behaviour engine

- Configurable anomaly threshold (sigma), minimum volume, baseline warm-up, first-contact packet
  threshold, beacon sample count, beacon jitter limit and alert cooldown.
- Alerts include the baseline, the threshold and the sample count as evidence.
- Cooldown stops repeated alerts for the same host and category.
- The previous session summary is kept for a historical comparison.
- The Behaviour page shows each host baseline against the network mean.

### Verification

- 80 automated tests in 13 suites pass in Release.
- New tests cover protocol timeouts, single-packet flows, FIN/RST states, mid-stream orientation,
  DHCP binding, DNS naming, configurable thresholds, cooldown, session history, alert
  acknowledgement, report contents, config round trip and flow persistence.
- A verification tool ran the real pipeline on the sample capture: 52 packets, 3 devices, 11 alerts,
  47 flows, report files and PCAP export, and 47 flow rows in SQLite.
- All 12 pages were captured with PrintWindow and checked.
- Live capture was not verified: Npcap is not installed.

## 1.0.0 — 2026-12-13

First release.

### Features

- Native Win32 window with DirectX 11 and Dear ImGui; dark and light themes; DPI aware.
- 12 pages: Dashboard, Capture, Packets, Devices, Connections, Topology, Threat Alerts,
  Behaviour, Forensics & PCAP, Analytics, Settings, Logs.
- Live capture through Npcap, loaded at run time, with BPF filter, snaplen, worker count and queue limits.
- Built-in PCAP and PCAPNG reader and writer, so offline analysis works without Npcap.
- Parsers for Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS, DHCP, SSH, QUIC,
  NTP, SMB, FTP and SMTP. TLS SNI, version and JA3.
- Device learning, connection tracking and an OS guess from TCP parameters.
- 12 detection rules with cooldowns: ARP spoof, blocklist, cleartext credentials, weak TLS,
  risky port, port scan, SYN flood, ICMP flood, DHCP starvation, DNS tunnel, DGA domain, malformed packet.
- Behaviour checks: traffic spikes, beaconing, new destinations.
- Local alert explanations, plus optional OpenAI-compatible explanations with a DPAPI-protected key.
- SQLite storage for alerts, devices, flows and sessions, with an async writer and retention purge.
- HTML, JSON and CSV report export; filtered PCAP export.
- Command line: open a capture file, and `--page=` to start on a named page.
- Window is centered and clamped to the monitor work area.

### Fixes in this release

- Log page showed only the timestamp instead of the message text.
- ARP packets showed no source or destination address.
- Alert list showed the row id under the "Time" header.
- Device and behaviour lists included the DHCP `0.0.0.0` address.
- Behaviour "top destination" stayed empty.
- Toast messages ran off the right edge and lost text.
- Command-line file paths with spaces were ignored.

### Verification

- 68 automated tests in 12 suites pass in Release.
- All 12 pages launched and checked with the 52-packet sample capture.
- Live capture not verified: Npcap is not installed on the test machine.
