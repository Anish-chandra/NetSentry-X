# Testing

## One command

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

The script checks the environment, configures and builds Release, generates the fixtures,
runs the tests, verifies exports, measures performance, runs the GUI page and interaction
checks, runs AddressSanitizer and the static analyzer, packages the release and tests it
from a clean folder. It writes:

- `qa\results.json` - one record per step, with status, exit code and duration.
- `qa\unit.json` - GoogleTest JSON output.
- `qa\performance.json` - measured throughput and memory.
- `qa\gui-results.json` - one record per page, with frame statistics and baseline difference.
- `qa\gui-interaction-results.json` - one record per scripted interaction and each check.
- `qa\sanitizer.json` - AddressSanitizer result and report count.
- `qa\static-analysis.json` - MSVC `/analyze` result for `src/`.
- `qa\coverage.json` - coverage result, or BLOCKED with the reason.
- `qa\QA_REPORT.md` and `docs\QA_REPORT.md` - readable report from the recorded values.
- `qa\logs\` - build, test, GUI, sanitizer, analyzer, performance and release logs.
- `qa\screenshots\` - a PNG for each page and each interaction.
- `qa\baseline\` - the reference frames for visual comparison.

Options: `-BuildOnly`, `-UnitOnly`, `-IntegrationOnly`, `-E2EOnly`, `-GUIOnly`,
`-PerformanceOnly`, `-SecurityOnly`, `-ReleaseOnly`. With no option, the full suite runs.
The exit code is nonzero when a required step fails. A missing Npcap driver or a missing
coverage tool is recorded as a limit, not as a pass.

## Direct commands

```powershell
cmake -S . -B build
cmake --build build --config Release --target NetSentryX nsx_tests nsx_verify nsx_fixtures nsx_bench --parallel
.\build\bin\Release\nsx_fixtures.exe tests\fixtures
.\build\Release\nsx_tests.exe
ctest --test-dir build -C Release --output-on-failure
.\build\bin\Release\nsx_verify.exe samples\netsentry-demo.pcap qa\verify
.\build\bin\Release\nsx_bench.exe --capture tests\fixtures\large.pcap --out qa\performance.json
powershell -ExecutionPolicy Bypass -File scripts\run_gui_tests.ps1
powershell -ExecutionPolicy Bypass -File scripts\run_gui_interactions.ps1
powershell -ExecutionPolicy Bypass -File scripts\run_sanitizer.ps1
powershell -ExecutionPolicy Bypass -File scripts\run_static_analysis.ps1
powershell -ExecutionPolicy Bypass -File scripts\run_coverage.ps1
```

The build uses `/W4`. The last recorded Release build had no compiler warnings.

## Test architecture

### Unit tests

26 suites cover parsers, application protocols, fragments, IPv6 extension headers, link
layers, TCP options, PCAP reader and writer, rule engine, behaviour engine, device table,
connection tracker, configuration, fingerprinting, local explanations, MD5, the bounded
queue and the v1.4.0 audit fixes.

| Suite | Tests |
| --- | --- |
| Parsers | 23 |
| AppProtocols | 12 |
| DnsRecords | 7 |
| Fragments | 6 |
| Ipv6Extensions | 5 |
| TcpOptions | 3 |
| LinkLayers | 9 |
| PcapFile | 8 |
| RuleEngine | 21 |
| Database | 7 |
| DatabaseReliability | 5 |
| AnalysisHub | 6 |
| BehaviorEngine | 7 |
| DeviceTable | 3 |
| ConnectionTracker | 6 |
| CaptureReliability | 11 |
| ReportReliability | 2 |
| FixtureSuite | 5 |
| Security | 8 |
| Robustness | 4 |
| Config, Fingerprint, AiAssistant, Md5 | 1 each |
| BoundedQueue | 4 |
| Audit (v1.4.0 fixes) | 6 |
| **Total** | **172** |

### Integration tests

`AnalysisHub` tests run the real pipeline: file reader, parser, device table, connection
tracker, rule engine, behaviour engine, alert store, SQLite writer and reports. They check
stored values, not only return codes.

### Fixture replay

`nsx_fixtures` writes 20 deterministic fixtures and `manifest.json`. The tool runs the real
pipeline on each file and records the packet, byte, device, flow, alert, rule, anomaly and
malformed counts. `tests/test_fixtures.cpp` replays every fixture and fails when any value
changes. Two further tests read the fixtures back and check parsed fields: SSH banner, QUIC
version, NTP mode, SMB, FTP and SMTP detection, DNS AAAA and CNAME answers, IPv4 and IPv6
fragments, and the NULL and SLL link types.

Fixtures: complete TCP handshake with TLS, DNS pair, DHCP ACK, cleartext credentials, weak
TLS, ARP spoof, port scan, beaconing, IPv6 DNS, ICMP flood, malformed frame, empty capture,
invalid magic, 5000-packet large capture, three-packet PCAPNG, application protocols, DNS
records, fragments, NULL link type and SLL link type.

The fixture set is synthetic. It contains no real captured traffic and no credentials.

### Protocol coverage

Every parser has valid, invalid, truncated and boundary tests with asserted output:

- DNS: query, A answer, AAAA answer with RFC 5952 text, CNAME answer, compression pointer and
  loop guard, TCP length prefix, answer length overflow, truncated answer.
- SSH, QUIC, NTP, SMB, FTP, SMTP: expected protocol, expected fields, wrong content and
  truncated input.
- IPv4 fragments: first fragment keeps transport, later fragment has none, flag stays false
  for normal packets.
- IPv6: extension header chain (hop-by-hop, routing, destination options), fragment header,
  truncated extension and fragment headers, chain guard.
- TCP options: MSS and window scale after timestamp and SACK options, zero option length,
  option beyond the header.
- Link layers: Ethernet, double VLAN, NULL (little and big endian), raw IP, Linux SLL,
  unknown link type and unsupported ethertype.

### Capture and report reliability

`tests/test_reliability.cpp` covers unsupported link types in a file, out-of-range
timestamps, truncated record headers, empty and large captures, PCAPNG with two interfaces,
cancelled analysis, export order and byte identity, evidence preservation, repeated
analysis, report name collisions and existing report files.

### Database reliability

Corrupt database file, restart persistence with acknowledgement flags, concurrent readers
and writers, writer stop with a queued backlog, and repeated open all check stored rows.

### Security and robustness tests

`tests/test_quality.cpp` covers corrupt and out-of-range configuration, missing configuration,
unwritable configuration, HTML and CSV escaping, unwritable report and export paths, an invalid
database location, 200 random PCAP records, a PCAPNG block length overflow, repeated file analysis
and database writer saturation.

### GUI page tests

`scripts/run_gui_tests.ps1` starts the real executable for each of the 12 pages with the sample
capture. The application has a QA screenshot mode:

```
NetSentryX.exe --page=alerts --shot=frame.bmp samples\netsentry-demo.pcap
```

The app renders one frame, copies the Direct3D swap-chain back buffer to a BMP file and exits with
code 0 after four seconds. This does not depend on the desktop compositor, window focus or a screen
lock. The script checks the window title, the exit code, the frame size, brightness and colour count.
It then compares the frame with the stored baseline. Fewer than 8 distinct frames out of 12 is a
failure.

### Scripted GUI interactions

`scripts/run_gui_interactions.ps1` drives real controls through `--ui-script=<file>` and
`--ui-result=<file>`. During layout, each tested widget records its screen rectangle. A script
step sends a mouse position and button event, or character input, through the Dear ImGui input
queue before the next frame. The click therefore goes through ImGui hit testing and the real
button or field handler. A screenshot is copied from the back buffer after the action, and the
application writes a JSON state dump.

Script commands: `click <widget>`, `type <text>`, `wait <ms>`, `dump <file>`, `shot <file>`.

Four scenarios run with 21 checks:

| Scenario | Checks |
| --- | --- |
| Alerts | filter set to High and above, row selection, local explanation text, acknowledged alert, screenshot |
| Packets | search text entered, visible count drops from 52 to 8, screenshot |
| Settings | checkbox changes the live value, Save writes `config.json`, screenshot |
| Restart | a new process loads the saved value from disk, screenshot |

Test data goes to `qa\gui-data` through the `NSX_DATA_DIR` override, so the user's real
database and settings are not changed.

### Sanitizer and static analysis

`run_sanitizer.ps1` configures `build-asan` with `-DNSX_ASAN=ON`. MSVC AddressSanitizer needs
the dynamic CRT, so that build uses `/MD`; the shipped binary stays on the static runtime.
The script adds the toolset sanitizer DLL to `PATH`, runs all tests and fails on any
`ERROR: AddressSanitizer` line.

`run_static_analysis.ps1` configures `build-analyze` with `-DNSX_ANALYZE=ON` and builds
`netsentry_core` with `/analyze`. It counts warnings that point at `src/`; any such warning
fails the step. Third-party warnings are not part of the result.

### Code coverage

`run_coverage.ps1` uses OpenCppCoverage when it is installed and writes a Cobertura file plus
line and branch percentages per module. The MSVC Community toolset has no command-line
coverage tool. On this machine OpenCppCoverage is not installed, so the step reports BLOCKED
and the QA report says "not measured". Install it with `choco install opencppcoverage` to get
real numbers.

### Performance tests

`nsx_bench` measures parser throughput, full file analysis, flow tracking, rule evaluation,
behaviour evaluation, SQLite flow inserts, HTML report generation, and peak working set.
It records the capture, packet count, compiler version and logical processor count.

## Manual test for native dialogs

The Windows common file dialogs are separate windows, so the in-app script mode cannot click
them. Run this procedure after a build:

1. Start `NetSentryX.exe`.
2. Click **Open PCAP (Ctrl+O)**. Select `samples\netsentry-demo.pcap`. Check that the
   Forensics page reports 52 packets and 11 alerts.
3. Click **Open PCAP** again and press Cancel. Check that the current analysis is unchanged.
4. Create a text file with a `.pcap` extension. Open it. Check that an error message appears
   and the application keeps running.
5. On the Packets page, click **Export visible**. Choose a folder and save the file. Open the
   saved file again with **Open PCAP** and check the packet count.
6. Click **Export Report**. Choose a folder. Check that three report files appear and the
   folder opens in Explorer.
7. On the Logs page, click **Open log folder**. Check that Explorer opens the log folder.

Record the result in the QA report. A dialog that cannot be automated is never reported as
an automated pass.

## Last recorded results

Release build, Windows 11 x64, MSVC 19.44:

```
[==========] 172 tests from 26 test suites ran.
[  PASSED  ] 172 tests.
```

AddressSanitizer with the dynamic CRT: 172 tests pass, 0 reports.
MSVC `/analyze` on `src/`: 0 project warnings.

Exact performance values are in `qa\performance.json`; they change with the machine and the
run, so this document does not repeat them.

## What is not covered

- Live Npcap capture: the driver is not installed on the test machine. The missing-driver state
  and offline operation are tested.
- Native file dialogs: Open PCAP, export folder and folder links are not clicked by automation.
  The manual procedure above covers them.
- Remote AI requests: they need an API key and network access. Local explanations are tested.
- Code coverage: no coverage tool is installed, so no percentage is claimed.
- Disk-full writes and log rotation are guarded in code but not exercised.
- A full fuzzing campaign was not run.
