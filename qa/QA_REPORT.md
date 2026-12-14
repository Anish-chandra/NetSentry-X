# NetSentry X QA Report

Generated: 2026-12-14 19:59:37  
Version: 1.4.0  
Machine: Windows Microsoft Windows NT 10.0.26300.0, 12th Gen Intel(R) Core(TM) i5-12450HX, 15.7 GB RAM  
Npcap runtime: not installed - live capture not tested

This report is generated from the JSON files that the automated run wrote. Every value below is a recorded result.

## Pipeline steps

| Step | Status | Seconds | Exit |
| --- | --- | --- | --- |
| environment | PASS | 0.13 | 0 |
| build | PASS | 6.48 | 0 |
| fixtures | PASS | 0.48 | 0 |
| unit_tests | PASS | 3.39 | 0 |
| integration_tests | PASS | 0.91 | 0 |
| security_tests | PASS | 0.66 | 0 |
| static_analysis | PASS | 3 | 0 |
| coverage | BLOCKED | 0.86 | 1 |
| sanitizer | PASS | 14.94 | 0 |
| ctest | PASS | 3.88 | 0 |
| export_verification | PASS | 0.1 | 0 |
| performance | PASS | 0.6 | 0 |
| gui_e2e | PASS | 55.93 | 0 |
| gui_interactions | PASS | 22.22 | 0 |
| release_package | PASS | 2.58 | 0 |
| clean_folder_test | PASS | 5.94 | 0 |
| report | PASS | 4.15 | 0 |

## Automated tests

- Test cases: 172
- Passed: 172
- Failed: 0
- Disabled: 0
- Duration: 3.33 s
- Suites: 26

## Performance

Capture: `D:\NetSentry X\tests\fixtures\large.pcap`, 5000 packets, MSVC 1944, 12 logical processors.
Peak working set: 18.6 MB.

| Measurement | Value | Unit | Elapsed ms |
| --- | --- | --- | --- |
| packet_parse | 5765948.6 | packets_per_second | 4.3 |
| file_analysis | 102388.9 | packets_per_second | 48.8 |
| file_analysis_megabytes | 5.7 | megabytes_per_second | 48.8 |
| flow_tracking | 6797264.8 | packets_per_second | 7.4 |
| rule_engine | 1706013.0 | packets_per_second | 29.3 |
| behaviour_engine | 1539769.2 | packets_per_second | 32.5 |
| database_flow_insert | 12348.1 | rows_per_second | 358.6 |
| report_html | 2789.8 | reports_per_second | 17.9 |

## GUI pages

Pages checked: 12, passed: 12, failed: 0, distinct frames: 12.

| Page | Result | Size | Mean | Colours | Baseline diff | Clean exit |
| --- | --- | --- | --- | --- | --- | --- |
| dashboard | PASS | 1482x903 | 31.8 | 102 | 0 | True |
| capture | PASS | 1482x903 | 32.3 | 143 | 0 | True |
| packets | PASS | 1482x903 | 31.6 | 172 | 0 | True |
| devices | PASS | 1482x903 | 28.5 | 74 | 0 | True |
| connections | PASS | 1482x903 | 32.8 | 185 | 0 | True |
| topology | PASS | 1482x903 | 20.8 | 80 | 0 | True |
| alerts | PASS | 1482x903 | 29.7 | 108 | 0 | True |
| behaviour | PASS | 1482x903 | 30.3 | 115 | 0 | True |
| forensics | PASS | 1482x903 | 31.1 | 126 | 0.16 | True |
| analytics | PASS | 1482x903 | 31.6 | 89 | 0 | True |
| settings | PASS | 1482x903 | 30 | 81 | 0 | True |
| logs | PASS | 1482x903 | 32.2 | 166 | 0.44 | True |

## GUI interactions

Real clicks and typed input through the Dear ImGui input path. Scenarios: 4, failed checks: 0.

| Scenario | Result | Seconds | Check | Detail |
| --- | --- | --- | --- | --- |
| alert filter, explain, acknowledge | PASS | 8 | process exits with code 0 | exit=0 |
| alert filter, explain, acknowledge | PASS | 8 | script reported success | ok=True |
| alert filter, explain, acknowledge | PASS | 8 | severity filter set to High and above | filter=3 |
| alert filter, explain, acknowledge | PASS | 8 | severity filter hides lower severities | visible=6 of 11 |
| alert filter, explain, acknowledge | PASS | 8 | alert row selection | selectedId=11 |
| alert filter, explain, acknowledge | PASS | 8 | local explanation produced | chars=471 |
| alert filter, explain, acknowledge | PASS | 8 | explanation uses local rules | source=local rules (offline) |
| alert filter, explain, acknowledge | PASS | 8 | alert acknowledged by the button | acked=1 |
| alert filter, explain, acknowledge | PASS | 8 | before state has all severities | visible=11 filter=0 |
| alert filter, explain, acknowledge | PASS | 8 | filtered state is smaller than before | 6 < 11 |
| alert filter, explain, acknowledge | PASS | 8 | acknowledgement screenshot | 1482x903 mean=32 colours=94 |
| packet search | PASS | 5.2 | process exits with code 0 | exit=0 |
| packet search | PASS | 5.2 | script reported success | ok=True |
| packet search | PASS | 5.2 | search text entered | filter='198.51.100' |
| packet search | PASS | 5.2 | search narrowed the packet list | visible=8 of 52 |
| packet search | PASS | 5.2 | search screenshot | 1482x903 mean=30 colours=61 |
| settings save | PASS | 5.5 | process exits with code 0 | exit=0 |
| settings save | PASS | 5.5 | script reported success | ok=True |
| settings save | PASS | 5.5 | checkbox changed the live setting | promiscuous=False |
| settings save | PASS | 5.5 | Save wrote config.json | onDisk=False |
| settings save | PASS | 5.5 | config.json exists on disk | D:\NetSentry X\qa\ci-data\config.json |
| settings save | PASS | 5.5 | settings screenshot | 1482x903 mean=29.7 colours=47 |
| settings restart persistence | PASS | 3.6 | process exits with code 0 | exit=0 |
| settings restart persistence | PASS | 3.6 | script reported success | ok=True |
| settings restart persistence | PASS | 3.6 | setting persisted after restart | promiscuous=False |
| settings restart persistence | PASS | 3.6 | disk value also false | onDisk=False |
| settings restart persistence | PASS | 3.6 | restart screenshot | 1482x903 mean=29.1 colours=45 |

## Sanitizer and static analysis

- AddressSanitizer: PASS, reports: 0, passed tests: 172, failed tests: 0
- MSVC /analyze on src/: PASS, project warnings: 0

## Code coverage

- Status: BLOCKED. OpenCppCoverage is not installed. Install it with: choco install opencppcoverage

## Export verification

```
PASS  capture analysis finished without error
packets=52 bytes=3701
alerts=11 devices=3 flows=47
PASS  packets were parsed
PASS  devices were identified
PASS  connections are visible after the capture ends
PASS  detection produced alerts
PASS  alert acknowledged
PASS  acknowledged flag is visible
PASS  local explanation names the rule
explanation: What happened: Periodic connection pattern (possible C2 beacon)

Why it was flagged: Periodic connections to 198.51.100....
PASS  HTML, JSON and CSV report written: 
PASS  report contains three files
  2026-12-14-17-59-57-report.html 12604 bytes
PASS  report file is not empty
  2026-12-14-17-59-57-report.json 18560 bytes
PASS  report file is not empty
  2026-12-14-17-59-57-report.csv 2078 bytes
PASS  report file is not empty
PASS  PCAP export written: 
export.pcap 4557 bytes
PASS  exported PCAP has data
database alerts=11 devices=3 flows=47
PASS  alerts persisted in SQLite
PASS  devices persisted in SQLite
PASS  all flows persisted in SQLite
RESULT PASS failures=0
```

## Release package

- ZIP: `D:\NetSentry X\dist\NetSentryX-1.4.0-win64.zip`
- Clean-folder launch and offline analysis: see the clean_folder_test step above.

## Limits and unverified items

- Live capture with Npcap is not tested on this machine. The driver is not installed.
- Native file dialogs (Open PCAP, export folder, folder links) are not clicked by automation. docs/TESTING.md records the manual procedure.
- Code coverage is not measured on this machine: OpenCppCoverage is not installed. Install it with: choco install opencppcoverage
- Remote AI explanations are not tested. They need an API key and network access.
- Heuristic behaviour findings are indicators, not proof of malicious activity.
