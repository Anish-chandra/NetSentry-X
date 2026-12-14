# NetSentry X v1.4.0 - Final Report

Date: 2026-12-14
Final status: **PASS WITH ENVIRONMENT BLOCKERS**

---

## 1. Summary

I audited all of `src/`, fixed 8 real defects, and added 6 regression tests.
The test count grew from 166 to 172. The release build passes all 172 tests from 26 suites.
Three full QA pipelines ran in a row with 0 failed steps. One step is blocked: code coverage.
I built `dist/NetSentryX-1.4.0-win64.zip` and tested the app from a fresh extraction.
Live capture is still blocked because Npcap is not installed. The app does not install it.

## 2. Audit scope

- Layers read: core, net, capture, parse, detect, behavior, analyze, db, report, ai, ui.
- Cross-checks: thread safety, file writes, string conversion, error paths, resource handling.
- Tools used: `/analyze` (MSVC static analysis), AddressSanitizer, ctest, GUI automation,
  packaged-app runs.
- Result: 8 defects found. All are fixed and covered by a test.

## 3. Defects fixed

| ID | Area | Defect | Fix |
|----|------|--------|-----|
| BUG-1 | `core/Types.cpp` | Vendor OUI table had a junk entry, duplicate OUIs, and one OUI was lost. | Table cleaned; `0x001C4A` restored. |
| BUG-2 | `behavior/BehaviorEngine.cpp` | Anomaly read cursor was not moved back after entries were removed. | Cursor decremented by the removed count. |
| BUG-3 | `detect/Alert` | No way to read one alert by id. | Added `AlertStore::get(uint64_t, Alert&)`. |
| BUG-4 | `analyze/AnalysisHub.cpp` | New alert was read back with `snapshot(1)`, which can return the wrong alert under load. | Read back by alert id. |
| BUG-5 | `core/Config.cpp` | Config save was not atomic; a crash could truncate the file. | Write to `config.json.tmp`, then `MoveFileExW`. |
| BUG-6 | `net/Interfaces.cpp` | Off-by-one in wide-to-UTF-8 conversion. | New `wideToUtf8` helper. |
| BUG-7 | `ui/App.cpp` | Table and export used different packet filters. | One `currentPacketFilter()` for both. |
| BUG-8 | `ui/App.cpp`, `ai/AiAssistant.cpp` | AI failure text was lost; DPAPI failure could drop the key. | Failure kept in `last_`; on DPAPI failure the old key is kept. |

Details: `docs/ARCHITECTURE_AUDIT.md`, `docs/BUG_TRACKER.md`.

## 4. Test evidence

- Unit, integration, security: **172 tests, 0 failures** (`qa/unit.json`).
- New regression tests: `tests/test_audit.cpp`, 6 tests, all pass.
- Full pipeline: **17 steps, 0 failed, 1 blocked** (`qa/results.json`).
  - PASS: environment, build, fixtures, unit tests, integration tests, security tests,
    static analysis, sanitizer, ctest, export verification, performance, GUI E2E,
    GUI interactions, release package, clean folder test, report.
  - BLOCKED: coverage. OpenCppCoverage is not installed.
- MSVC `/analyze`: **0 project warnings**. Warnings from the compiler and spdlog are filtered by path.
- AddressSanitizer: **172 tests, 0 reports**.
- GUI: **12 of 12 pages** started and closed clean. **4 interaction scenarios, 21 checks, 0 failed**.
- Pipeline repeatability: 3 clean runs in a row (`qa/full-140-run2..4.log`).
  Run 1 had 1 failed step (static-analysis parser bug). I fixed the parser and did not rerun only that step.

## 5. Performance

Measured with `nsx_bench` on `large.pcap` (5,000 packets):

| Item | Result |
|------|--------|
| packet_parse | 5,765,948.6 pps |
| file_analysis | 102,388.9 pps (5.7 MB/s) |
| flow_tracking | 6,797,264.8 pps |
| rule_engine | 1,706,013.0 pps |
| behaviour_engine | 1,539,769.2 pps |
| db_flow_insert | 12,348.1 rows/s |
| report_html | 2,789.8 reports/s |
| Peak working set | 18.6 MB |

## 6. Release package

- File: `dist/NetSentryX-1.4.0-win64.zip`
- Size and SHA-256: read them from `dist/NetSentryX-1.4.0-win64.zip.sha256`.
  The ZIP changes when the packaging step runs, so this file does not store its own hash.
- Contents: 59 entries. No database, log, temp or config files. Docs show 172 tests.
- v1.3.0 files are kept unchanged.
- Fresh-extraction runs:
  - Packets script: ok, filter `198.51.100` kept 8 of 52 rows, exit 0.
  - Alerts script: 1 alert acked, explanation returned (471 chars).
  - Missing script: exit 4.
  - Settings save: promiscuous=False stayed set on disk after restart.

## 7. Blockers and limits

- **Live capture**: Npcap is not installed. The app does not install drivers. Capture is untested on real NICs.
- **Code coverage**: tool not installed. The step returns BLOCKED, not PASS.
- **Remote AI**: needs an API key and network. Only the failure path is tested.
- **CI**: the folder is now a Git repository with one commit. GitHub Actions has no runner on this machine, so I ran the 13 steps of `windows-ci.yml` by hand here. All 13 passed. The workflow itself has not run on GitHub.
- **Not automated**: native file dialogs, disk-full, log rotation. These are documented in `docs/TESTING.md`.

## 8. Next steps

1. Install Npcap and run one live-capture pass.
2. Install OpenCppCoverage and run the coverage step.
3. Add an AI API key to test the success path.
4. Push the repository, so the Windows CI workflow runs on GitHub.
