# Bug tracker - NetSentry X 1.5.0

Fixed defects have a regression test, a scripted run or a log line as evidence.
The test names are GoogleTest filters in `nsx_tests`.

## Open defects

| ID | Area | Defect | Status | Evidence needed |
| --- | --- | --- | --- | --- |
| HOSTED-GUI-1 | GitHub Actions GUI step | All 12 screenshot comparisons failed in hosted run 49355856974 while build and unit tests passed | OPEN - not verified on the runner. PR #3 (display step) is still open and unmerged; its step is cherry-picked onto `feature/project-completion-audit`. See `docs/CI_VALIDATION_REPORT.md` | The run log plus the `gui-screenshots` artifact from the first hosted run of the feature branch. The local causes below are fixed; the hosted result still needs the owner's eyes. |

## Fixed after 1.5.0 (hosted GUI failure work)

| ID | Area | Defect | Root cause | Fix | Evidence |
| --- | --- | --- | --- | --- | --- |
| GUI-1 | `platform/Window.cpp` | In `--shot` mode the window start size was the full window size, then clamped to the monitor work area. A 1024x768-class runner work area shrinks the client area, so the frame no longer matches the 1482x903 baselines | `CreateWindowExW(..., 1500, 950)` then `SetWindowPos` clamp to `workW-16 x workH-16` | `--shot` mode detects the argument, requests a fixed client area of 1482x903 with `AdjustWindowRectEx` and skips the clamp. Normal mode is unchanged | Log line `QA screenshot mode: fixed window client size 1482x903`; local GUI run 12/12 twice |
| GUI-2 | `scripts/run_gui_tests.ps1` | The data folder kept the user's last theme. A light theme inverts every pixel (mean about 250, diff about 217) and fails all pages | `qa/data/config.json` persisted `darkTheme:false` | The test writes `{"ui":{"darkTheme":true,"uiScale":1.0}}` into its own temp data folder. Product default is unchanged | Local GUI runs green after the pin; red before it |
| GUI-3 | `src/ui/Theme.cpp` | A missing `segoeui.ttf` silently changed every glyph size | Fallback to the ImGui default font with no record | Each fallback now logs a warning naming the missing font | `qa/data/logs/netsentry.log` |
| GUI-4 | `scripts/run_gui_tests.ps1` | A fast retry reused the same BMP path while the previous process held it, so the app exited in about a second with no screenshot | One fixed output path per page | Attempt 2 writes `nsx-<page>-attempt2.bmp`; the result records DPI, window size, baseline size and the attempt | Two clean local runs, `attempts=1` on all pages |

## Fixed in 1.4.0

| ID | Area | Defect | Root cause | Fix | Regression test |
| --- | --- | --- | --- | --- | --- |
| BUG-1 | `core/Types.cpp` | Vendor table held a junk entry with a null name and three duplicate OUIs, so one prefix could never be reached | Table copied by hand over several releases | Removed the junk entry and the duplicates; each OUI appears once | `Audit.VendorTableEntriesAreWellFormed` |
| BUG-2 | `behavior/BehaviorEngine.cpp` | When the anomaly list reached its 1000-entry cap, the newest anomaly was never collected, so a real behaviour alert could be lost | The read cursor was clamped after the erase instead of moved back by the removed count | Cursor moves back by the number of erased entries | `Audit.AnomalyCursorKeepsEveryNewAnomaly` |
| BUG-3 | `analyze/AnalysisHub.cpp`, `detect/Alert.*` | A stored alert was read back with `snapshot(1)`. With several parse workers, another thread could add an alert first, so SQLite could receive the wrong alert fields | No read-by-id call existed | Added `AlertStore::get(id, out)`; the hub uses it | `Audit.AlertStoreReadsAlertById`, `Audit.AlertStoreIsSafeForConcurrentWriters` |
| BUG-4 | `core/Config.cpp` | `save()` truncated `config.json` before writing. A crash or a full disk could leave an unreadable file and lose the settings | Plain `ofstream` on the target file | Write `config.json.tmp`, flush, then `MoveFileExW` with replace; delete the temp file on failure | `Audit.ConfigSaveIsAtomicAndLeavesNoTempFile` |
| BUG-5 | `ai/AiAssistant.cpp`, `src/ui/App.cpp` | A failed remote AI request was not stored. The window kept "Waiting for the AI endpoint..." or an older successful answer, so a failure looked like a slow success | Only the `ok` path wrote `last_` | The failure result is stored and shown as "AI request failed: ..." | `Audit.AiFailureIsReported` |
| BUG-6 | `src/ui/App.cpp` | If DPAPI failed while saving a new API key, an empty protected value replaced the saved key without a message | Return value of `secrets::protect` was not checked | Empty result keeps the old key and shows an error message | Covered by the settings save path and `Audit.AiFailureIsReported` setup |
| BUG-7 | `src/ui/App.cpp` | "Export visible" ignored the app-protocol filter, so the exported capture did not match the packet table | The filter was built twice, with different fields | One `currentPacketFilter()` builder for the table, the count and the export | Manual check with the GUI script; logic is one function |
| BUG-8 | `net/Interfaces.cpp` | Adapter name conversion wrote the terminating null one byte past the string body | Buffer was sized `n-1` but the call wrote `n` bytes | Convert into an `n`-byte buffer, then drop the null | Covered by every interface enumeration run (startup, QA) |

## Environment blockers (not defects)

| Item | Status | Reason |
| --- | --- | --- |
| Live capture | BLOCKED | Npcap driver not installed, and it was not installed during QA |
| Code coverage | BLOCKED | OpenCppCoverage not installed |
| Remote AI success path | NOT TESTED | Needs an API key and network access |
| Native dialogs | NOT TESTED | Automation cannot drive Win32 common dialogs |
| Hosted GitHub Actions | BLOCKED | Private repository: the API returns 404 without a token, and `gh` is not installed. Only the owner can read the run page |
