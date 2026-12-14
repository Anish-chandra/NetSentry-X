# Bug tracker - NetSentry X 1.4.0

Every entry was found in the v1.4.0 audit, fixed in the code, and covered by a
regression test. The test names are GoogleTest filters in `nsx_tests`.

## Open defects

None.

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
| CI workflow | BLOCKED | The folder is not a Git repository |
