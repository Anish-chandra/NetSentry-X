# Architecture audit - NetSentry X 1.5.0

This audit reads the whole source tree and checks the important claims against the
code, the tests and the recorded QA runs. It does not trust earlier reports.
It carries forward the 1.4.0 audit and adds the 1.5.0 interface layer.

## Scope and method

- Every file in `src/` was read: core, net, proto, intel, detect, behavior,
  forensics, analytics, db, ai, analyze, platform and ui.
- Every test file and the fixture generator were read.
- `CMakeLists.txt`, the QA scripts and the release scripts were read.
- Findings were reproduced with a unit test, a scripted GUI run or a real build.
  A claim without a reproduction is not in this document as a pass.

Toolchain: MSVC 19.44 (v143), Windows SDK 10.0.26100, CMake 3.24+,
Release and Debug, AddressSanitizer build, MSVC `/analyze`.

## Layer review

| Layer | Result | Evidence |
| --- | --- | --- |
| Startup and shutdown | OK | `Application::run` / `shutdown`; double shutdown is safe; DB closes after the hub stops its writer |
| Threads | OK with one limit | Parse workers, capture thread, DB writer, file thread. Queues are bounded. One AI worker joins on the UI thread (see BUG-7) |
| Packet capture | BLOCKED live | Npcap is not installed; offline path is fully tested |
| Parsers | OK | 46 protocol tests plus fixture replay; ASan clean |
| Link types | OK | Ethernet, VLAN (single and double), NULL (both byte orders), raw IP, Linux SLL, unknown |
| Flow tracking | OK | Directions, TCP states, expiry, eviction, finished history |
| Device table | OK | DHCP, ARP, DNS names, MAC change detection, 8-address cap |
| Detection rules | OK | Each rule has a test; cooldown and dedup are covered |
| Behaviour engine | Fixed | Anomaly read cursor lost the newest item at the 1000-entry cap (BUG-2) |
| Alert store | Fixed | Id lookup added; parallel writers no longer mix ids (BUG-3) |
| SQLite | OK | Schema, WAL, migration failure close, restart persistence, concurrent access |
| Exports | OK | HTML, JSON, CSV, PCAP; escaping, order, name collisions, empty-result removal |
| Config | Fixed | Save is atomic now (BUG-4) |
| Secrets | OK | DPAPI protected, wiped after use; failure is now reported (BUG-6) |
| AI | Fixed | Failure result is published, so the window shows the error (BUG-5) |
| GUI | OK | 12 pages, 4 scripted interaction scenarios, real widget input path |
| Packaging | OK | Clean-folder launch, packaged interaction run |

## Resource and safety review

- Memory: ASan reports 0 findings over 172 tests. Every container has a cap:
  packets 4000 and 64 MB, flows 20000, alerts 5000, anomalies 1000, devices and
  hosts capped, capture queue bounded.
- Integer and length checks: pcap and pcapng record lengths, IPv4/IPv6 lengths,
  TCP data offset, DNS label and pointer bounds, TLS extension bounds.
- Concurrency: `AlertStore`, `RuleEngine`, `BehaviorEngine`, `ConnectionTracker`,
  `DeviceTable`, `Database` and `AnalysisHub` use one mutex each. No lock order
  cycle exists: no function holds two of these mutexes at the same time, except
  `AnalysisHub` which copies settings under `settingsMu_` and then takes `mu_`
  in a separate block.
- File output: report and config writes check the stream; the config write is now
  replace-by-rename, so a failure leaves the old file in place.

## Interface layer (1.5.0)

| Part | Result | Evidence |
| --- | --- | --- |
| Design system (`src/ui/Theme.*`) | OK | One palette for light and dark, shared panels, pills, chips, 18 drawn glyphs; 12 page screenshots in both themes |
| Shell (`src/ui/App.cpp`) | OK | 236 px rail, header with capture state and theme toggle; QA ids `nav.*`, `alerts.*`, `packets.search`, `settings.*` preserved |
| Fonts | PARTIAL | Segoe UI and Consola load from `C:\\Windows\\Fonts`; a missing font falls back to the ImGui default and is now logged (`Theme.cpp`)
| Screenshot size | Fixed in 1.5.x | `--shot` mode pins a 1482x903 client area, so a small runner work area cannot shrink the frame (`platform/Window.cpp`)

## Gaps that stay open

1. Live capture: Npcap is not installed. No driver was installed.
2. Code coverage: OpenCppCoverage is not installed. The script reports BLOCKED.
3. Remote AI: needs an API key and network access. Only the failure path is tested.
4. Native file dialogs: not clicked by automation. `docs/TESTING.md` has the
   manual steps.
5. Disk-full and log rotation: not tested.
6. Hosted CI: the workflow runs on GitHub, but this machine cannot read the private
   repository's Actions pages (the API returns 404 without a token and `gh` is not
   installed). The hosted GUI result is therefore a blocker until the owner reads
   the run page. See `docs/GITHUB_READINESS_REPORT.md`.
