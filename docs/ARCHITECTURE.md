# Architecture

## Overview

NetSentry X is one Win32 process with several threads.
The user interface reads only thread-safe snapshots. Network work runs on its own threads.

```
 Npcap (wpcap.dll, loaded at run time)        .pcap / .pcapng file
              |                                      |
        CaptureEngine                        PcapFile reader
              |                                      |
              +------------ BoundedQueue ------------+
                                   |
                       parse worker threads (1..8)
                                   |
                             AnalysisHub
              +--------------------+--------------------+
              |                    |                    |
        DeviceTable          ConnectionTracker      RuleEngine
        BehaviorEngine           AlertStore        Fingerprint
              |                    |
              +------ SQLite (WAL) via DatabaseWriter
                                   |
                            UI snapshots (App.cpp)
```

## Modules

| Path | Purpose |
| --- | --- |
| `src/core` | Types, threads, logging, DPAPI secrets, JSON config |
| `src/net` | Npcap loader, interface list, capture engine, PCAP/PCAPNG reader and writer |
| `src/proto` | Packet and application protocol parsers, MD5 for JA3 |
| `src/intel` | Device table, connection tracker, OS fingerprint |
| `src/detect` | Rule engine and bounded alert store |
| `src/behavior` | Per-host baselines, spikes, beaconing, new destinations |
| `src/db` | SQLite schema and asynchronous writer |
| `src/ai` | Optional remote explanation, local fallback |
| `src/analyze` | Pipeline hub, session handling, exports |
| `src/analytics` | HTML, JSON and CSV report writers |
| `src/platform` | Win32 window, DirectX 11 device, ImGui backends |
| `src/ui` | Theme, dialogs, all 12 pages |

## User interface layer

`src/ui` is split into three parts.

| File | Role |
| --- | --- |
| `Theme.h` / `Theme.cpp` | The design system: palette, fonts, panels, pills, chips, glyphs, navigation button |
| `App.cpp` | The application shell and the 12 pages |
| `Dialogs.cpp` | Native file and folder dialogs, URL open |

`Application::frame()` builds the shell. It draws a full-window root, a 236 px
navigation rail with a hairline border, and the content region. `renderHeader()`
draws the page title, the page subtitle, the capture state, the capture controls
and the theme toggle. `renderPage()` puts the current page inside one scrolling
child with 20 px and 16 px padding, so every page shares the same margins.

`Theme::apply(dark, uiScale)` fills the palette and the ImGui style. The palette
members are ordinary variables, not compile-time constants, so one call site draws
both themes. Changing the theme or the UI scale in Settings applies immediately
and is written to `config.json`.

Icons are drawn with ImGui draw-list calls in `theme::glyph()`. There is no icon
font and no extra asset, so the executable stays self-contained.

Panels use explicit pixel heights that scale with the UI scale setting.
`panelBegin` with a height of 0 fills the remaining space of its parent, which is
used only where a page has one full-height panel.

## Threads

1. **Capture thread** reads packets from Npcap and pushes them into a bounded queue.
   A full queue drops the oldest packet and counts the drop.
2. **Parse workers** (1 to 8) take packets, parse them, and call `AnalysisHub::consume`.
   This updates devices, flows, rules, behaviour and the in-memory packet ring.
3. **File analysis thread** reads a capture file with the built-in reader.
   It uses the same parse path. Progress is reported through `FileAnalysisState`.
4. **Database writer** copies records into SQLite off the UI thread.
5. **AI worker** sends one HTTP request when the user asks for an explanation.
6. **UI thread** renders at the display rate and reads snapshots twice per second.

## Data flow rules

- The UI never parses or touches network data directly.
- `AnalysisHub` keeps recent packets in a ring limited by `ui.maxStoredPackets`.
- Every TCP/UDP flow is persisted once, including single-packet and short-lived flows.
  Each flow is written when it expires, or at the end of a session for flows that are still open.
- Open flows stay in memory after a session ends, so the Connections page and the report show them.
- Alerts are appended to memory and queued for SQLite. Acknowledgement updates the store and the database.

## Connection tracking

`ConnectionTracker` keys a flow on a sorted endpoint pair plus protocol, so both directions map
one entry. The client side comes from the SYN flag; without a handshake the well-known port and
then the address order decide it.

| Protocol | State | Idle limit |
| --- | --- | --- |
| TCP | `syn-sent`, `syn-received`, `established`, `fin-wait`, `closed`, `reset` | 300 s established, 30 s half-open, 15 s closed |
| UDP | `datagram` | 60 s |
| Other L4 | `datagram` | 60 s |

Bytes use the original on-wire length. Packet and byte counters are kept per direction.
Expiry runs at most once every two seconds. A capture session keeps its packet clock, so an old
file is not expired against the wall clock.

## Device identification

- Every observed source MAC and source IP is learned from normal traffic and ARP.
- DHCP options 12 and 60 give the hostname and vendor class.
- DHCP `chaddr` and `yiaddr` bind the client MAC to its offered address, even when only the
  server frame is in the capture.
- A DNS answer names the client that asked the question.
- The DHCP `0.0.0.0` and broadcast addresses are never stored as device addresses.

## Storage

SQLite database at `%LOCALAPPDATA%\NetSentryX\netsentry.db`.
The database uses write-ahead logging and a busy timeout.

Tables:

- `alerts` — id, time, rule, severity, title, detail, evidence, source, destination, acknowledged.
- `devices` — MAC key, hostname, vendor, OS guess, addresses, counters.
- `flows` — 5-tuple, protocol, state, counters.
- `sessions` — capture sessions with mode, source, start and end time, counters.

The schema is created on first start. `Retention: purge old records` removes old rows.

## Configuration

JSON at `%LOCALAPPDATA%\NetSentryX\config.json`.
It stores capture, detection, AI and UI settings. The AI key is stored as a DPAPI blob, never in clear text.
Detection settings include the behaviour thresholds: sigma, minimum volume, warm-up samples,
first-contact packet count, beacon sample count, beacon jitter limit and alert cooldown.
All values are clamped by `Config::normalize()`.

## Behaviour baselines

Each host keeps a running mean and variance of bytes per second (Welford). A spike alert needs
enough warm-up samples, a volume above the minimum, a score above the sigma threshold, and an
expired cooldown. The cooldown is per host and category. `reset()` keeps the previous session
summary so the next session can compare against it. `hosts()` also reports the network mean and
the host-to-network baseline ratio.

## UI layout

One fixed window: header bar, left navigation, content area, and toast messages.
The application sets its own DPI awareness, uses two fonts plus a mono font, and applies a dark or light palette.
There is no docking and no saved layout. The window is centered and kept inside the monitor work area.

## Data directory override

`Config::defaultDataDir()` first reads the `NSX_DATA_DIR` environment variable. If it is set, the
configuration, database and logs live there. Otherwise they use `%LOCALAPPDATA%\NetSentryX`.
The QA scripts set this variable so that automated runs never change the user's database.

## QA screenshot mode

The window has a test-only capture path. With `--shot=<file.bmp>` the application waits four
seconds after start, renders one frame, copies the swap-chain back buffer to a staging texture,
writes a 24-bit BMP and closes with exit code 0. The copy happens after the ImGui draw and before
`Present`, so it reads the real rendered frame. It does not use `PrintWindow`, the desktop
compositor, window focus or the screen. A locked or headless desktop gives the same result.
The normal application path is unchanged when `--shot` is absent.

## QA interaction mode

With `--ui-script=<file>` the application runs a small command list during normal rendering:
`click <widget>`, `type <text>`, `wait <ms>`, `dump <file>`, `shot <file>`. During layout each
tested widget records its screen rectangle. Before `ImGui::NewFrame()` the driver adds a mouse
position and button event, or character events, to the ImGui input queue. The widget sees the
same input path as a physical mouse and keyboard, so hit testing, focus and the real handler
run. `--ui-result=<file>` writes a JSON record of the steps and a state snapshot. The mode is
inactive unless the flag is present.

The state snapshot reads live values: packet filter text and visible count, alert filter,
selected alert, acknowledgement count and explanation, plus the in-memory settings and the
settings currently on disk. That lets the test prove that a Save click wrote the file and that
a second process loaded it.

## Test architecture

```
 nsx_fixtures      -> tests/fixtures/*.pcap + manifest.json
       |
 nsx_tests         -> unit + integration + fixture replay + reliability + security
       |
 nsx_verify        -> real pipeline on the sample, exports, SQLite counts
       |
 nsx_bench         -> measured throughput and peak memory
       |
 run_gui_tests     -> real exe, 12 pages, --shot frames, baselines
       |
 run_gui_interactions -> real clicks and typing, state dumps, screenshots
       |
 run_sanitizer     -> build-asan, all tests under AddressSanitizer
       |
 run_static_analysis -> build-analyze, MSVC /analyze on src/
       |
 run_coverage      -> OpenCppCoverage when installed, otherwise BLOCKED
       |
 run_full_qa       -> build, all of the above, package, clean-folder run, report
```

Each layer uses the production code. No test replaces the pipeline with a mock.

## Design decisions

- **Runtime Npcap loading.** `wpcap.dll` is loaded with `LoadLibraryW` and `GetProcAddress`.
  The program starts and analyses files when Npcap is not installed.
- **Own PCAP reader.** The offline reader checks every length field and rejects bad records.
  It does not depend on the Npcap driver.
- **Bounded state.** All maps, queues and logs have limits. Untrusted capture data cannot grow memory without bound.
- **Alert-only detection.** No rule changes host or network state.
- **Deterministic explanations.** Local explanations come from the rule data, so they work offline.
