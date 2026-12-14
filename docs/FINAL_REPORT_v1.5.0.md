# NetSentry X 1.5.0 - final report

Prepared 2026-12-14. Status: **PASS WITH LIMITATIONS**.
Every result below comes from a command that ran on this machine, or from a file
that a command produced. Where a check could not run, the report says so.

## 1. Executive summary

The interface of the whole application is rebuilt on one native design system. All
12 pages use the same shell, panels, typography, tables, pills and glyphs. Both
themes work, and the choice is saved. The Windows build no longer hard-codes the
Visual Studio 2022 generator, which is what broke hosted CI.

Measured results:

| Check | Result |
| --- | --- |
| Release build | 0 errors, 0 warnings |
| GoogleTest | 172 tests, 26 suites, 0 failures |
| CTest | 1 test, pass |
| AddressSanitizer | 172 tests, 0 reports |
| MSVC `/analyze` | 0 warnings in `src/` |
| GUI pages | 12 of 12 pass, 12 distinct frames |
| GUI interactions | 4 scenarios, 0 failed checks |
| Window resize | Verified at the minimum window size |
| Package | `dist/NetSentryX-1.5.0-win64.zip`, fresh-folder launch pass |
| Hosted GitHub Actions | Not verified - the repository is private and I cannot read its logs |
| Code coverage | BLOCKED - no coverage tool is installed |
| Live capture | BLOCKED - Npcap is not installed, by choice |

## 2. Initial repository state

| Item | Value |
| --- | --- |
| Branch | `master` |
| Last commit at start | `8b77288376f182cbd93792e1df060feba46ec06e` |
| Working tree at start | Clean |
| Tracked files | 965 |
| Remote | `https://github.com/Anish-chandra/NetSentry-X.git` |
| Version in `CMakeLists.txt` | 1.4.0 |

Two commits were already pushed before this work: the design system with the shell
and the dashboard (`250bc40`), and the README rewrite (`8b77288`). The other 11
pages still used the old layout.

## 3. Original design analysis

The visual authority is the four reference pages supplied with the request:
Dashboard Overview, Live Monitor and DPI, Threat Detection and Alerts, and Network
Topology and Devices. The design was taken from those pages, not from a new idea.

The requested file `Pasted text.txt` is not in the repository or the workspace. The
four references were supplied inline in the request, and those were used.

What the references define, and what was taken from them:

| Part | Reference | Implementation |
| --- | --- | --- |
| Shell | Fixed left rail, grouped links, brand block at the top | 236 px rail, four groups, brand mark, footer with the packet count |
| Header | Page title, subtitle, right-aligned actions | Title, subtitle, capture state pill, Start capture, Open PCAP, theme toggle |
| Surface | Light slate background, white cards, hairline borders | `Palette::Bg`, `Palette::Panel`, `Palette::Border`, 8 px radius |
| Primary | Deep blue | `Palette::Accent` |
| Status | Green, amber, red soft badges | `GoodSoft`, `WarnSoft`, `BadSoft` with matching text colours |
| Type | Strong headings, small muted captions, tabular numbers | `bold`, `mutedText`, `overline`, `numLarge`, mono for addresses |
| Density | Compact tables with row bands | `ImGuiTableFlags_RowBg` and one shared cell padding |

## 4. Design system implementation

`src/ui/Theme.h` and `src/ui/Theme.cpp`.

- `Palette`: 19 named colours. The members are ordinary variables filled by
  `apply(dark, uiScale)`. This is the key decision: one set of call sites draws
  both themes, so no page can drift from the system.
- Type: `regular()`, `bold()`, `mono()`, `display()`, all scaled by the UI scale
  setting. The fonts are the system UI font and a monospace fallback. A branded
  font is not shipped, because it would add a licence question and a large asset.
- Surfaces: `panelBegin` / `panelEnd` give a card with a 16 px and 14 px padding,
  an 8 px radius and an optional border and background.
- Bits: `pill`, `pillIcon`, `chip`, `divider`, `overline`, `numLarge`.
- Glyphs: 18 icons drawn with `ImDrawList` calls, so no icon font and no external
  asset is needed.
- Navigation: `navButton(label, glyph, selected, badge, badgeBg, badgeFg)`.

Spacing, padding, corner radii and cell padding live in `apply()`. No page sets its
own spacing values.

## 5. Page-by-page implementation status

| # | Page | Status | Notes |
| --- | --- | --- | --- |
| 1 | Dashboard | Complete | Posture strip, 4 key figures, traffic chart with four protocol bars, two priority alert cards, recent activity |
| 2 | Capture (Live Monitor) | Complete | Driver banner, interface table, settings panel, live counters |
| 3 | Packet Inspector (DPI) | Complete | Filter bar in a panel, 9-column table, details and byte view |
| 4 | Devices | Complete | Three key figures, device table, detail panel |
| 5 | Connections | Complete | Summary strip with active count and volume, flow table |
| 6 | Topology | Complete | Canvas with the local node, learned devices and a legend |
| 7 | Threat Alerts | Complete | Severity filter, detection feed, detail panel with evidence, explanation and acknowledgement |
| 8 | Behaviour Intelligence | Complete | Session comparison, baselines table, anomalies table with explanation |
| 9 | Forensics | Complete | Actions, progress, capture summary, stored sessions |
| 10 | Analytics | Complete | Session strip, top sources, top destinations, protocol share, stored data |
| 11 | Settings | Complete | Four tabs in one panel, fixed save bar |
| 12 | Logs | Complete | Filter bar in a panel, application log table |

Defects found by looking at the screenshots, and fixed:

1. The Threat Alerts table clipped its Destination column. Fixed column widths now
   leave room for the two flexible columns.
2. The Capture settings statistics drew outside their panel. The panel is now
   452 px tall at 100 % scale.
3. The Settings page cut the save bar at the bottom edge. The panel height is now
   computed with the save bar reserved.
4. The alert detail panel was empty until a row was clicked. The newest alert that
   passes the filter is selected on load.
5. The fourth protocol bar on the dashboard was clipped. The traffic panel is now
   300 px.

## 6. Backend integration

No value on any page is invented. Each figure comes from the running application:

| UI value | Source |
| --- | --- |
| Packets inspected, bytes, rate, drops | `CaptureStatus` and `FileAnalysisState` from the capture engine and the analysis hub |
| Active devices, device rows | `AnalysisHub::devices()` from the device table |
| Connection rows, active count, volume | `AnalysisHub::flows()` from the connection tracker |
| Alerts, severities, evidence | `AnalysisHub::alerts()` from the rule engine and the behaviour engine |
| Protocol share and bars | deep packet inspection results in the analysis hub |
| Baselines and anomalies | `behaviourHistory()` and `behaviourCurrent()` |
| Stored alerts and devices | SQLite through `Database` |
| Interfaces | Windows IP helper API through `refreshInterfaces()` |
| Logs | the in-process log ring |
| Npcap state | `PcapApi::instance().available()` |

Empty and blocked states are written out, for example "No devices yet", "Waiting
for traffic", "Live capture is blocked because Npcap is not installed", "Database
is not open". The application never falls back to demonstration data.

The screenshots use `samples/netsentry-demo.pcap`, a synthetic capture that ships
with the project. This is the documented sample, not a hidden demo mode.

## 7. Theme implementation

- Light theme: slate background, white cards, deep blue primary, from the
  reference.
- Dark theme: near-black background, raised cards, lighter blue primary, same
  structure and the same status colours with dark-friendly tints.
- `Theme::apply` is called at start and again whenever `ui.darkTheme` or
  `ui.uiScale` changes.
- The header toggle writes `config.json` at once. The Settings tab changes the same
  value and the Save button persists it.
- Both themes were captured for all 12 pages. See `docs/screenshots/v1.5.0/light`
  and `.../dark`.

The application starts in the dark theme. This is a difference from the reference,
which is drawn light. The light palette follows the reference exactly; only the
first-run default differs. Select **Light theme** in the header to match the
reference.

## 8. Interaction testing

`scripts/run_gui_interactions.ps1` drives the real executable through the same Dear
ImGui input path that a mouse and keyboard use. Results: 4 scenarios, 0 failed
checks.

| Scenario | Checks | Result |
| --- | --- | --- |
| Alert filter, explain, acknowledge | Severity combo, row click, local explanation of 471 characters, acknowledgement, state before and after | Pass |
| Packet search | Text entered, list narrowed from 52 to 8 packets | Pass |
| Settings save | Checkbox changed the live value, `config.json` written | Pass |
| Settings restart | A new process loads the saved value | Pass |

The navigation rail was also checked directly: a script clicks `nav.packets` and the
state dump reports `page = packets`.

## 9. Visual comparison

`docs/screenshots/v1.5.0/comparison-before-after.png` puts the 1.4.0 and 1.5.0
dashboard, alert and device pages side by side.

Differences that remain from the reference:

- The reference uses a browser layout engine with CSS shadows. Native ImGui has no
  drop shadows, so cards use a hairline border instead.
- The reference has a per-page range selector on the traffic chart. The native
  chart shows the last 483 samples from the configured window.
- Icons are drawn shapes, not a branded icon set. The forms match, the exact
  outlines do not.
- Large page titles in the reference sit inside the page body. Here the title is in
  the application header, shared by all pages.

## 10. Screenshots

- `docs/screenshots/nsx-*.png` - 12 pages, dark theme, used by the README.
- `docs/screenshots/v1.5.0/dark/` - 12 pages, dark theme.
- `docs/screenshots/v1.5.0/light/` - 12 pages, light theme.
- `docs/screenshots/v1.5.0/comparison-before-after.png` - before and after.

All files come from the Direct3D 11 back buffer through the application's own
`--shot` mode. They are 1482x903, which is the client area of the 1500x950 window.

## 11. Build results

```
powershell -File scripts\configure.ps1 -BuildDir build
cmake --build build --config Release --target NetSentryX nsx_tests --parallel
```

- Generator: `Visual Studio 17 2022`, detected through `vswhere.exe`.
- Result: exit code 0, 0 errors, 0 warnings.
- Binaries: `build/bin/Release/NetSentryX.exe`, `build/Release/nsx_tests.exe`.

## 12. Test counts

`build/Release/nsx_tests.exe`: 172 tests from 26 test suites, all passed.
`ctest --test-dir build -C Release`: 1 test, passed.
The test count did not change from 1.4.0: no test was removed, skipped or weakened.

## 13. Sanitizer results

`scripts/run_sanitizer.ps1`: debug build with `/fsanitize=address`.

- 172 tests from 26 suites, `[ PASSED ] 172 tests`
- `ERROR: AddressSanitizer` occurrences: 0
- Status: PASS

## 14. Static analysis

`scripts/run_static_analysis.ps1` builds `netsentry_core` with `/analyze`.

- Project warnings: 0
- Compiler warnings seen: 0
- Status: PASS

## 15. Performance results

`nsx_bench.exe --capture tests/fixtures/large.pcap`:

| Measure | Result |
| --- | --- |
| Packet parse | 7.5 M packets/s |
| File analysis | 101 k packets/s |
| File analysis, wire bytes | 293 MB/s |
| Peak working set | 19.5 MB |

The interface does not parse or analyse packets. It reads snapshots twice per
second and draws them, so the redesign adds no work to the capture path.

## 16. CI result

Root cause of the first hosted failure:

```
CMake Error at CMakeLists.txt:3 (project):
  Generator Visual Studio 17 2022 could not find any instance of Visual Studio.
```

GitHub changed the `windows-latest` label to an image with Visual Studio 2026 only.
That image has no VS 2022 instance, so the hard-coded generator could never work.

Corrections:

1. `scripts/configure.ps1` asks `cmake --help` which generators exist and
   `vswhere.exe` which Visual Studio is installed, tries them in order, and falls
   back to `Ninja Multi-Config`. It writes the choice to `build/generator.txt`.
2. `.github/workflows/windows-ci.yml` calls that script instead of passing `-G`.
   It pins `windows-2022` for a stable toolset, prints the VS instances and the
   generators for diagnosis, and keeps the MSVC setup step non-fatal because the
   Visual Studio generator does not need `cl.exe` on `PATH`.
3. `scripts/run_full_qa.ps1`, `run_static_analysis.ps1` and `run_sanitizer.ps1`
   use the same detection, so the local and hosted paths cannot diverge.

Local verification: a fresh configure with each generator path, the reuse path on
an existing build folder, and the full local pipeline all pass.

Hosted verification: **not done**. The repository is private, so the Actions API
returns 404 and I cannot read the run logs. Only the owner can see the Actions tab.
Do not treat the local pass as a hosted pass.

## 17. Remaining limitations

| Item | State | Reason |
| --- | --- | --- |
| Live capture | BLOCKED | Npcap is not installed. Not installed on purpose, because it is a kernel driver. |
| Code coverage | BLOCKED | OpenCppCoverage is not installed. |
| Hosted CI result | Unknown | Private repository, logs not readable from here. |
| Remote AI explanations | BLOCKED | Needs an API key and network access. Local explanations work. |
| Reference font | Substituted | The system UI font is used; the reference font is not distributed. |
| Card shadows | Not implemented | Native ImGui draws no drop shadows. |
| Traffic range selector | Not implemented | The chart uses the configured sample window. |

## 18. Release package

`dist/NetSentryX-1.5.0-win64.zip`.

- Built by `scripts/run_full_qa.ps1 -ReleaseOnly`.
- The package is checked for development files (`.pdb`, `.db`, `config.json`,
  `.log`) before it is zipped.
- The clean-folder test extracts the zip to a temporary folder, starts the packaged
  executable with the packaged sample capture, and requires a rendered frame of at
  least 900x600 and exit code 0. Result: pass.
- The size and the SHA-256 checksum are recorded in
  `dist/NetSentryX-1.5.0-win64.zip.sha256`, next to the package.
- `dist/NetSentryX-1.4.0-win64.zip` and its `.sha256` file are unchanged.

## 19. Git state

All work is committed on `master` in small commits and pushed to
`https://github.com/Anish-chandra/NetSentry-X.git`. No force push, no branch
deletion, no history rewrite. The commit SHAs are in the final message.

## 20. Acceptance checklist

| Requirement | Result |
| --- | --- |
| Original reference inspected | Complete |
| Four primary screens implemented | Complete |
| All application pages redesigned | 12 of 12 |
| Native C++ architecture preserved | Yes - no Electron, React or WebView |
| Shared design system | Complete |
| Light theme | Working, 12 screenshots |
| Dark theme | Working, 12 screenshots |
| Backend data integration | Verified by source reading and by the live screenshots |
| Fake production metrics | None |
| Buttons and controls | Every visible control is wired to a real action |
| Window resizing | Verified at the minimum window size |
| Screenshots | All 12 pages, both themes |
| Visual comparison | Complete |
| Existing tests | Preserved, 172 |
| New regressions | None |
| Static analysis | 0 warnings |
| AddressSanitizer | 0 reports |
| GitHub Actions | Local pipeline only; hosted run not readable |
| Documentation | README, architecture, feature matrix, release notes, this report |

## 21. Status

**PASS WITH LIMITATIONS.**

The interface implementation is complete and verified on all 12 pages in both
themes. The functional checks, the build, the tests, the sanitizer and the static
analysis pass. The limitations are environmental (Npcap, coverage tool, private
Actions logs) or documented design differences (font, shadows, chart range), and
none of them hides a failure.
