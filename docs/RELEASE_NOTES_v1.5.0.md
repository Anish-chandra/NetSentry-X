# NetSentry X 1.5.0 - release notes

Released 2026-12-14. This release replaces the interface of the whole application
and repairs the Windows build pipeline. The detection engine, the parsers, the
database and the file formats do not change.

## Highlights

- One native design system for the shell and all 12 pages.
- Light and dark themes, both complete, saved across restarts.
- Dashboard built from live data: posture, four key figures, traffic chart,
  protocol share, priority alerts and recent activity.
- A detected CMake generator, so the build works with Visual Studio 2022 and
  Visual Studio 2026.

## New design system

`src/ui/Theme.h` and `src/ui/Theme.cpp` hold the whole visual language:

| Part | What it gives |
| --- | --- |
| Palette | 19 named colours, filled by `apply()` for the active theme |
| Typography | regular, bold, mono and display fonts, scaled by the UI scale setting |
| Surfaces | `panelBegin` / `panelEnd` cards with an 8 px radius and a hairline border |
| Bits | `pill`, `pillIcon`, `chip`, `divider`, `overline`, `numLarge` |
| Icons | 18 vector glyphs drawn with ImGui draw calls, so no icon font is needed |
| Navigation | `navButton` with a group, a glyph, a selected state and an optional count |

The palette members are plain variables, not compile-time constants. That is what
lets one set of call sites draw a light card on a light page and a dark card on a
dark page.

## Pages

All 12 pages use the same shell: a 236 px navigation rail, a header with the page
title and subtitle, the capture state, the capture controls and a theme toggle.

| Page | What is on it |
| --- | --- |
| Dashboard | Posture strip, 4 key figures, traffic chart with protocol share, priority alert cards, recent activity |
| Capture | Driver state banner, interface table, capture settings, live counters |
| Packet inspector | Filter bar, packet table, protocol layers, byte view |
| Devices | Key figures, device table, device detail panel |
| Connections | Summary strip, flow table |
| Topology | Canvas with the local node and learned devices, legend |
| Threat alerts | Severity filter, detection feed, detail panel with evidence and acknowledgement |
| Behaviour | Session comparison, per-host baselines, anomalies |
| Forensics | Actions, analyse progress, capture summary, stored sessions |
| Analytics | Session totals, top sources, top destinations, protocol share, stored data |
| Settings | Four tabs in one panel, fixed save bar |
| Logs | Filter bar, application log |

## Themes

The reference design is a light slate surface with a deep blue primary colour. The
dark theme keeps the same structure with a near-black surface and a lighter blue.
The choice is stored in `config.json` under `ui.darkTheme` and is applied at start.

The application starts in the dark theme. Select **Light theme** in the header to
use the reference light palette. The choice is saved immediately.

## Backend data

Every value on every page comes from the running application:

- packet and byte counts from the capture engine and the analysis hub
- devices and flows from the device table and the connection tracker
- alerts from the rule engine and the behaviour engine
- protocol share from the deep packet inspection results
- database counts from SQLite
- interface list from the Windows IP helper API

No page shows a demonstration value. When there is no data the page says so, for
example "No devices yet" or "Live capture is blocked because Npcap is not installed".

## Fixed

- Windows CI failed at configure time with `Generator Visual Studio 17 2022 could
  not find any instance of Visual Studio`, because the hosted image now ships
  Visual Studio 2026 only. `scripts/configure.ps1` now asks `vswhere.exe` which
  Visual Studio is installed and picks the matching generator, with
  `Ninja Multi-Config` as the fallback.
- `scripts/run_sanitizer.ps1` searched only the Visual Studio 2022 folder for the
  AddressSanitizer DLL, and treated any warning on stderr as a fatal error. It now
  searches every installed version and reports the real result.
- `scripts/run_gui_tests.ps1` recorded an empty `errors` field for a failed page,
  so no reason was visible. It now records the reasons and retries a blank frame
  once.
- `scripts/run_full_qa.ps1` failed its report step when no package was built.
- The Threat Alerts table clipped its last column.
- The alert detail panel was empty until a row was clicked.
- The Capture page statistics could draw outside their panel.

## Compatibility

- Windows 10 or Windows 11, x64.
- Npcap is optional. Without it, live capture is unavailable and the page says so.
  Offline PCAP and PCAPNG analysis works without Npcap.
- Settings and the database from 1.4.0 load without change.

## Verification

See `docs/FINAL_REPORT_v1.5.0.md` for the measured results, and
`qa/QA_REPORT.md` for the generated QA record.
