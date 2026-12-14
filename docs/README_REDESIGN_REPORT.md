# README redesign report

Updated 2026-12-15 on `feature/project-completion-audit`: the README gained a table of contents
with anchor links, a "How deep packet inspection works" section, a collapsible rule table,
 an Npcap/live-capture section and an example workflow. The hero GIF and screenshots are
 unchanged. GitHub rendering is still **not verified from here** (private repository, API 404).

## Animated hero

| Item | Value |
| --- | --- |
| Path | `docs/assets/netsentry-hero.gif` |
| Size | 1200x420, 48 frames, 689 KiB, loops forever |
| Generator | `scripts/make_hero_gif.py` (Pillow; original artwork, no external images or logos) |
| Content | Dark navy background, blue/cyan network nodes and edges, packets travelling between nodes with trails, a scan sweep, node pulse, and a centre card reading "NetSentry X" / "Network Visibility - Deep Packet Inspection - Threat Intelligence" |
| Fonts | Segoe UI / Segoe UI Semibold from `C:\Windows\Fonts`, with the Pillow default font as fallback |
| GitHub rendering | **Not verified on GitHub** (private repository, no token). The file is a standard animated GIF (`is_animated=True`, 48 frames) referenced with a plain `<img>` tag, which GitHub renders. The owner should open the pushed README once to confirm |

Regenerate with: `python scripts\make_hero_gif.py`.

## What changed in README.md

- Hero GIF, title, tagline and badges (CI status, version 1.5.0, platform, C++20, licence state).
- A **Status** table that states the version, the local test evidence, the blocked hosted read,
  the blocked live capture and coverage, and the missing licence — including the hosted GUI
  failure in run `49355856974`, in plain words.
- Real screenshots (dashboard large; capture, alerts, devices, topology in a table; the rest in a
  collapsible section), plus the light-theme set linked by path.
- Why the project exists, key features split into implemented / partial / experimental / not available,
  the technology stack, and a Mermaid architecture diagram.
- Installation with the current `NetSentryX-1.5.0-win64.zip` name and a checksum step.
- Build instructions using the detected CMake generator.
- Usage examples, testing evidence with the honest limits, security and privacy rules,
  limitations, a revised roadmap, contributing and licence sections, and documentation links.

## Stale statements removed

| Old statement | Correction |
| --- | --- |
| "Version 1.4.0 is the current release. The v1.5.0 work is in progress" | Version 1.5.0 is current (`CMakeLists.txt`); the package in `dist/` is the 1.5.0 zip |
| Roadmap: "Version 1.5.0 (in progress)" with list/detail pages and full QA unchecked | Those items are complete; the roadmap now lists future work in priority order |
| Installation used `NetSentryX-1.4.0-win64.zip` | Uses the 1.5.0 zip and its `.sha256` |
| "The GitHub Actions workflow has not run on GitHub yet" | It has run; the last known run failed the GUI comparisons. Stated as BLOCKED for reading |
| Screenshot note: "The published v1.4.0 package has the previous visual design" | Removed; the screenshots are the current 1.5.0 interface |
| No status, licence or blocked-item summary at the top | Added, with the licence stated as not yet specified |

## Accuracy rules kept

No fabricated metrics, no invented download URL, no claim of a GitHub Release. Every number in the
README comes from `qa/` output of this change or from the files in `dist/`. The CI badge points at
`windows-ci.yml` on `master`; it will show red until a hosted run is green, which is the honest state.

## Verification

- The hero GIF was opened and read back (48 frames, size confirmed by Pillow).
- A mid-animation frame was extracted and viewed: nodes, edges, packets and both text lines are correct.
- All image paths referenced by the README exist in the repository (`docs/screenshots/nsx-*.png`,
  `docs/screenshots/v1.5.0/comparison-before-after.png`, `docs/assets/netsentry-hero.gif`).
- The 1.5.0 zip rebuilt by the QA pipeline contains `README.md` and the hero GIF.
