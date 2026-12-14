# GitHub readiness report - NetSentry X 1.5.0

Updated 2026-12-15 on branch `feature/project-completion-audit`.
Work starts at `64261a6a862e574ae9b2f0c143ac2a1b10d20c4d`. Pull request heads read as Git refs:
PR #1 `0f0495f` (upload-artifact v7), PR #2 `8f2263e` (checkout v7), PR #3 `1cf7ad3`
(display step). **None is merged into master.** PR #3's step is cherry-picked onto the feature
branch. See `docs/CI_VALIDATION_REPORT.md`.

Repository: https://github.com/Anish-chandra/NetSentry-X · Default branch: `master` ·
Local HEAD at audit start: `04a3b9b96e5026bfbf9430e3055cfba55e8a810b`.

**Access limit, stated first:** this machine has no `gh` CLI and no token, and the repository
is private. `GET /repos/Anish-chandra/NetSentry-X` and
`GET /repos/Anish-chandra/NetSentry-X/actions/runs/49355856974` both return **404**.
So repository description, topics, branch protection, releases and run logs could **not** be
read or changed from here. Anything below that needs the GitHub web UI is marked BLOCKED;
nothing was changed on GitHub by this work.

## Repository quality

| Item | State | Evidence |
| --- | --- | --- |
| Default branch | `master` | `git branch -a` shows `master` and `origin/master`; no other branch |
| Tags | None | `git tag -l` is empty |
| GitHub Releases | Not verifiable from here (**BLOCKED**) | No token / no `gh`. Local `dist/` holds 1.0.0 to 1.5.0 zips; only the 1.4.0 and 1.5.0 checksum files are tracked |
| Description | **BLOCKED** (needs the owner) | Set it in *Settings → General*: "Native Windows network security intelligence and deep packet inspection (DPI) desktop application built with C++20, Win32, DirectX 11 and Dear ImGui." |
| Topics | **BLOCKED** (needs the owner) | Suggested: `network-security`, `deep-packet-inspection`, `network-monitoring`, `packet-analysis`, `network-forensics`, `threat-detection`, `cpp`, `windows`, `npcap`, `wireshark-alternative` |
| Visibility | Private, unchanged | Not changed by this work |
| Branch protection / rulesets | **BLOCKED** (needs the owner) | Not readable. Suggested: require the `Windows CI` check on `master` |
| README | **PASS** (rewritten) | Hero GIF, badges, status table, screenshots, features, stack, architecture diagram, install, build, usage, testing, security, limitations, roadmap, contributing, licence, doc links |
| LICENSE | **None, by the author's current position** | No `LICENSE` file exists. The README states all rights are reserved. No licence was invented |
| CHANGELOG.md | PASS | 1.5.0 entry present; this change adds an "Unreleased" note via the reports |
| SECURITY.md | **Added** | Root file (GitHub Security tab) plus the design doc `docs/SECURITY.md` |
| CONTRIBUTING.md | **Added** | Native-stack rules, build/test commands, secret-audit step |
| CODE_OF_CONDUCT.md | **Added** | Contributor Covenant 2.1 reference |
| THIRD_PARTY_NOTICES.md | PASS | Present at the root |
| Dependabot | **Added** for GitHub Actions only | `.github/dependabot.yml`; C/C++ deps stay pinned in `scripts/fetch_deps.py` |

## CI: the hosted GUI failure (run 49355856974)

Known from the owner: build and unit tests passed; all 12 GUI screenshot comparisons failed;
GUI interactions, ASan, static analysis and packaging were skipped.

The runner log and artifacts cannot be read from here (404 without a token), so the hosted
root cause is **not confirmed**. Three local defects that produce exactly this symptom — every
page failing at once — were found and fixed:

| # | Defect | Mechanism | Fix |
| --- | --- | --- | --- |
| GUI-1 | Window size in `--shot` mode depends on the runner's work area | `Window::create` requests 1500x950, then clamps to the work area minus 16 px. A small runner work area (for example 1024x768) shrinks the client area below the 1482x903 baselines, and `Compare-Baseline` returns diff 100 on a size mismatch | `--shot` mode pins a fixed **client** area of 1482x903 (`AdjustWindowRectEx`) and skips the clamp. Normal mode is unchanged (`src/platform/Window.cpp`) |
| GUI-2 | The persisted theme leaks into the test | `qa/data/config.json` keeps the last theme the user picked. Light theme inverts every pixel: mean about 250, diff about 217, all 12 pages fail | The GUI test writes `{"ui":{"darkTheme":true,"uiScale":1.0}}` into its own temp data folder. Product defaults are unchanged (`scripts/run_gui_tests.ps1`) |
| GUI-3 | A missing font silently changes all text metrics | `Theme::loadFonts` fell back to the ImGui default font with no record | Each fallback logs a warning naming the font (`src/ui/Theme.cpp`); CI prints which of `segoeui.ttf`, `seguisb.ttf`, `consola.ttf` exist |
| GUI-4 | Fast retries collided on one BMP path | A retry could start while the previous process held the file; the app exited in about a second with no screenshot | Attempt 2 writes its own file; the result records DPI, window size, frame size, baseline size and attempt count |

Diagnostics added so the next hosted run explains itself: the GUI script prints
`DPI, window=WxH, baseline=WxH` per page and names the exact mismatch; CI uploads
`qa/gui-results.json`, the run screenshots and the baselines as the `gui-screenshots`
artifact on failure. **Visual comparison stays on** (threshold unchanged at diff 55); it was
not disabled, loosened or auto-refreshed.

Local verification after the fixes: GUI step 12/12 pages, twice in a row, at DPI 120 with
frame 1482x903 and `attempts=1` on every page. The hosted result is still **BLOCKED** until
the owner pushes and reads run page. If it still fails, the `gui-screenshots` artifact plus
the per-page diagnostics will say whether the cause is size, DPI, font or a real rendering change.

## Stage status

| Stage | Local (this machine) | Hosted (run 49355856974) |
| --- | --- | --- |
| 1 Configure | PASS | PASS |
| 2 Release build | PASS | PASS |
| 3 Fixture generation | PASS | — |
| 4 Unit tests | PASS (172) | PASS |
| 5 Integration tests | PASS | — |
| 6 CTest | PASS | — |
| 7 Export verification | PASS | — |
| 8 Performance benchmark | PASS | — |
| 9 GUI screenshots | PASS (12/12) | **FAIL (12/12 comparisons)** |
| 10 GUI interactions | PASS (4 scenarios) | Skipped |
| 11 AddressSanitizer | PASS (172, 0 reports) | Skipped |
| 12 Static analysis | PASS (0 warnings) | Skipped |
| 13 Release packaging | PASS | Skipped |
| 14 Package verification | PASS (clean folder) | Skipped |
| 15 Artifact upload | PASS (test logs) | — |

## What the owner must do on GitHub

1. Push this change and read the new run: https://github.com/Anish-chandra/NetSentry-X/actions
2. If the GUI step fails again, download the `gui-screenshots` artifact; the JSON says DPI, window size and both image sizes per page.
3. Set the repository description and topics listed above.
4. Consider branch protection requiring the `Windows CI` check.
5. Create a GitHub Release for 1.5.0 only after a fully green hosted run, and attach `dist/NetSentryX-1.5.0-win64.zip` plus its `.sha256`.
6. Choose a licence when ready; until then the repository stays all-rights-reserved.
