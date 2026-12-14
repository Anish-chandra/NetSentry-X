# CI validation report - NetSentry X 1.5.0

Date: 2026-12-15. Branch: `feature/project-completion-audit`.

## PR #3 state (verified from the Git refs, not the API)

The GitHub API returns 404 here (private repository, no token, no `gh`), but the pull request
heads are readable as Git refs. Fetching `refs/pull/*/head` shows:

| PR | Head commit | Subject | In master? |
| --- | --- | --- | --- |
| #1 | `0f0495f` | build(deps): bump actions/upload-artifact from 4 to 7 | No (open, unmerged) |
| #2 | `8f2263e` | build(deps): bump actions/checkout from 4 to 7 | No (open, unmerged) |
| #3 | `1cf7ad3` | ci: set and verify hosted Windows display for GUI tests | **No (open, unmerged)** |

`git merge-base --is-ancestor pr-3 master` is false, so **PR #3 is not merged**. It changes only
`.github/workflows/windows-ci.yml`: it adds a "Set and verify GUI display resolution" step that
sets 1920x1080 through `Set-DisplayResolution` and verifies with `GetSystemMetrics`, failing the
job with the actual size if the runner is smaller. It does not touch the comparison threshold
(diff 55 in `scripts/run_gui_tests.ps1` line 245), does not skip any test, and keeps all 12 pages.

Action taken: `git cherry-pick -n pr-3` on the feature branch, so the step is part of this change
and will be exercised when this branch runs in CI. The YAML was parsed locally: 20 steps, in order:
checkout, MSVC setup, toolchain, configure, build, fixtures, unit tests, CTest, export verification,
benchmark, **set/verify display**, show display and fonts, GUI screenshots, upload-on-failure,
GUI interactions, AddressSanitizer, static analysis, release package, upload logs, Npcap note.

**Does the display step work on the hosted runner? NOT TESTED.** It has never run on GitHub yet.
`Set-DisplayResolution` exists on Windows Server images, but the runner could still refuse it.
The step now fails loudly with the real dimensions, which is the correct behaviour. This must be
proven by the first hosted run of this branch.

## Latest master workflow (local replay, 2026-12-15)

`scripts/run_full_qa.ps1 -All` on this machine, 17 steps, **0 failed, 1 blocked**:

| Stage | Local result |
| --- | --- |
| Environment | PASS |
| Release build | PASS |
| Fixture generation | PASS |
| Unit + integration tests | PASS (172 tests, 26 suites) |
| Security tests | PASS |
| Static analysis (`/analyze`) | PASS (0 warnings in `src/`) |
| Coverage | BLOCKED (no tool installed) |
| AddressSanitizer | PASS (172 tests, 0 reports) |
| CTest | PASS |
| Export verification | PASS |
| Performance benchmark | PASS |
| GUI screenshots | PASS (12/12, client 1482x903, DPI 120, attempts 1, threshold 55 unchanged) |
| GUI interactions | PASS (4 scenarios, 0 failed checks) |
| Release package | PASS |
| Clean-folder launch | PASS (exit 0) |
| Report | PASS |

## Hosted state

| Item | State |
| --- | --- |
| Latest hosted run on master (49355856974) | Build and unit tests passed; **all 12 GUI comparisons failed**; interactions, ASan, analysis and packaging were skipped |
| Root cause (hosted) | **NOT TESTABLE from here.** The run log and artifacts cannot be read (404 without a token). Three local defects that fail all 12 pages at once are fixed: work-area window clamp, persisted light theme, silent font fallback |
| Latest master CI green | **FAIL / BLOCKED.** Not green until a hosted run proves it |
| Screenshot comparisons | Enabled, threshold 55 unchanged, 12 pages |
| Baselines | 12 files in `qa/baseline/`, all 1482x903, unchanged by this work |

## Verdict

**Local: PASS. Hosted: BLOCKED.** The fix path is in place (pinned client size + PR #3 display
step + failure artifact upload). The owner must push this branch and read the run:
https://github.com/Anish-chandra/NetSentry-X/actions — if the GUI step still fails, the
`gui-screenshots` artifact gives DPI, window size and both image sizes per page.
