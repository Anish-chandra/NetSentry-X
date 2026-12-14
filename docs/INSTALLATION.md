# Installation

## Use the release package

1. Download and unzip `NetSentryX-1.5.0-win64.zip` together with its `.sha256` file, and check the hash:
   ```powershell
   Get-FileHash .\NetSentryX-1.5.0-win64.zip -Algorithm SHA256
   ```
2. Keep the folder together. The `docs` and `samples` folders are optional at run time.
3. Start `NetSentryX.exe`.
4. Optional: install Npcap from https://npcap.com/#download for live capture.
   Choose the standard install. Do not enable "WinPcap API-compatible mode" unless another tool needs it.
5. Open `samples\netsentry-demo.pcap` to try offline analysis.

The program uses the static MSVC runtime. You do not need the Visual C++ redistributable.
Windows 10 or 11 x64 is required.

## Build from source

### Tools

- Visual Studio 2022 or 2026 with the "Desktop development with C++" workload and a Windows 10/11 SDK.
- CMake 3.24 or later.
- Python 3 only to download the third-party sources.

### Steps

```powershell
# 1. Download pinned third-party dependencies into third_party\
python scripts\fetch_deps.py

# 2. Configure. The script detects the installed Visual Studio and picks the
#    matching CMake generator ("Visual Studio 17 2022" or "Visual Studio 18 2026").
powershell -ExecutionPolicy Bypass -File scripts\configure.ps1 -BuildDir build

# 3. Build the app, the tests and the QA tools
cmake --build build --config Release --target NetSentryX nsx_tests nsx_verify nsx_fixtures nsx_bench --parallel

# 4. Create the deterministic fixtures
.\build\bin\Release\nsx_fixtures.exe tests\fixtures

# 5. Run the tests
ctest --test-dir build -C Release --output-on-failure

# 6. Optional: run the complete QA pipeline
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

Outputs:

- `build\bin\Release\NetSentryX.exe`
- `build\Release\nsx_tests.exe`
- `build\bin\Release\nsx_verify.exe` (export verification)
- `build\bin\Release\nsx_fixtures.exe` (fixture generator)
- `build\bin\Release\nsx_bench.exe` (performance harness)
- `build\bin\Release\nsx_samplegen.exe` (demo capture generator)

### Dependencies

`scripts\fetch_deps.py` downloads these fixed versions into `third_party\`:

| Library | Version | License |
| --- | --- | --- |
| Dear ImGui | v1.91.5 | MIT |
| GoogleTest | v1.15.2 | BSD-3-Clause |
| spdlog | v1.14.1 | MIT |
| SQLite amalgamation | 3.46.1 | Public domain |
| nlohmann/json | v3.11.3 | MIT |
| Npcap SDK | 1.15 | Npcap SDK license (headers only) |

The build does not download anything else. You can build offline after this step.

## First run

The program creates `%LOCALAPPDATA%\NetSentryX\` with `config.json`, `netsentry.db` and `logs\`.
The default theme is dark. Select **Light theme** in the header to switch; the choice is saved.
No administrator rights are needed for offline analysis.

For a portable or test run, set `NSX_DATA_DIR` to another folder before you start the program.
The app then keeps its configuration, database and logs in that folder.

## Uninstall

1. Delete the program folder.
2. Optional: delete `%LOCALAPPDATA%\NetSentryX\` to remove settings, logs and the database.
3. Optional: uninstall Npcap from Apps and Features if no other tool uses it.

## Troubleshooting

- **"Npcap: missing"** — live capture is off. Offline PCAP analysis still works.
  Install Npcap and click **Re-detect** on the Capture page.
- **No interfaces with "ready"** — the adapter has no Npcap device. Reinstall Npcap with the loopback option if you need it.
- **Capture fails with an access error** — start the program with the rights that the Npcap install allows, or select another adapter.
- **The window looks too large or small** — use Settings > Storage & UI > UI scale. The window adapts to the monitor work area.
- **Database error** — close other programs that use the same file, or delete `netsentry.db` to start a new database.
