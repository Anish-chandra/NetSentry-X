# Contributing

## Rules

1. Keep the native stack: C++20, Win32, Dear ImGui, DirectX 11. Do not add Electron, a web view, Qt or a second UI toolkit.
2. Keep the analysis pipeline free of global state. The UI reads snapshots only.
3. Add a GoogleTest case for every behaviour change. Do not weaken or remove an existing test to make a run pass.
4. Use synthetic data only. Test captures come from `tools/make_fixtures.cpp`; never commit a real capture, a database, a log or a key.
5. Do not claim a feature works without a run that shows it. Record PASS, FAIL, BLOCKED or NOT TESTED honestly.

## Build and test

```powershell
python scripts\fetch_deps.py
powershell -ExecutionPolicy Bypass -File scripts\configure.ps1 -BuildDir build
cmake --build build --config Release --parallel
.\build\Release\nsx_tests.exe
ctest --test-dir build -C Release --output-on-failure
powershell -ExecutionPolicy Bypass -File scripts\run_full_qa.ps1 -All
```

Before you push, run the secret audit and read the diff:

```powershell
python scripts\audit_secrets.py
git diff --stat
```

## Licence note

This project does not yet have a `LICENSE` file. Copyright stays with the author and all rights are reserved until a licence is chosen. See the Licence section of [README.md](README.md).
