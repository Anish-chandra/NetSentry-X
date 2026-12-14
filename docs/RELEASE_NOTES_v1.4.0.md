# NetSentry X 1.4.0 - release notes

Release date: 2026-12-14

This release is an audit release. The source tree was read end to end, eight
defects were fixed, and each fix has a regression test. Nothing was removed and
no feature was replaced with a placeholder.

## Fixed

1. Vendor lookup table cleaned: a junk entry with a null name and three duplicate
   OUIs are gone.
2. Behaviour engine: the newest anomaly is no longer lost when the 1000-entry
   anomaly list is trimmed.
3. Alert storage: an alert is read back by its id. With several parse workers,
   SQLite could receive the fields of a different alert.
4. Settings: `config.json` is written to a temporary file and then replaced, so a
   crash or a full disk cannot leave a broken settings file.
5. AI: a failed remote explanation is shown as a failure. It no longer leaves
   "Waiting..." on screen and no longer hides behind an older answer.
6. AI key: if Windows DPAPI fails, the saved key is kept and the user sees an
   error instead of a silent loss.
7. "Export visible" now uses the same packet filter as the packet table,
   including the app-protocol filter.
8. Adapter name conversion no longer writes one byte past the string body.

## Tests

- 172 GoogleTest cases in 26 suites, all passing in Release.
- 6 new audit regression tests in `tests/test_audit.cpp`.
- AddressSanitizer: 0 findings.
- MSVC `/analyze` on `src/`: 0 project warnings.
- GUI: 12 pages rendered, 4 scripted interaction scenarios with 21 checks.
- Package: clean-folder launch, offline analysis, packaged interaction run.

## Not changed

- No new protocol support was claimed. Live capture remains untested because
  Npcap is not installed on the build machine.
- The AI stays optional. It sends alert metadata only.
- Detection stays alert-only. Nothing is blocked automatically.

## Verify a download

```
certutil -hashfile NetSentryX-1.4.0-win64.zip SHA256
```

Compare the value with `dist/NetSentryX-1.4.0-win64.zip.sha256`.
