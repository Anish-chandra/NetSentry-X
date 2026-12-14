# Security

## Design position

NetSentry X is an observation tool. It does not block, drop, redirect or modify traffic.
It does not change firewall rules, ARP tables or adapter settings.
When a rule matches, the result is an alert and a database record.

## Data that stays local

- Captured packets, parsed fields, devices, flows, alerts and sessions.
- The SQLite database at `%LOCALAPPDATA%\NetSentryX\netsentry.db`.
- Logs at `%LOCALAPPDATA%\NetSentryX\logs\netsentry.log` (rotating, 8 MB x 5).
- The configuration file at `%LOCALAPPDATA%\NetSentryX\config.json`.
- Recorded PCAP files, if the user turns on recording.

## API key protection

- The AI key is encrypted with Windows DPAPI (`CryptProtectData`) for the current user.
- Only the encrypted blob is written to the configuration file.
- The key field in the UI is a password field. The typed value is wiped from memory after it is saved.
- **Clear key** removes the blob and disables the remote assistant.

## Optional remote AI

The remote assistant is off by default. If the user enables it and saves a key:

- Only these fields are sent: rule id, title, severity, source, destination, evidence text and the user's question context.
- Packet payloads, raw bytes and credentials are never sent.
- The request goes to the endpoint in the settings (default `https://api.openai.com/v1/chat/completions`) over HTTPS through WinHTTP.
- If the request fails, the local explanation is still available.

Local explanations use rule data only. They need no network and no key.

## Input validation

- The PCAP reader checks the file magic, record lengths and truncated data.
- Ethernet, IPv4, IPv6, TCP and UDP parsers reject short headers and bad lengths.
- DNS name decompression has a loop guard.
- The packet ring, alert store, device map, flow map and log ring all have fixed limits.
- Text fields have fixed buffer sizes. Settings values are clamped in `Config::normalize()`.
- The SQLite layer uses prepared statements and never builds SQL from packet data.

## Outbound access

- Npcap capture on the selected adapter.
- Optional HTTPS request to the configured AI endpoint.
- **Open npcap.com download page** and **Open folder** use the Windows shell.

No other network access, telemetry or update check exists.

## Privileges

Live capture needs the Npcap driver. The application does not request elevation by itself.
Run it as a normal user for offline analysis.

## Automated test data

- All fixtures are synthetic and are built by `nsx_fixtures`. No real capture is used.
- The QA scripts set `NSX_DATA_DIR` to `qa\data` or a temporary folder. They do not change the
  user's database or configuration.
- The screenshot mode writes a local BMP file that the QA script converts to PNG. It sends nothing
  off the computer and exposes no new network path.
- Test outputs stay in `qa\`, which is not part of the release package.

## Repository hygiene

- `scripts/audit_secrets.py` scans the working tree and every Git commit for keys, tokens, private keys, credential URLs and suspicious filenames. Run it before a push.
- Never commit `.env` files, keys, certificates, personal databases, user configuration, real captures or real logs. `.gitignore` blocks the common paths; the audit is the check, not the ignore file.
- Test fixtures are synthetic. `tools/make_fixtures.cpp` builds them; the HTTP fixture carries the synthetic value `admin:admin` in a Basic header to trigger the cleartext-credentials rule.
- The full audit is in [docs/REPOSITORY_SECURITY_AUDIT.md](REPOSITORY_SECURITY_AUDIT.md) (first round) and [docs/SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) (this round).

## Verification limits in 1.5.0

- AddressSanitizer ran on the full test suite with the dynamic CRT: 172 tests passed and it
  reported zero errors. It found and confirmed the fix for one one-byte over-read in the TLS
  extension parser.
- MSVC `/analyze` ran on `src/` with zero project warnings. Warnings from sqlite and spdlog are
  third-party and are not part of that count.
- No fuzzing campaign was run. Random and truncated input tests cover the parsers at the unit
  level only.
- Code coverage was not measured: OpenCppCoverage is not installed.

- Live capture was not run. Npcap is not installed on the test machine, and no driver was
  installed without permission. The app runs and does offline capture work without the driver.
- The behaviour baseline is local session data. It is not shared, uploaded or written to disk.
- Detection thresholds are configuration values. They can lower or raise alerts, but they cannot
  change traffic, firewall rules or host state.
- Remote AI requests were not tested. The local explanation path was tested.

## Known limits

- Alert logic is heuristic. A missing alert is not proof of safe traffic.
- The TLS parser reads the ClientHello only. It does not decrypt traffic.
- Credential detection is pattern based and can report false positives.
- The database file is not encrypted at rest. Use BitLocker or file permissions if this is required.

## Reporting a problem

Do not include capture files with real credentials in a bug report.
Remove addresses and payloads first, or use a synthetic capture such as `samples/netsentry-demo.pcap`.
