# User guide

## Start

Run `NetSentryX.exe`. The header shows the state: **IDLE**, **PCAP ANALYSIS** or **LIVE CAPTURE**.
The left side shows the session counters and 12 pages.

Command line:

```
NetSentryX.exe                          start on the dashboard
NetSentryX.exe C:\captures\traffic.pcap analyse the file and open Forensics
NetSentryX.exe --page=alerts            start on a named page
NetSentryX.exe --page=logs --shot=frame.bmp  save one rendered frame and exit (QA)
```

Page names: `dashboard`, `capture`, `packets`, `devices`, `connections`, `topology`,
`alerts`, `behaviour`, `forensics`, `analytics`, `settings`, `logs`.

## Common tasks

### Analyse a capture file

1. Click **Open PCAP (Ctrl+O)**.
2. Choose a `.pcap` or `.pcapng` file.
3. The app opens Forensics and shows progress, packet count, byte count and the capture window.
4. Use **Packets** to inspect, **Alerts** to review findings, and **Analytics** for totals.

### Capture live traffic

1. Install Npcap.
2. Open **Capture**. Pick an adapter. Adapters with Npcap show **ready**.
3. Optional: type a BPF filter, for example `tcp port 443`.
4. Click **Start capture** or press **F5**. Press **F5** again or **Stop** to end the session.

The status bar shows packets, bytes, rate, queue depth and drops. The session is saved to the database.

### Read the connection list

Open **Connections**. Each row is one bidirectional flow. The state column shows the TCP state
(`syn-sent`, `syn-received`, `established`, `fin-wait`, `closed`, `reset`) or `datagram` for UDP.
Flows end after an idle limit: 300 seconds for an established TCP flow, 30 seconds for a
half-open TCP flow, 60 seconds for UDP. A finished flow stays in the list with its final state.

### Compare behaviour with the previous session

Open **Behaviour**. The top line compares the current session with the session before it.
The **vs network** column divides a host baseline by the network mean. The evidence line of each
anomaly shows the baseline, the threshold and the number of samples.

### Inspect a packet

1. Open **Packets**.
2. Use the search box, IP box, transport list, application list or **Malformed** filter.
3. Click a row to see the details and a hex dump.
4. **Export visible** writes the filtered packets to a new PCAP file.

The app keeps the newest 4000 packets in memory by default. Change this in Settings.

### Acknowledge and explain an alert

1. Open **Threat Alerts**. Filter by severity if needed.
2. Click a row. The detail panel shows the rule, hosts, evidence and time.
3. Click **Explain this alert**. Without a key the app gives a local explanation.
4. Click **Acknowledge** to mark it. The change is stored in the database.
5. **Clear alerts** removes the in-memory list. Stored rows stay in the database.

### Export a report

Click **Export Report** or use **Analytics > Export HTML/JSON/CSV report**.
Choose a folder. The app writes `netsentry-report.html`, `.json` and `.csv` and opens the folder.

### Change settings

Open **Settings**. Tabs: Capture, Detection, AI assistant, Storage & UI.
Click **Save settings**. Values are checked and clamped. The file is `%LOCALAPPDATA%\NetSentryX\config.json`.

The Detection tab has the behaviour controls:

- **Anomaly threshold (sigma)**: how far above the baseline a second must be to alert.
- **Minimum volume**: smaller per-second volumes are ignored.
- **Baseline warm-up**: seconds of baseline before scoring starts.
- **New destination after packets**: first-contact alerts start after this many host packets.
- **Beacon minimum samples** and **Beacon max jitter**: periodic-connection limits.
- **Alert cooldown**: one alert per host and category in this time.

Higher thresholds and a longer warm-up reduce false positives. Lower values find more events.

### Use the optional AI assistant

1. Open **Settings > AI assistant**.
2. Set the endpoint and model, enter the API key, click **Save key**.
3. Click **Apply endpoint and model**, then **Save settings**.
4. Enable remote explanations and save again.

The key is protected with Windows DPAPI. Packet payloads are never sent.

## Separate data folder

Set the `NSX_DATA_DIR` environment variable to keep the configuration, database and logs in
another folder. This is useful for a portable copy or an automated test. If the variable is not
set, the app uses `%LOCALAPPDATA%\NetSentryX`.

## Pages

| Page | Content |
| --- | --- |
| Dashboard | Packets, traffic, devices, connections, alerts, drops, rate chart, protocol mix |
| Capture | Adapter list, BPF filter, snaplen, workers, queue, counters |
| Packets | Filterable packet list, details, hex dump, export |
| Devices | MAC, IPs, hostname, vendor, OS hint, counters, details |
| Connections | Tracked flows with state, service, SNI, counters |
| Topology | Observed devices around the local node |
| Threat Alerts | Alert list, filters, detail, explain, acknowledge |
| Behaviour | Per-host baselines, anomalies, explain |
| Forensics & PCAP | File analysis state, stored sessions |
| Analytics | Top talkers, protocol mix, database totals, report export |
| Settings | Capture, detection, AI, storage and UI |
| Logs | Live log view with filter and folder link |

## Shortcuts

- **F5** start or stop live capture.
- **Ctrl+O** open a capture file.

## Demo capture

`samples\netsentry-demo.pcap` holds 52 packets:
3 ARP, 43 TCP and 6 UDP; DNS, HTTP with Basic auth, legacy TLS, a DHCP request, a port scan,
DNS tunnelling, periodic beaconing and an ARP spoof.
Expected result: 52 packets, 3.61 KB, 3 devices, 47 tracked flows and 11 alerts.

## Limits to know

- Single-packet flows are stored. They stay in the list with 1 packet.
- The protocol mix counts only packets where the application parser found a protocol.
- Live capture needs Npcap and was not tested on a machine without the driver.
- The TLS parser does not decrypt. It reads the ClientHello only.
