# CodeAlpha_Basic_Network_Sniffer

[![Tests](https://github.com/<your-username>/CodeAlpha_Basic_Network_Sniffer/actions/workflows/tests.yml/badge.svg)](https://github.com/<your-username>/CodeAlpha_Basic_Network_Sniffer/actions/workflows/tests.yml)

A modular, production-style network packet sniffer built for the **CodeAlpha Cyber Security Internship (Task 1)**. It captures live traffic, identifies protocols (including application-layer protocols like DNS/HTTP/HTTPS), filters by protocol, host, or port, displays results in a live colorized terminal dashboard with real-time security alerts, and exports to CSV, JSON, PCAP, or a self-contained HTML report.

## Features

- 📡 **Live packet capture** via `scapy` — IP, MAC, ports, TTL, size, timestamps
- 🔎 **Protocol identification** — TCP, UDP, ICMP at the transport layer; DNS, HTTP, HTTPS recognized via well-known ports
- 🧰 **Filtering** by protocol, host, and/or port, via CLI flags or the interactive menu
- 🎨 **Colored live terminal dashboard** built with `rich`
- 📊 **Live statistics** — per-protocol counts, total bytes, packets/sec
- 🚨 **Security alerts** — live detection of port scans, SYN floods, and ICMP floods
- 💾 **Export** to CSV, JSON, PCAP (Wireshark-compatible), or a self-contained HTML report with charts
- 📝 **Logging** — every session, filter, alert, and export recorded to `logs/sniffer.log`
- ✅ **Unit tests** for parsing, filtering, alerting, statistics, and report generation (pytest)
- ⚙️ **Continuous Integration** — GitHub Actions runs the full test suite on every push (Python 3.10–3.12)
- 🗂 **Clean, modular architecture** — each concern lives in its own module

## Project Structure

```
CodeAlpha_Basic_Network_Sniffer/
│
├── .github/workflows/
│   └── tests.yml        # CI: runs pytest on every push/PR
│
├── src/
│   ├── capture.py      # Core capture loop (sniff + parse + filter + alert + display)
│   ├── parser.py        # Raw packet -> structured PacketInfo (IP, MAC, TTL, flags...)
│   ├── filters.py        # Protocol / host / port filter logic
│   ├── alerts.py           # Port scan / SYN flood / ICMP flood detection
│   ├── logger.py             # File-based logging setup
│   ├── statistics.py           # Live stats tracking (counts, throughput)
│   ├── exporter.py               # CSV / JSON / PCAP / HTML export
│   ├── html_report.py              # Self-contained HTML report with SVG charts
│   ├── dashboard.py                  # Rich terminal UI (table, banner, alerts, summary)
│   ├── utils.py                        # Shared helper functions
│   └── config.py                        # Constants & settings (incl. alert thresholds)
│
├── logs/                # sniffer.log (auto-created)
├── exports/              # CSV/JSON/PCAP/HTML output (auto-created)
├── screenshots/            # Demo screenshots for this README
├── docs/                     # architecture.png, flowchart.png, report.pdf
├── tests/                      # Unit tests (pytest)
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
└── main.py                        # Entry point (CLI + interactive menu)
```

## Architecture

```
 main.py
   │
   ├── parses CLI args (argparse)
   ├── sets up logger  ──────────────► logs/sniffer.log
   │
   └── capture.py
         │
         ├── scapy.sniff() ── raw packets
         │        │
         │        ▼
         │   parser.py ── PacketInfo (protocol, IPs, MAC, TTL, ports, flags, size, payload)
         │        │
         │        ▼
         │   filters.py ── keep only packets matching --protocol / --host / --port
         │        │
         │        ├──► alerts.py ── port scan / SYN flood / ICMP flood detection
         │        │
         │        ▼
         │   statistics.py ── running counts, byte totals, pkt/s
         │        │
         │        ▼
         │   dashboard.py ── live rich table + alerts + summary panel
         │
         └── exporter.py ── CSV / JSON / PCAP / HTML  ──────────► exports/
```

See `docs/architecture.png` and `docs/flowchart.png` for visual diagrams.

## Tech Stack

- **Python 3.10+**
- [`scapy`](https://scapy.net/) — packet capture and parsing
- [`rich`](https://github.com/Textualize/rich) — terminal UI
- [`pytest`](https://pytest.org/) — unit testing
- **Npcap** — packet capture driver (Windows)
- **GitHub Actions** — continuous integration

## Installation

### 1. Install Npcap (Windows only)
Download from [npcap.com](https://npcap.com/#download) and install with **"WinPcap API-compatible Mode"** checked.

### 2. Clone the repository
```bash
git clone https://github.com/<your-username>/CodeAlpha_Basic_Network_Sniffer.git
cd CodeAlpha_Basic_Network_Sniffer
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

## Usage

> ⚠️ **Must be run with administrator/root privileges** — raw packet capture requires elevated access.

### Interactive mode (menu-driven)
**Windows (Command Prompt/PowerShell as Administrator):**
```bash
python main.py
```
**Linux/macOS:**
```bash
sudo python3 main.py
```
Follow the prompts to set packet count, optional protocol/host/port filters, and export format.

### Direct CLI mode
```bash
# Capture 50 packets, no filters
python main.py --no-menu -c 50

# Capture 100 TCP packets only, export to CSV
python main.py --no-menu -c 100 -p TCP --export csv

# Capture packets to/from a specific host, export to JSON
python main.py --no-menu -c 30 --host 8.8.8.8 --export json

# Filter by port, save full packet data as PCAP (for Wireshark)
python main.py --no-menu -c 50 --port 443 --export pcap

# Generate a self-contained HTML report with charts
python main.py --no-menu -c 50 --export html
```

**All CLI flags:**

| Flag | Description |
|---|---|
| `-c`, `--count` | Number of packets to capture |
| `-p`, `--protocol` | Filter by protocol (TCP, UDP, ICMP, DNS, HTTP, HTTPS) |
| `--host` | Filter by source or destination IP |
| `--port` | Filter by source or destination port |
| `-i`, `--interface` | Network interface to sniff on |
| `--export` | Export format: `csv`, `json`, `pcap`, or `html` |
| `--no-menu` | Skip the interactive menu, capture immediately |

## Security Alerts

The sniffer watches live traffic for three common attack patterns and prints an alert the moment one is detected:

| Alert | Trigger (default) |
|---|---|
| **Port Scan** | One source IP contacts 15+ distinct destination ports within 5 seconds |
| **SYN Flood** | One source IP sends 50+ bare TCP SYN packets within 5 seconds |
| **ICMP Flood** | One source IP sends 30+ ICMP packets within 5 seconds |

A 10-second cooldown per (source, alert type) prevents repeat alerts from spamming the terminal. All thresholds are configurable in `src/config.py`.

## Running Tests

```bash
pytest tests/ -v
```

Covers payload decoding, byte formatting, protocol identification, filter logic (protocol/host/port), alert detection (all three attack types, cooldown, per-source isolation), statistics tracking, and HTML report generation.

## Continuous Integration

Every push and pull request to `main` triggers a GitHub Actions workflow (`.github/workflows/tests.yml`) that installs dependencies and runs the full test suite across Python 3.10, 3.11, and 3.12.

## Logging

Every capture session, applied filters, triggered alerts, and export actions are logged to `logs/sniffer.log` with timestamps, for auditing and debugging.

## ⚠️ Disclaimer

This tool is built for **educational purposes** as part of a cybersecurity internship. Only use it to monitor networks and devices you own or have explicit authorization to test. Unauthorized packet capture may violate local laws and regulations.

## Author

Built by Waheed Ullah as part of the CodeAlpha Cyber Security Internship.
