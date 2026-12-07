# Network IDS with Custom Rules

A lightweight Python Network Intrusion Detection System that parses PCAP files, applies custom detection rules (port scans, brute force, beaconing, suspicious DNS), and generates structured alerts in JSON/Suricata-compatible format.

> ⚠️ **Educational use only.** Analyze PCAPs from your own lab captures.

## Features
- PCAP file parsing (TCP/UDP/ICMP)
- Custom rule engine: port scan detection, brute force, beaconing, suspicious DNS queries
- Alert scoring and severity levels
- JSON output compatible with downstream SIEM tools
- Sample PCAP generation script for testing

## Project Structure
```
network-ids/
├── ids.py                 # CLI entry point
├── requirements.txt       # Python dependencies
├── README.md
├── samples/
│   └── sample.pcap        # Generated test capture
├── modules/
│   ├── __init__.py
│   ├── pcap_parser.py     # PCAP packet extraction (scapy)
│   ├── rules.py           # Detection rules engine
│   ├── analyzer.py        # Flow aggregation & alert correlation
│   └── report.py          # JSON / text report builder
```

## Installation
```bash
cd network-ids
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Analyze a PCAP file
python3 ids.py -f samples/sample.pcap -o alerts.json

# Verbose output to console
python3 ids.py -f capture.pcap --verbose

# Generate a test PCAP
python3 -m modules.pcap_parser --generate samples/sample.pcap
```

### Arguments
| Argument | Description | Default |
|----------|-------------|---------|
| `-f, --file` | PCAP file path (required) | — |
| `-o, --output` | Output JSON filename | `ids_alerts.json` |
| `--verbose` | Print alerts to console | disabled |
| `--generate` | Create a sample PCAP at given path | disabled |

## Detection Rules
| Rule | Severity | Description |
|------|----------|-------------|
| Port Scan | High | >15 destination ports from same source in 60s |
| Brute Force | High | >10 failed auth attempts (SSH/FTP/etc) in 5 min |
| Beaconing | Medium | Regular interval connections to same destination |
| Suspicious DNS | Medium | Query to suspicious TLDs or long subdomains |

## Skills Demonstrated
- Packet capture analysis (PCAP)
- Flow reconstruction & correlation
- Network threat detection
- Alert triage & scoring