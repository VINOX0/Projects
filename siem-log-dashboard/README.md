# SIEM Log Analysis Dashboard

A Python-based SIEM (Security Information and Event Management) prototype that ingests Sysmon/Windows event logs, normalizes them, detects suspicious patterns (brute force, process injection, lateral movement), and visualizes alerts in a web dashboard.

> ⚠️ **Educational use only.** Analyze logs from your own lab environment.

## Features
- Ingests Windows Event Log (JSON/CSV) and Sysmon exports
- Normalizes timestamps, user, process, and network fields
- Detection rules: failed login brute force, suspicious parent-child processes, outbound connections to rare ports
- Alert scoring and severity classification
- Flask web dashboard with alert tables and charts
- JSON alert export for downstream analysis

## Project Structure
```
siem-log-dashboard/
├── app.py                 # Flask web application
├── requirements.txt       # Python dependencies
├── README.md
├── data/
│   └── sample_logs.json   # Sample normalized log entries
├── modules/
│   ├── __init__.py
│   ├── ingest.py          # Log parsing & normalization
│   ├── detections.py      # Detection rules engine
│   ├── dashboard.py       # Flask routes & templates
│   └── export.py          # JSON alert export
└── templates/
    └── dashboard.html     # Jinja2 dashboard template
```

## Installation
```bash
cd siem-log-dashboard
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Ingest sample logs and generate alerts
python3 -m modules.ingest data/sample_logs.json --output alerts.json

# Start the dashboard
python3 app.py
# Open http://localhost:5000
```

## Detection Rules
| Rule | Severity | Description |
|------|----------|-------------|
| Brute Force | High | >10 failed logins from same source in 5 min |
| Suspicious Process | High | cmd.exe/PowerShell spawned by Office/Adobe |
| Rare Outbound Port | Medium | Connection to unusual destination port (e.g. 4444, 6667) |
| Lateral Movement | Medium | SMB/admin$ access from non-admin workstation |

## Skills Demonstrated
- Log normalization & parsing
- Detection engineering (Sigma-style rules)
- Threat scoring & prioritization
- Flask web development
- Security dashboard design