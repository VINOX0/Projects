# File Integrity Monitor (FIM)

A Python-based File Integrity Monitor that snapshots file hashes (SHA-256) of critical directories, monitors for changes in real time, and alerts on unauthorized modifications. Includes a simulate mode to test detection.

> ⚠️ **Educational use only.** Monitor directories you own or have permission to audit.

## Features
- Baseline creation: snapshot file paths + SHA-256 hashes + metadata
- Real-time monitoring using polling (cross-platform, no inotify dependency)
- Detects: file modifications, deletions, new files
- Change severity: critical (system files), medium (config), low (other)
- JSON baseline and change-log export
- Simulate mode: create test changes to verify detection

## Project Structure
```
file-integrity-monitor/
├── fim.py                 # CLI entry point
├── requirements.txt       # Python dependencies (none - stdlib only)
├── README.md
├── samples/
│   └── README.md
├── modules/
│   ├── __init__.py
│   ├── hasher.py          # SHA-256 hashing & metadata
│   ├── monitor.py         # Baseline creation & change detection
│   ├── notifier.py        # Console / file alert output
│   └── report.py          # JSON change report builder
```

## Installation
```bash
cd file-integrity-monitor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Create a baseline of a directory
python3 fim.py --baseline /path/to/monitor -b baseline.json

# Monitor for changes (runs continuously)
python3 fim.py --monitor /path/to/monitor -b baseline.json --interval 5

# Simulate changes for testing
python3 fim.py --simulate /path/to/monitor

# One-shot scan against existing baseline
python3 fim.py --scan /path/to/monitor -b baseline.json -o changes.json
```

### Arguments
| Argument | Description | Default |
|----------|-------------|---------|
| `--baseline DIR` | Create baseline for DIR | — |
| `--monitor DIR` | Monitor DIR continuously | — |
| `--scan DIR` | Single scan against baseline | — |
| `-b, --baseline-file` | Baseline JSON file path | `baseline.json` |
| `-o, --output` | Output change report file | `changes.json` |
| `--interval` | Poll interval seconds (monitor mode) | `5` |
| `--simulate DIR` | Create test changes in DIR | — |

## Severity Levels
| Level | Criteria |
|-------|----------|
| Critical | Executables (.sh, .py, .exe), system config |
| Medium | Config files (.conf, .yaml, .json, .ini) |
| Low | All other file changes |

## Skills Demonstrated
- File system monitoring & change detection
- Cryptographic hashing (SHA-256)
- Baseline comparison & drift detection
- Alert triage & severity classification