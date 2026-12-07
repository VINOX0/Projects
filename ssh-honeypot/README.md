# SSH Honeypot (Low-Interaction)

A Python low-interaction SSH honeypot that logs attacker connection attempts, credentials, and commands, then generates a threat report. Safe for lab environments — it never executes real commands.

> ⚠️ **Educational use only.** Deploy on an isolated network you own or control.

## Features
- Fake SSH server banner and authentication prompts
- Logs source IP, username, password, and attempted commands
- Session tracking with timestamps
- JSON and text threat reports
- Configurable port and banner
- Auto-generates fake filesystem listing for "commands" like `ls`, `pwd`, `whoami`

## Project Structure
```
ssh-honeypot/
├── honeypot.py            # CLI entry point
├── requirements.txt       # Python dependencies
├── README.md
├── logs/                  # Directory for session logs (created at runtime)
├── samples/
│   └── README.md
├── modules/
│   ├── __init__.py
│   ├── server.py          # Asyncio SSH-like server
│   ├── logger.py          # Session & credential logging
│   ├── commands.py        # Fake command responses
│   └── report.py          # Threat report builder
```

## Installation
```bash
cd ssh-honeypot
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Start honeypot on port 2222
python3 honeypot.py -p 2222 -b "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"

# Connect from another machine
ssh -p 2222 <honeypot-ip>
# Try username/password combinations, then run fake commands

# Generate report from logs
python3 honeypot.py --report logs/
```

### Arguments
| Argument | Description | Default |
|----------|-------------|---------|
| `-p, --port` | Listen port | `2222` |
| `-b, --banner` | SSH banner string | `SSH-2.0-OpenSSH_7.4` |
| `--report DIR` | Generate threat report from logs | — |
| `--log-dir` | Directory for session logs | `logs/` |

## Logged Data
- Source IP and port
- Connection timestamp
- Username and password attempted
- Commands entered during session
- Session duration

## Skills Demonstrated
- Network service emulation
- Threat intelligence collection
- Attacker behavior observation
- Log analysis & reporting