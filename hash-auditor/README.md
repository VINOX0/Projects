# Password Hash Cracker & Strength Auditor

A Python tool that cracks common password hash types (MD5, SHA1, SHA256, NTLM) using wordlist and rule-based attacks, then audits a password dump for weak credentials and recommends remediation.

> ⚠️ **Educational use only.** Crack hashes from systems you own or have explicit permission to test.

## Features
- Supports MD5, SHA1, SHA256, SHA512, NTLM (MD4-based)
- Wordlist dictionary attack
- Simple mutation rules (capitalization, leetspeak, year suffixes)
- Progress reporting and cracked hash display
- Strength audit report: weak/medium/strong password distribution
- Remediation recommendations per account

## Project Structure
```
hash-auditor/
├── cracker.py             # CLI entry point
├── requirements.txt       # Python dependencies
├── README.md
├── wordlists/
│   └── common.txt         # Sample wordlist
├── samples/
│   └── hashes.txt         # Sample hash dump
├── modules/
│   ├── __init__.py
│   ├── hashes.py          # Hash algorithm implementations
│   ├── rules.py           # Password mutation rules
│   ├── auditor.py         # Strength assessment & reporting
│   └── report.py          # JSON / text report builder
```

## Installation
```bash
cd hash-auditor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Crack hashes using a wordlist
python3 cracker.py -f samples/hashes.txt -w wordlists/common.txt -o cracked.json

# Audit strength without cracking (identify weak hashes by length/format)
python3 cracker.py -f samples/hashes.txt --audit-only -o audit.json

# Verbose mode
python3 cracker.py -f hashes.txt -w wordlist.txt -v
```

### Arguments
| Argument | Description | Default |
|----------|-------------|---------|
| `-f, --file` | Hash dump file (user:hash format) | — |
| `-w, --wordlist` | Wordlist file for dictionary attack | — |
| `-o, --output` | Output JSON filename | `results.json` |
| `--audit-only` | Skip cracking, assess strength only | disabled |
| `-v, --verbose` | Show progress | disabled |

## Hash Format
```
username:hash
jdoe:5f4dcc3b5aa765d61d8327deb882cf99
admin:21232f297a57a5a743894a0e4a801fc3
```

## Skills Demonstrated
- Cryptography fundamentals (hashing algorithms)
- Password attack methodology (dictionary, rules)
- Defensive password policy assessment
- Structured security reporting