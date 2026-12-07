# Phishing Email Detection Tool

A Python CLI tool that parses `.eml` email files, extracts indicators of compromise (URLs, attachments, sender/recipient headers), checks them against threat-intelligence APIs, and scores each email for phishing likelihood.

> ⚠️ **Educational use only.** Analyze emails from your own lab or samples you have permission to examine.

## Features
- Parses `.eml` files (RFC 822 / MIME)
- Extracts sender, recipient, subject, date, and received headers
- Extracts URLs from body and HTML parts
- Lists attachments with file names, sizes, and MIME types
- Checks URLs against VirusTotal / URLScan.io (optional API keys)
- Scoring engine: suspicious TLDs, URL shorteners, mismatched display URLs, urgent language keywords
- JSON and plain-text reports

## Project Structure
```
phishing-detector/
├── detector.py              # CLI entry point
├── requirements.txt         # Python dependencies
├── samples/                 # Sample .eml files for testing
│   └── README.md
├── modules/
│   ├── __init__.py
│   ├── parser.py            # .eml parsing & header extraction
│   ├── extractor.py         # URL & attachment extraction
│   ├── scoring.py           # Phishing risk scoring rules
│   ├── intel.py             # Threat-intelligence API checks
│   └── report.py            # JSON / text report builder
```

## Installation
```bash
cd phishing-detector
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Analyze a single email and print results
python3 detector.py -f samples/sample_phishing.eml

# Save JSON report to file
python3 detector.py -f samples/sample_phishing.eml -o report.json --format json

# Analyze with VirusTotal lookup (set your API key env var)
export VIRUSTOTAL_API_KEY="your_key_here"
python3 detector.py -f samples/sample_phishing.eml --vt
```

### Arguments
| Argument | Description | Default |
|----------|-------------|---------|
| `-f, --file` | Path to `.eml` file (required) | — |
| `-o, --output` | Output filename (without extension) | `phishing_report` |
| `--format` | `json`, `text`, or `both` | `both` |
| `--vt` | Enable VirusTotal URL lookups | disabled |
| `--us` | Enable URLScan.io lookups | disabled |

## Scoring Rules
| Rule | Weight | Description |
|------|--------|-------------|
| URL shortener (bit.ly, t.co, etc.) | +20 | Commonly used to hide malicious destinations |
| Suspicious TLD (.xyz, .top, .buzz, etc.) | +15 | Frequently abused by threat actors |
| Display URL != actual URL | +25 | Hyperlink text doesn't match href destination |
| Urgent language ("verify now", "suspended", etc.) | +10 | Social engineering pressure tactics |
| Attachment with dangerous extension (.exe, .js, .vbs, etc.) | +20 | Potential malware delivery |
| Missing SPF/DKIM/DMARC alignment | +10 | Email authentication failures |
| VirusTotal detections > 0 | +30 per hit | Known malicious URL |

**Risk bands:** 0–29 = Low, 30–59 = Medium, 60+ = High

## Skills Demonstrated
- Email protocol analysis (SMTP/MIME headers)
- Indicator of Compromise (IOC) extraction
- Threat-intelligence API integration
- Risk scoring and prioritization
- Structured security reporting