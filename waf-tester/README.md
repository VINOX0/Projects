# Web Application Firewall Rule Set & Tester

A ModSecurity WAF rule set targeting the OWASP Top 10, paired with a deliberately vulnerable Flask application for testing. Includes test scripts to verify rules block attacks while allowing legitimate traffic.

> ⚠️ **Educational use only.** Deploy the vulnerable app in an isolated lab, never on production.

## Features
- ModSecurity v3 rules for SQLi, XSS, path traversal, command injection
- Custom rules for sensitive path access and rate limiting
- Vulnerable Flask app with intentional injection points
- Docker Compose orchestration (nginx + ModSecurity + Flask app)
- Automated test suite (pass/block verification)
- Before/after comparison (app without WAF vs with WAF)

## Project Structure
```
waf-tester/
├── README.md
├── docker-compose.yml       # nginx + ModSecurity + vulnerable app
├── Dockerfile.waf           # nginx with ModSecurity module
├── app/
│   ├── app.py               # Vulnerable Flask application
│   ├── requirements.txt     # Flask, etc.
│   └── templates/           # Simple HTML templates
├── waf/
│   ├── modsecurity.conf     # ModSecurity main config
│   ├── rules/
│   │   ├── sqli.conf        # SQL injection rules
│   │   ├── xss.conf         # Cross-site scripting rules
│   │   ├── traversal.conf   # Path traversal rules
│   │   └── custom.conf      # Custom app-specific rules
│   └── unicode.mapping      # Unicode mapping file
├── tests/
│   └── test_waf.py          # Automated WAF test suite
└── results/
    └── README.md            # Where to save test evidence
```

## Installation
```bash
cd waf-tester
docker compose up --build
```

## Usage
```bash
# Start the stack
docker compose up -d

# Run the WAF test suite
python3 tests/test_waf.py http://localhost:8080

# Test manually
curl "http://localhost:8080/search?q=test"              # Should pass (200)
curl "http://localhost:8080/search?q=1' OR '1'='1"      # Should be blocked (403)
curl "http://localhost:8080/page?name=../../etc/passwd"  # Should be blocked (403)
```

## Detection Rules
| Rule | Severity | Detects |
|------|----------|---------|
| SQLi | Critical | `' OR 1=1`, `UNION SELECT`, `DROP TABLE`, `exec(` |
| XSS | Critical | `<script>`, `javascript:`, `onerror=`, `alert(` |
| Path Traversal | High | `../`, `..\\`, `/etc/passwd`, `/proc/` |
| Command Injection | High | `;`, `|`, `&&`, `whoami`, `cat /etc/passwd` |
| Sensitive Path | Medium | `/admin`, `/.env`, `/config.php` |

## Skills Demonstrated
- Web application firewall rule engineering
- OWASP Top 10 attack patterns
- Defense-in-depth architecture
- Security testing & validation
- Docker container orchestration