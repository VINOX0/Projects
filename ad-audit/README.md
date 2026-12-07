# Active Directory Security Assessment Script

A PowerShell script that audits a Windows Active Directory lab environment for common identity-security misconfigurations: stale accounts, passwords set to never expire, privileged group memberships, weak password policies, and unused service accounts.

> ⚠️ **Educational use only.** Run against an AD lab you own or have explicit authorization to assess.

## Features
- Identifies stale/disabled user accounts
- Finds accounts with "Password Never Expires"
- Enumerates Domain Admins and Enterprise Admins membership
- Checks password policy complexity, length, and history
- Detects service accounts with SPNs (Kerberoasting targets)
- Finds accounts with no recent logon
- HTML and CSV report output

## Project Structure
```
ad-audit/
├── ad-audit.ps1           # PowerShell audit script
├── README.md
├── samples/
│   └── README.md
├── output/
│   └── README.md          # Where to save reports
```

## Prerequisites
- Windows Server with Active Directory Domain Services
- PowerShell 5.1+ with the `ActiveDirectory` module
- Run as a domain user with read access to AD

## Usage
```powershell
# Run full audit, save HTML + CSV
.\ad-audit.ps1 -OutDir ./output -Format Both

# CSV only
.\ad-audit.ps1 -OutDir ./output -Format Csv

# HTML only, verbose
.\ad-audit.ps1 -OutDir ./output -Format Html -Verbose
```

### Parameters
| Parameter | Description | Default |
|-----------|-------------|---------|
| `-OutDir` | Output directory for reports | `./output` |
| `-Format` | `Html`, `Csv`, or `Both` | `Both` |
| `-Verbose` | Show detailed progress | disabled |

## Audit Checks
| Check | Severity | Description |
|-------|----------|-------------|
| Stale Accounts | High | No logon in >90 days |
| Password Never Expires | High | UserAccountControl flag set |
| Domain Admins | Critical | Members of privileged groups |
| Weak Password Policy | Medium | Password history < 24, complexity disabled |
| SPN Accounts | Medium | Kerberoasting targets (service accounts) |
| Disabled Accounts | Medium | Disabled but not removed |

## Skills Demonstrated
- Active Directory security assessment
- Identity & privilege auditing
- PowerShell automation
- Security reporting (HTML/CSV)
- Remediation guidance