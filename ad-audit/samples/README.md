# Sample AD Environment

Set up a test AD lab with:
- Windows Server 2019/2022 with AD DS
- A few test users (some stale, some with "Password Never Expires")
- Test users in Domain Admins group
- A service account with an SPN

Run the audit:
```powershell
.\ad-audit.ps1 -OutDir ./output -Format Both -Verbose
```