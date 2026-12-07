<#
.SYNOPSIS
    Active Directory Security Assessment Script
.DESCRIPTION
    Audits an AD lab for common identity-security misconfigurations.
.NOTES
    Requires the ActiveDirectory PowerShell module and domain read access.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutDir = "./output",

    [Parameter(Mandatory = $false)]
    [ValidateSet("Html", "Csv", "Both")]
    [string]$Format = "Both"
)

$ErrorActionPreference = "Stop"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (-not (Get-Module -ListAvailable ActiveDirectory)) {
    Write-Error "ActiveDirectory module not found. Install RSAT/AD DS tools."
    exit 1
}

Import-Module ActiveDirectory

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

Write-Host "[+] Starting Active Directory Security Audit" -ForegroundColor Cyan
Write-Host "[+] Domain: $((Get-ADDomain).Name)" -ForegroundColor Cyan
Write-Host ""

# 1. Stale Accounts (no logon in 90 days)
Write-Verbose "[*] Checking stale accounts..."
$staleAccounts = Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 |
    Where-Object { $_.objectClass -eq "user" } |
    Select-Object Name, SamAccountName, LastLogonDate, Enabled, DistinguishedName

# 2. Password Never Expires
Write-Verbose "[*] Checking password never expires..."
$pwdNeverExpires = Get-ADUser -Filter {PasswordNeverExpires -eq $true} -Properties PasswordNeverExpires |
    Select-Object Name, SamAccountName, PasswordNeverExpires, Enabled

# 3. Privileged Group Membership
Write-Verbose "[*] Checking privileged groups..."
$privGroups = "Domain Admins", "Enterprise Admins", "Schema Admins", "Account Operators"
$privMembership = foreach ($grp in $privGroups) {
    try {
        $adGroup = Get-ADGroup -Identity $grp -ErrorAction Stop
        $members = Get-ADGroupMember -Identity $adGroup -ErrorAction SilentlyContinue |
            Select-Object Name, SamAccountName, objectClass
        [pscustomobject]@{
            Group = $grp
            Members = ($members | ConvertTo-Json -Compress)
        }
    } catch {
        Write-Verbose "    Could not enumerate $grp"
    }
}

# 4. Password Policy
Write-Verbose "[*] Checking password policy..."
$domain = Get-ADDomain
$pwdPolicy = [pscustomobject]@{
    MinPasswordLength    = $domain.MinPasswordLength
    PasswordHistoryCount = $domain.PasswordHistoryCount
    ComplexityEnabled    = $domain.PasswordComplexityEnabled
    LockoutDuration      = $domain.LockoutDuration
    LockoutObservationWindow = $domain.LockoutObservationWindow
    MaxPasswordAge       = $domain.MaxPasswordAge
}

# 5. SPN Accounts (Kerberoasting targets)
Write-Verbose "[*] Checking SPN accounts..."
$spnAccounts = Get-ADUser -Filter {ServicePrincipalName -ne '$null'} -Properties ServicePrincipalName |
    Select-Object Name, SamAccountName, ServicePrincipalName

# 6. Disabled Accounts
Write-Verbose "[*] Checking disabled accounts..."
$disabledAccounts = Get-ADUser -Filter {Enabled -eq $false} |
    Select-Object Name, SamAccountName, DistinguishedName

# ------------------------------------------------------------
# Reporting
# ------------------------------------------------------------
Write-Host "[+] Generating reports..." -ForegroundColor Cyan

$auditResults = [pscustomobject]@{
    AuditDate         = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Domain            = (Get-ADDomain).Name
    StaleAccounts     = $staleAccounts
    PwdNeverExpires   = $pwdNeverExpires
    PrivilegedGroups  = $privMembership
    PasswordPolicy    = $pwdPolicy
    SPNAccounts       = $spnAccounts
    DisabledAccounts  = $disabledAccounts
}

$baseName = "AD_Audit_$Stamp"

if ($Format -in @("Csv", "Both")) {
    $staleAccounts | Export-Csv -Path "$OutDir/$baseName`_StaleAccounts.csv" -NoTypeInformation
    $pwdNeverExpires | Export-Csv -Path "$OutDir/$baseName`_PwdNeverExpires.csv" -NoTypeInformation
    $spnAccounts | Export-Csv -Path "$OutDir/$baseName`_SPNAccounts.csv" -NoTypeInformation
    $disabledAccounts | Export-Csv -Path "$OutDir/$baseName`_DisabledAccounts.csv" -NoTypeInformation
    Write-Host "[+] CSV reports saved to $OutDir" -ForegroundColor Green
if ($Format -in @("Html", "Both")) {
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Active Directory Security Audit</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem; background: #f5f7fa; }
h1 { color: #1a1a2e; }
.card { background: white; padding: 1.5rem; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 1rem; }
table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
th, td { text-align: left; padding: 0.5rem; border-bottom: 1px solid #ddd; }
th { background: #1a1a2e; color: white; }
.critical { color: #c0392b; font-weight: bold; }
.high { color: #e67e22; font-weight: bold; }
.medium { color: #f39c12; font-weight: bold; }
.muted { color: #7f8c8d; font-size: 0.9rem; }
</style>
</head>
<body>
<h1>Active Directory Security Audit</h1>
<div class="card">
<p><strong>Domain:</strong> $($auditResults.Domain)</p>
<p><strong>Audit Date:</strong> $($auditResults.AuditDate)</p>
</div>

<div class="card">
<h2 class="critical">Stale Accounts (&gt;90 days)</h2>
<p class="muted">Count: $($auditResults.StaleAccounts.Count)</p>
<table><thead><tr><th>Name</th><th>SamAccountName</th><th>LastLogonDate</th><th>Enabled</th></tr></thead>
<tbody>
$($auditResults.StaleAccounts | ForEach-Object { "<tr><td>$($_.Name)</td><td>$($_.SamAccountName)</td><td>$($_.LastLogonDate)</td><td>$($_.Enabled)</td></tr>" } -join "")
</tbody></table>
</div>

<div class="card">
<h2 class="high">Password Never Expires</h2>
<p class="muted">Count: $($auditResults.PwdNeverExpires.Count)</p>
<table><thead><tr><th>Name</th><th>SamAccountName</th><th>Enabled</th></tr></thead>
<tbody>
$($auditResults.PwdNeverExpires | ForEach-Object { "<tr><td>$($_.Name)</td><td>$($_.SamAccountName)</td><td>$($_.Enabled)</td></tr>" } -join "")
</tbody></table>
</div>

<div class="card">
<h2 class="critical">Privileged Group Membership</h2>
<table><thead><tr><th>Group</th><th>Members</th></tr></thead>
<tbody>
$($auditResults.PrivilegedGroups | ForEach-Object { "<tr><td>$($_.Group)</td><td>$($_.Members)</td></tr>" } -join "")
</tbody></table>
</div>

<div class="card">
<h2 class="medium">Password Policy</h2>
<table>
<tr><td>Min Password Length</td><td>$($auditResults.PasswordPolicy.MinPasswordLength)</td></tr>
<tr><td>Password History Count</td><td>$($auditResults.PasswordPolicy.PasswordHistoryCount)</td></tr>
<tr><td>Complexity Enabled</td><td>$($auditResults.PasswordPolicy.ComplexityEnabled)</td></tr>
<tr><td>Lockout Duration</td><td>$($auditResults.PasswordPolicy.LockoutDuration)</td></tr>
<tr><td>Max Password Age</td><td>$($auditResults.PasswordPolicy.MaxPasswordAge)</td></tr>
</table>
</div>

<div class="card">
<h2 class="medium">SPN Accounts (Kerberoasting Targets)</h2>
<p class="muted">Count: $($auditResults.SPNAccounts.Count)</p>
<table><thead><tr><th>Name</th><th>SamAccountName</th><th>SPN</th></tr></thead>
<tbody>
$($auditResults.SPNAccounts | ForEach-Object { "<tr><td>$($_.Name)</td><td>$($_.SamAccountName)</td><td>$($_.ServicePrincipalName)</td></tr>" } -join "")
</tbody></table>
</div>

<div class="card">
<h2 class="medium">Disabled Accounts</h2>
<p class="muted">Count: $($auditResults.DisabledAccounts.Count)</p>
<table><thead><tr><th>Name</th><th>SamAccountName</th><th>DistinguishedName</th></tr></thead>
<tbody>
$($auditResults.DisabledAccounts | ForEach-Object { "<tr><td>$($_.Name)</td><td>$($_.SamAccountName)</td><td>$($_.DistinguishedName)</td></tr>" } -join "")
</tbody></table>
</div>

<div class="card">
<h2>Remediation Recommendations</h2>
<ul>
<li>Disable or remove stale accounts (&gt;90 days inactive).</li>
<li>Remove "Password Never Expires" from all user accounts.</li>
<li>Review and minimize Domain Admins / Enterprise Admins membership.</li>
<li>Enforce password complexity and minimum length of 14+ characters.</li>
<li>Review service accounts with SPNs; use Managed Service Accounts (gMSA) where possible.</li>
<li>Remove or decommission disabled accounts after documentation.</li>
</ul>
</div>

<div class="card muted">
<p><em>Generated by AD Security Assessment Script. For lab/authorized use only.</em></p>
</div>
</body>
</html>
"@
    $html | Out-File -FilePath "$OutDir/$baseName`_Report.html" -Encoding utf8
    Write-Host "[+] HTML report saved to $OutDir/$baseName`_Report.html" -ForegroundColor Green
}

Write-Host ""
Write-Host "[+] Active Directory Security Audit complete." -ForegroundColor Cyan
}