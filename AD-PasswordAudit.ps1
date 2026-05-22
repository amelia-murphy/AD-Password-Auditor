<#
.SYNOPSIS
    Audits Active Directory user accounts across single or multi-forest environments
    for password expiry settings and password age compliance.

.DESCRIPTION
    This script connects to one or more Active Directory Domain Controllers (across
    forests if required) and reports on:
      1. User and service accounts where 'Password Never Expires' is enabled.
      2. User and service accounts (including service accounts) whose password has
         not been rotated in the last N days (default: 365).

    The script prompts interactively for Domain Controller hostnames and credentials
    so that no secrets are stored on disk or in the script itself.

    Results are exported to timestamped CSV files for review and ticketing.

.PARAMETER PasswordAgeDays
    Threshold (in days) for flagging stale passwords. Defaults to 365.

.PARAMETER OutputPath
    Directory where CSV reports will be written. Defaults to the current directory.

.PARAMETER IncludeDisabled
    Include disabled accounts in the report. By default disabled accounts are skipped.

.EXAMPLE
    .\AD-PasswordAudit.ps1

.EXAMPLE
    .\AD-PasswordAudit.ps1 -PasswordAgeDays 180 -OutputPath C:\Audits -IncludeDisabled

.NOTES
    Author : AD Audit Toolkit
    Requires: PowerShell 5.1+, RSAT ActiveDirectory module
    Permissions: A domain account with read access to user objects in each target
                 domain. Read-only Domain Controller (RODC) account is sufficient.
#>

[CmdletBinding()]
param(
    [int]$PasswordAgeDays = 365,

    [string]$OutputPath = (Get-Location).Path,

    [switch]$IncludeDisabled
)

#region --- Pre-flight checks ---------------------------------------------------

Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host "  Active Directory Password Audit" -ForegroundColor Cyan
Write-Host "  Multi-Forest Compatible" -ForegroundColor Cyan
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host ""

# Ensure the ActiveDirectory module is present
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "The ActiveDirectory PowerShell module is not installed. Install RSAT-AD-PowerShell and re-run."
    exit 1
}
Import-Module ActiveDirectory -ErrorAction Stop

# Validate / create output directory
if (-not (Test-Path -Path $OutputPath)) {
    try {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    } catch {
        Write-Error "Unable to create output path '$OutputPath': $($_.Exception.Message)"
        exit 1
    }
}

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

#endregion ---------------------------------------------------------------------

#region --- Collect Domain Controllers / Forests -------------------------------

Write-Host "Enter the Domain Controller (DC) FQDN or IP address for each forest/domain you want to audit." -ForegroundColor Yellow
Write-Host "Submit a blank entry when finished." -ForegroundColor Yellow
Write-Host ""

$dcList = @()
$index  = 1
while ($true) {
    $dc = Read-Host "Domain Controller #$index (blank to finish)"
    if ([string]::IsNullOrWhiteSpace($dc)) {
        if ($dcList.Count -eq 0) {
            Write-Host "  At least one DC must be provided." -ForegroundColor Red
            continue
        }
        break
    }
    $dcList += $dc.Trim()
    $index++
}

Write-Host ""
Write-Host "DCs queued for audit:" -ForegroundColor Green
$dcList | ForEach-Object { Write-Host "   - $_" -ForegroundColor Green }
Write-Host ""

#endregion ---------------------------------------------------------------------

#region --- Credential prompt --------------------------------------------------

$useSameCred = Read-Host "Use the SAME credential for every DC? (Y/N)"
$credentialMap = @{}

if ($useSameCred -match '^[Yy]') {
    $cred = Get-Credential -Message "Enter the credential to use for ALL listed Domain Controllers (e.g. DOMAIN\username)"
    foreach ($dc in $dcList) { $credentialMap[$dc] = $cred }
} else {
    foreach ($dc in $dcList) {
        $cred = Get-Credential -Message "Enter credential for $dc (e.g. DOMAIN\username)"
        $credentialMap[$dc] = $cred
    }
}

#endregion ---------------------------------------------------------------------

#region --- Audit logic --------------------------------------------------------

$neverExpireResults = New-Object System.Collections.Generic.List[object]
$staleResults       = New-Object System.Collections.Generic.List[object]
$thresholdDate      = (Get-Date).AddDays(-1 * $PasswordAgeDays)

# Properties to retrieve. Comment/expand if your environment requires more fields.
$adProperties = @(
    'SamAccountName',
    'UserPrincipalName',
    'DisplayName',
    'DistinguishedName',
    'Enabled',
    'PasswordNeverExpires',
    'PasswordLastSet',
    'PasswordNotRequired',
    'LastLogonDate',
    'whenCreated',
    'Description',
    'servicePrincipalName',
    'memberOf'
)

foreach ($dc in $dcList) {
    Write-Host "-----------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "Querying $dc ..." -ForegroundColor Cyan

    try {
        # Identify the domain this DC belongs to (works for trusted/untrusted forests
        # because we authenticate per DC using its own credential).
        $domainInfo = Get-ADDomain -Server $dc -Credential $credentialMap[$dc] -ErrorAction Stop
        $domainName = $domainInfo.DNSRoot
        $forestName = (Get-ADForest -Server $dc -Credential $credentialMap[$dc] -ErrorAction Stop).Name
        Write-Host "  Domain: $domainName  |  Forest: $forestName" -ForegroundColor DarkGray

        # Build the filter. Skip disabled accounts unless -IncludeDisabled was set.
        $filter = if ($IncludeDisabled) { '*' } else { 'Enabled -eq $true' }

        $users = Get-ADUser -Server $dc `
                            -Credential $credentialMap[$dc] `
                            -Filter $filter `
                            -Properties $adProperties `
                            -ErrorAction Stop

        Write-Host "  Retrieved $($users.Count) accounts. Analysing..." -ForegroundColor DarkGray

        foreach ($u in $users) {

            # Heuristic to classify service accounts. Tune to match your naming
            # conventions or OU layout.
            $isServiceAccount = $false
            if ($u.servicePrincipalName -and $u.servicePrincipalName.Count -gt 0) { $isServiceAccount = $true }
            if ($u.SamAccountName -match '^(svc|sa|srv|service)[-_.]') { $isServiceAccount = $true }
            if ($u.DistinguishedName -match 'OU=Service Accounts') { $isServiceAccount = $true }

            $accountType = if ($isServiceAccount) { 'ServiceAccount' } else { 'UserAccount' }

            $baseRecord = [PSCustomObject]@{
                Forest               = $forestName
                Domain               = $domainName
                DomainController     = $dc
                AccountType          = $accountType
                SamAccountName       = $u.SamAccountName
                DisplayName          = $u.DisplayName
                UserPrincipalName    = $u.UserPrincipalName
                Enabled              = $u.Enabled
                PasswordNeverExpires = $u.PasswordNeverExpires
                PasswordLastSet      = $u.PasswordLastSet
                PasswordAgeDays      = if ($u.PasswordLastSet) { [int]((Get-Date) - $u.PasswordLastSet).TotalDays } else { $null }
                LastLogonDate        = $u.LastLogonDate
                WhenCreated          = $u.whenCreated
                Description          = $u.Description
                OU                   = ($u.DistinguishedName -replace '^CN=[^,]+,','')
            }

            # Bucket 1 - Password Never Expires
            if ($u.PasswordNeverExpires -eq $true) {
                $neverExpireResults.Add($baseRecord)
            }

            # Bucket 2 - Password not rotated in last N days
            # If PasswordLastSet is $null the account has never had a password set
            # (often newly created or 'user must change at next logon'); flag it.
            if (-not $u.PasswordLastSet -or $u.PasswordLastSet -lt $thresholdDate) {
                $staleResults.Add($baseRecord)
            }
        }

        Write-Host "  Done with $dc." -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to query $dc : $($_.Exception.Message)"
        continue
    }
}

#endregion ---------------------------------------------------------------------

#region --- Export -------------------------------------------------------------

$neverExpireCsv = Join-Path $OutputPath "AD_PasswordNeverExpires_$timestamp.csv"
$staleCsv       = Join-Path $OutputPath "AD_StalePasswords_${PasswordAgeDays}days_$timestamp.csv"

if ($neverExpireResults.Count -gt 0) {
    $neverExpireResults | Sort-Object Forest, Domain, SamAccountName |
        Export-Csv -Path $neverExpireCsv -NoTypeInformation -Encoding UTF8
}
if ($staleResults.Count -gt 0) {
    $staleResults | Sort-Object Forest, Domain, PasswordLastSet |
        Export-Csv -Path $staleCsv -NoTypeInformation -Encoding UTF8
}

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host "  AUDIT SUMMARY" -ForegroundColor Cyan
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host ("  Password Never Expires   : {0,6} account(s)" -f $neverExpireResults.Count) -ForegroundColor Yellow
Write-Host ("  Stale Password (> $PasswordAgeDays days): {0,6} account(s)" -f $staleResults.Count) -ForegroundColor Yellow
Write-Host ""
if ($neverExpireResults.Count -gt 0) { Write-Host "  Report: $neverExpireCsv" -ForegroundColor Green }
if ($staleResults.Count       -gt 0) { Write-Host "  Report: $staleCsv"       -ForegroundColor Green }
Write-Host "===========================================================" -ForegroundColor Cyan

#endregion ---------------------------------------------------------------------
