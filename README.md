# AD Password Audit

A PowerShell script to audit Active Directory user accounts (including service accounts) for two common password-hygiene issues:

1. **Accounts where `Password Never Expires` is enabled.**
2. **Accounts whose password has not been rotated within the last N days** (default: **365**).

Built for **multi-forest** Active Directory environments — you can point it at any number of Domain Controllers across different forests/domains in a single run, providing distinct credentials for each if required.

---

## Features

- Works across **multiple forests and untrusted domains** in a single execution.
- **Interactive prompts** for DC names and credentials — nothing is hard-coded or stored on disk.
- Classifies accounts as **User** vs **Service Account** using SPNs, naming conventions, and OU placement (tunable).
- Configurable **password-age threshold** (defaults to 365 days).
- Exports clean, timestamped **CSV reports** ready for ticketing or evidence collection.
- Skips disabled accounts by default; switch to include them if needed.
- Console summary at the end of each run.

---

## Requirements

| Component | Version / Notes |
|---|---|
| Windows OS | Windows 10 / 11 / Server 2016+ |
| PowerShell | 5.1 or later |
| Module | `ActiveDirectory` (RSAT — Remote Server Administration Tools) |
| Network | LDAP (TCP 389) / LDAPS (TCP 636) reachability to every target DC |
| Account | A user with **read access** to user objects in each target domain |

Install RSAT if missing (Windows 10/11):

```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

---

## Usage

### Default run (365-day threshold, CSVs written to current directory)
```powershell
.\AD-PasswordAudit.ps1
```

### Custom threshold and output folder
```powershell
.\AD-PasswordAudit.ps1 -PasswordAgeDays 180 -OutputPath C:\Audits
```

### Include disabled accounts
```powershell
.\AD-PasswordAudit.ps1 -IncludeDisabled
```

### What the script will ask you

1. **Domain Controllers** — enter one FQDN/IP per prompt, blank line to finish. Add one DC per forest/domain you want to audit.
2. **Credentials** — choose to reuse one credential for every DC, or supply a different credential per DC (useful for untrusted forests).

> **Important — credential format for cross-forest auth:** always use `DOMAIN\username` or `username@domain.fqdn`, never a bare username. This ensures the script binds to the correct directory when the forests do not trust each other.

---

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-PasswordAgeDays` | `int` | `365` | Flag any account whose `PasswordLastSet` is older than this many days. |
| `-OutputPath` | `string` | Current directory | Folder where CSV reports are written. Created if it does not exist. |
| `-IncludeDisabled` | `switch` | off | Include disabled AD accounts in the audit. |

---

## Output

Two CSVs per run, timestamped `yyyyMMdd_HHmmss`:

| File | Contents |
|---|---|
| `AD_PasswordNeverExpires_<timestamp>.csv` | Accounts with `PasswordNeverExpires = True`. |
| `AD_StalePasswords_<N>days_<timestamp>.csv` | Accounts where `PasswordLastSet` is older than the threshold (or never set). |

Each row contains: Forest, Domain, DomainController, AccountType (User/Service), SamAccountName, DisplayName, UserPrincipalName, Enabled, PasswordNeverExpires, PasswordLastSet, PasswordAgeDays, LastLogonDate, WhenCreated, Description, OU.

---

## How service accounts are detected

A user object is tagged as `ServiceAccount` if **any** of the following is true (tune to your environment in the script):

- It has one or more `servicePrincipalName` values.
- `SamAccountName` matches the regex `^(svc|sa|srv|service)[-_.]` (e.g. `svc-sql`, `sa_backup`, `srv.app`).
- Its DN contains `OU=Service Accounts`.

If your org uses a different naming convention, edit the classification block in the script.

> **Note on gMSAs:** Group Managed Service Accounts (`msDS-GroupManagedServiceAccount`) are stored as a different object class and are not returned by `Get-ADUser`. They auto-rotate their password every 30 days by default and are typically out of scope for this audit. To inventory gMSAs use `Get-ADServiceAccount` separately.

---

## Security considerations

- **No credentials are stored.** They are held in memory only for the duration of the run.
- The script makes **read-only** AD calls (`Get-ADUser`, `Get-ADDomain`, `Get-ADForest`).
- CSV output may contain sensitive information (account names, descriptions, OU paths). Store/transfer accordingly.
- Run from a **secured admin workstation (PAW/SAW)** wherever possible.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `The ActiveDirectory PowerShell module is not installed` | Install RSAT (see Requirements). |
| `Unable to find a default server with Active Directory Web Services running` | The target DC does not have ADWS, or port 9389 is blocked. Point the script at a DC that runs ADWS. |
| `The server has rejected the client credentials` | Wrong username/password, or you supplied a bare username instead of `DOMAIN\username`. |
| `A referral was returned from the server` | Authenticating cross-forest without an explicit credential. Re-run and supply per-DC credentials. |
| Script returns 0 users | The credential lacks read permission, or `-IncludeDisabled` is needed for your environment. |

---

## Roadmap / ideas

- HTML report with summary charts.
- Direct push to a SIEM / Splunk HEC endpoint.
- gMSA inventory (`Get-ADServiceAccount`) merged into the same report.
- Optional filter by OU or group membership.

---

## Contributing

PRs welcome. Please:
1. Open an issue describing the change.
2. Keep the script PowerShell 5.1 compatible (no PS7-only syntax).
3. Avoid introducing external module dependencies beyond `ActiveDirectory`.

---

## License

MIT — see `LICENSE` (add one before publishing).

---

## Disclaimer

Provided as-is, with no warranty. Test in a non-production forest before running broadly. The author is not responsible for any operational impact resulting from misuse.
