# RateMyKeyVault

![RateMyKeyVault](ratemykeyvault.png)

Find the Azure Key Vaults in your subscriptions, pick the ones to assess, grade each one **A to F**, and see exactly which change lifts the grade.

RateMyKeyVault is a read-only Blazor Server app built the same way as [RateMyWAF](https://github.com/gsuttie/ratemywaf): same .NET version, same look, same A–F model with a 100-point score and hard caps. It never changes an Azure resource and never reads a secret value.

The flow is three steps: **Scope** (tenant and subscriptions) → **Vaults** (the key vaults found; tick the ones to rate) → **Grades** (A–F per vault, score breakdown, improvements with the grade each one produces, findings with fixes, a per-vault PowerShell fix script, Word reports).

## Scoring model

100 points across six weighted categories, mapped to a letter, with hard caps.

| Category | Points | What earns it |
|---|---|---|
| Access control | 25 | Azure RBAC permission model 15 · least-privilege access policies 10 (deductions for policies granting `purge` or `all`, and for more than five policies) |
| Network exposure | 20 | Firewall default action Deny 12 (+3 when public network access is disabled entirely) · private endpoint 5 |
| Data protection | 20 | Soft delete 8 · purge protection 12 |
| Logging & monitoring | 15 | AuditEvent diagnostic log enabled 10 · flowing to Log Analytics 5 |
| Secret & certificate hygiene | 15 | Every enabled secret, key and certificate has an expiry date 8 (pro-rated) · nothing expired 5 · nothing expiring within 30 days 2 |
| Hardening extras | 5 | VM / template / disk-encryption access flags off 2 · 90-day soft-delete retention 2 · Premium SKU 1 |

Grade bands: **A** ≥ 90 · **B** ≥ 75 · **C** ≥ 60 · **D** ≥ 45 · **E** ≥ 30 · **F** below.

Caps: open to all networks → at most **C** · soft delete off → at most **C** · purge protection off → at most **B** · audit logging off → at most **B** · expired items still enabled → at most **B**.

A vault whose contents cannot be listed (firewall, missing permission, private-endpoint-only DNS, wrong tenant) is rated on its configuration alone and gets partial credit for hygiene. The Grades page then shows a warning naming the vault and the error (for a firewall block, including the client IP that was refused), with a plain-language "what it means" and "how to fix" next to the vault.

Every improvement is listed with the points it gains and the grade it would produce, so the biggest win is always visible.

## Running it

Prerequisites: .NET 10 SDK, Azure CLI, and a signed-in account with Reader access to the subscriptions you want to scan.

```powershell
az login                       # optionally: az login --tenant <tenant-id>
cd src/RateMyKeyVault
dotnet run
```

Open <http://localhost:5220>. Choose the subscriptions (only those containing key vaults are highlighted), find the vaults, tick the ones to rate, and read the grades.

No Azure access? Click **Try with sample data** on the home page. The flow then runs on a realistic built-in estate of seven vaults that covers every grade band, without calling Azure.

### Authentication

> [!WARNING]
> **RateMyKeyVault has no login of its own.** Every visitor to the site uses the same Azure credential the app was started with, and one shared token cache serves them all. Run it on your own workstation, or put it behind authentication you control (for example App Service Easy Auth or a reverse proxy). If you host it on App Service with a managed identity and no auth in front, **anyone who can reach the URL can see the configuration of every vault that identity can read.**

The app uses `AzureCliCredential` by default. To run it somewhere without the Azure CLI (App Service, a container with a managed identity), set `Azure:Credential` to `Default` in `appsettings.json` or as the environment variable `Azure__Credential=Default` to use `DefaultAzureCredential`.

The credential needs:

- **Reader** on the subscriptions, for discovery, vault properties and diagnostic settings.
- **Key Vault Reader** on the vaults (or `list` on secrets, keys and certificates in access-policy vaults), for the hygiene check. This role reads *metadata only*: names, enabled state, expiry dates. It cannot read a secret value or key material, and the app never asks for one.

Vaults whose firewall blocks the machine running the app, or that are reachable only through a private endpoint, show up with their hygiene category marked "could not be listed" and are still graded on everything else.

### What the scan reads

Everything is read-only:

- Azure Resource Graph: key vaults with SKU, permission model, access policies, soft delete / purge protection / retention, platform access flags, public network access, firewall rules, private endpoint connections
- ARM `GET`: diagnostic settings (is the `AuditEvent` log enabled and where does it go)
- Key Vault data plane `GET` (`/secrets`, `/keys`, `/certificates`): item metadata, used to find items without expiry dates, expired items and items expiring soon. The key and secret Azure manages behind a certificate are recognised and rated once, via the certificate.

The fix scripts it generates are PowerShell (Az.KeyVault / Az.Monitor) you review and run yourself.

## Tests

```powershell
dotnet test
```

The suite covers the rating engine (every category and cap), findings, JSON parsing of the Resource Graph / ARM / data-plane shapes, data-plane error explanations, a scan against a canned Azure API, fix scripts, Word/HTML reports, the sample estate, and the Blazor components (bUnit).

## Project layout

```
src/RateMyKeyVault/
  Components/Pages       Home, KeyVaultsPage
  Components/Shared      KeyVaultFlow (wizard), ScopeStep, VaultsStep, GradesStep, VaultDetail, modals, badges
  Services/
    KeyVaultRatingService    The A–F engine
    KeyVaultDiscoveryService Resource Graph / ARM / data-plane discovery and parsing
    KeyVaultFindingsBuilder  Findings with remediation guidance
    KeyVaultReportService    Summary and detailed-findings reports (docx + HTML preview)
    FixScriptService         PowerShell remediation script per vault
    DemoDataService          The sample estate
tests/RateMyKeyVault.Tests   xUnit + bUnit
```

### Browser walkthrough

`tests/e2e/walkthrough.mjs` drives the running app in headless Chromium through the whole flow on sample data (scope, vault selection, grades, findings, item lists, fix script, reports, reload, dark theme, mobile) and fails on any browser error:

```powershell
dotnet run --project src/RateMyKeyVault    # in one terminal
cd tests/e2e; npm install; npx playwright install chromium; npm test
```

Set `PW_EXE` to a Chromium executable to use an existing browser instead of the one Playwright downloads.

## 🎥 Watch on YouTube

[![Owner on Azure but can't read blobs? Here's why | Azure Greg #Shorts](https://img.youtube.com/vi/kntFIKgbqww/hqdefault.jpg)](https://www.youtube.com/shorts/kntFIKgbqww)

This Short covers control plane vs data plane RBAC on Azure, which also applies to Key Vault RBAC when you grant access for this tool.

[![Subscribe on YouTube](https://img.shields.io/badge/YouTube-Subscribe-red?logo=youtube)](https://www.youtube.com/@GregorSuttie?sub_confirmation=1) New Azure and GitHub videos every week.
