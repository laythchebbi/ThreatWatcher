# Tenant Allow/Block List sync

`Sync-ThreatWatcherBlockList.ps1` runs in your own Microsoft 365 tenant on a schedule. It pulls
the list of lookalikes you confirmed in Threat Watcher, checks that Threat Watcher signed it,
and adds them to the Defender for Office 365 Tenant Allow/Block List as sender and URL blocks.
Microsoft offers no Graph API for this list, so it has to go through Exchange Online
PowerShell.

What it does on each run:

- Refuses the whole feed if the signature, key ID, account, or dates do not check out, or if
  it is not newer than the last feed it applied.
- Skips any entry for a domain in your `ProtectedDomains` list or Threat Watcher's own list
  of your watched and partner domains, any entry with no expiry or one more than 90 days out,
  and anything that is not a plain host name.
- Adds new entries with `-ExpirationDate` (at most `MaxNewPerRun` per run), updates changed
  expiry dates, and removes entries it created that are no longer in the feed.
- Never changes or removes an entry it did not create. It records the `Identity` of each entry
  it creates and changes or removes by that `Identity` only. If the value is already in the
  list it logs `exists_not_ours`; if an admin replaced one of its entries with their own, it
  logs `replaced_not_ours` and lets go of it.
- Reads each list once per run. If the list cannot be read, the run stops without changes.
- Writes one JSON line per action to `LogPath` and its state to `StatePath`.

Each confirmed lookalike becomes three entries: sender `lookalike.example`, sender
`*.lookalike.example` (a sender entry does not cover subdomains), and URL `lookalike.example`
(a URL block without wildcards covers the host, its subdomains and every path). Mail from or
linking to them is quarantined as high confidence phishing, and your users cannot send mail to
them.

Microsoft's own examples show that a URL block on `lookalike.example` also matches a link to
another site that carries the name in its path or query, such as
`scanner.example/report?q=lookalike.example`. Legitimate mail with such a link is quarantined
too. Release it from quarantine if that happens.

## Requirements

- Windows PowerShell 5.1 (ExchangeOnlineManagement 2.0.5 or later), or PowerShell 7 with a
  module version that matches it (3.10.0 or later needs 7.6; 3.5.0 to 3.9.2 need 7.4).
- Windows, because certificate thumbprint sign-in works only there.
- Room in the list: block entries per type are capped at 500 without Defender for Office 365,
  1,000 with Plan 1 and 10,000 with Plan 2.

## Setup

1. **Register an app** in Microsoft Entra (single tenant). Under API permissions add
   Office 365 Exchange Online > Application > `Exchange.ManageAsApp` and grant admin consent.
2. **Create a certificate** with a CSP key (CNG keys are not supported for Exchange app-only
   sign-in), install it in `Cert:\CurrentUser\My` of the account that runs the task, and
   upload the `.cer` to the app:

   ```powershell
   $cert = New-SelfSignedCertificate -DnsName "tw-block-sync" -CertStoreLocation "cert:\CurrentUser\My" -NotAfter (Get-Date).AddYears(1) -KeySpec KeyExchange
   $cert | Export-Certificate -FilePath tw-block-sync.cer
   $cert.Thumbprint
   ```

3. **Give the app a role that can manage the list.** Not verified against a live tenant;
   test before you rely on it.

   - Least privilege, to try first: a custom Exchange role group holding the built-in role
     `Tenant AllowBlockList Manager`, with the app's service principal as a member. Microsoft
     documents each piece: a service principal can join a custom role group, a custom group
     can hold any built-in role, and this role manages the list. No Microsoft page shows the
     combination working, and the list's pages say the role "works only when assigned
     directly in the Exchange admin center" (Roles > Admin roles), which is where a role group
     created this way appears.

     ```powershell
     Connect-MgGraph -Scopes AppRoleAssignment.ReadWrite.All,Application.Read.All
     $sp = Get-MgServicePrincipal -Filter "AppId eq '<app id>'"
     Connect-ExchangeOnline   # as an Exchange or Global administrator
     New-ServicePrincipal -AppId $sp.AppId -ObjectId $sp.Id -DisplayName "SP for Threat Watcher block sync"
     $twsp = Get-ServicePrincipal -Identity "SP for Threat Watcher block sync"
     New-RoleGroup -Name "Threat Watcher block sync" -Roles "Tenant AllowBlockList Manager"
     Add-RoleGroupMember -Identity "Threat Watcher block sync" -Member $twsp.Identity
     ```

   - Documented fallback: the Microsoft Entra **Exchange Administrator** role on the app.
     Microsoft's app-only article says it covers security and protection features in Exchange
     Online PowerShell. It can do far more than this script needs. The same article says the
     Security Administrator role does not have those permissions for app-only sign-in, even
     though the list's pages name Security Administrator for people.

4. **Get the feed token and config.** On the Threat Watcher Blocking page press
   _Create feed token_ (shown once), then _Download its config_. Fill in `FeedToken`, `AppId`,
   `Organization` (your `.onmicrosoft.com` domain), `CertificateThumbprint`, and any domains
   you never want blocked in `ProtectedDomains`. `FeedUrl` and `PublicKey` are already filled
   in; `PublicKey` pins Threat Watcher's signing key, so do not fetch or replace it from
   anywhere else. The token is sent as an `Authorization` header and gives read access to
   your block list: keep the config folder readable only by the account that runs the task.

5. **Try it without changes:**

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Sync-ThreatWatcherBlockList.ps1 -ConfigPath C:\ProgramData\ThreatWatcher\threatwatcher-block.json -WhatIf -Verbose
   ```

6. **Schedule it** (hourly is enough; Threat Watcher has a warning period before any block):

   ```powershell
   $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\ThreatWatcher\Sync-ThreatWatcherBlockList.ps1" -ConfigPath "C:\ProgramData\ThreatWatcher\threatwatcher-block.json"'
   $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours 1)
   Register-ScheduledTask -TaskName "Threat Watcher block sync" -Action $action -Trigger $trigger -User "<service account>" -RunLevel Limited
   ```

Exit codes: 0 done, 1 could not run (config, module, sign-in), 2 feed refused, 3 some entries
failed (see the log).

## Offline test

`tests/Harness.ps1` stubs the Exchange cmdlets and the download with an in-memory tenant and
runs the sync against feeds it signs itself. No tenant and no network:

```powershell
powershell.exe -NoProfile -File .\tests\Harness.ps1
pwsh -NoProfile -File ./tests/Harness.ps1
```
