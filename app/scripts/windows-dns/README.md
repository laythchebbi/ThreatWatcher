# Windows DNS Server: Threat Watcher block policies

`Sync-ThreatWatcherDnsPolicy.ps1` pulls your account's block feed and keeps one server-level
query resolution policy per confirmed lookalike on each of your DNS servers. It never touches a
policy it did not create.

## Requirements

- Windows Server 2016 or later with the DNS Server role (DNS policies arrived in 2016).
- Windows PowerShell 5.1 (built into those versions) and the `DnsServer` module that comes with
  the role or with RSAT DNS tools. PowerShell 7 also runs the script.
- An account that can manage the DNS Server service on every server in `DnsServers`
  (for example a member of DnsAdmins).
- HTTPS access from that host to your Threat Watcher address.

DNS policies are stored on each server and are not replicated with Active Directory, so list
every DNS server your clients use in `DnsServers`.

## What it creates

For each blocked name, on each server:

```powershell
Add-DnsServerQueryResolutionPolicy -Name "TW-Block-acme-login.com" -Action DENY `
  -Fqdn "EQ,acme-login.com,*.acme-login.com" -ComputerName DNS01
```

`DENY` answers with a failure; `IGNORE` drops the query and clients time out. Choose with
`Action` in the config. New policies get the lowest precedence, after your own server-level
policies.

## Set up

1. On the Threat Watcher DNS filters page, choose **Create feed token** and copy the Windows
   address. It is shown once.
2. Copy the script to `C:\Program Files\ThreatWatcher\`, then `Unblock-File` it.
3. Copy `dns-config.example.json` to `C:\ProgramData\ThreatWatcher\dns-config.json` and fill in
   the feed address, the account id (the `account` field of the feed), your DNS servers and any
   internal domains that must never be blocked.
4. Dry run:

   ```powershell
   & 'C:\Program Files\ThreatWatcher\Sync-ThreatWatcherDnsPolicy.ps1' `
     -ConfigPath C:\ProgramData\ThreatWatcher\dns-config.json -WhatIf -Verbose
   ```

5. Schedule it every 15 minutes:

   ```powershell
   $a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -File "C:\Program Files\ThreatWatcher\Sync-ThreatWatcherDnsPolicy.ps1" -ConfigPath C:\ProgramData\ThreatWatcher\dns-config.json'
   $t = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
   Register-ScheduledTask -TaskName 'Threat Watcher DNS sync' -Action $a -Trigger $t -User '<service account>' -Password '<password>'
   ```

## Config

| Field              | Meaning                                                                     |
| ------------------ | --------------------------------------------------------------------------- |
| `FeedUrl`          | The Windows feed address (https only).                                      |
| `AccountId`        | Must match the feed's `account`; any other feed is refused.                 |
| `DnsServers`       | Servers to manage. Default: this computer.                                  |
| `ProtectedDomains` | Never blocked, nor anything that covers them. Added to the feed's own list. |
| `StatePath`        | Which policies this script created, on which servers, until when.           |
| `LogPath`          | One JSON line per event.                                                    |
| `MaxNewPerRun`     | Most policies added in one run (1 to 1000, default 50).                     |
| `Action`           | `DENY` (default) or `IGNORE`.                                               |
| `PolicyPrefix`     | Optional, default `TW-Block-`.                                              |

## What it refuses

- a feed for another account, of another version, past its `notAfter` (72 hours after it was
  made) or older than the last one applied;
- entries with a malformed host, an expiry in the past or more than 90 days out, or a host that
  is, or covers, a protected domain.

Expired policies are removed at the start of every run from the state file alone, so blocks end
on time even when the feed cannot be reached.

Exit codes: 0 ok, 1 bad config, 2 feed unreachable, 3 feed refused, 4 a DNS server failed.

## Testing offline

`tests/Harness.ps1` replaces the DnsServer cmdlets and the web call with an in-memory server
and runs every case above:

```powershell
powershell -NoProfile -File .\tests\Harness.ps1   # Windows PowerShell 5.1
pwsh -NoProfile -File ./tests/Harness.ps1         # PowerShell 7
```
