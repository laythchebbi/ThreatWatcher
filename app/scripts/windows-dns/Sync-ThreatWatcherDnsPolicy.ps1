#Requires -Version 5.1
<#
.SYNOPSIS
    Keeps Windows DNS Server query resolution policies in step with the Threat Watcher block feed.

.DESCRIPTION
    Pulls the account's Windows feed (JSON), checks it, and keeps one server-level query
    resolution policy per blocked name on each configured DNS server:

        Add-DnsServerQueryResolutionPolicy -Name TW-Block-<host> -Action DENY
            -Fqdn "EQ,<host>,*.<host>" -ComputerName <server>

    Guards, all enforced here as well as in the app:
      - expired policies are removed first, from local state, even when the feed is down;
      - a feed for another account, of another version, past its notAfter, or older than the
        last one applied is refused;
      - entries are dropped unless the host is well formed, expires in the future and at most
        90 days out, and is clear of the local and the feed's protected domains (both ways);
      - only policies this script created (recorded in its state file) are ever removed; a
        policy that already has our name but is not in the state is left alone;
      - at most MaxNewPerRun policies are added per run.

    Target: Windows PowerShell 5.1 on Windows Server 2016 or later with the DNS Server role
    (DnsServer module). The syntax also runs on PowerShell 7.

    Exit codes: 0 ok, 1 bad config, 2 feed unreachable, 3 feed refused, 4 a DNS server failed.

.PARAMETER ConfigPath
    JSON config. See README.md.

.PARAMETER Now
    The current time (UTC). For the offline harness only.

.EXAMPLE
    .\Sync-ThreatWatcherDnsPolicy.ps1 -ConfigPath C:\ProgramData\ThreatWatcher\dns-config.json -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)] [string] $ConfigPath,
    [datetime] $Now = [datetime]::UtcNow
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$MaxDays = 90
$HostPattern = '^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$'

function ConvertTo-TwUtc {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return $Value
    }
    # Windows PowerShell 5.1 leaves ISO strings as strings; PowerShell 7 already made a DateTime.
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse([string] $Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $parsed)) {
        return [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)
    }
    return $null
}

# Strict mode throws on a missing property; a malformed feed must be refused, not crash the run.
function Get-TwProp {
    param($Object, [string] $Name)
    if ($null -eq $Object -or -not ($Object -is [psobject])) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

function Test-TwHost {
    param($Name)
    if (-not ($Name -is [string])) { return $false }
    if ($Name -cnotmatch $HostPattern) { return $false }
    $last = $Name.Substring($Name.LastIndexOf('.') + 1)
    return -not ($last -match '^\d+$')
}

function Test-TwUnder {
    param([string] $Name, [string] $Parent)
    return ($Name -eq $Parent) -or $Name.EndsWith('.' + $Parent)
}

function Test-TwProtected {
    param([string] $Name, [string[]] $Protected)
    foreach ($p in $Protected) {
        if ((Test-TwUnder $Name $p) -or (Test-TwUnder $p $Name)) { return $true }
    }
    return $false
}

function Write-TwLog {
    param([string] $EventName, [hashtable] $Data = @{})
    $row = [ordered]@{ at = $Now.ToString('yyyy-MM-ddTHH:mm:ssZ'); event = $EventName }
    foreach ($k in $Data.Keys) { $row[$k] = $Data[$k] }
    $line = $row | ConvertTo-Json -Compress -Depth 4
    Write-Verbose $line
    if ($script:LogPath -and -not $WhatIfPreference) {
        Add-Content -Path $script:LogPath -Value $line -Encoding UTF8
    }
}

function Read-TwState {
    param([string] $Path)
    $state = @{ lastGeneratedAt = $null; policies = @{} }
    if (-not (Test-Path -LiteralPath $Path)) { return $state }
    $raw = Get-Content -Raw -LiteralPath $Path
    if ([string]::IsNullOrWhiteSpace($raw)) { return $state }
    $obj = $raw | ConvertFrom-Json
    $state.lastGeneratedAt = ConvertTo-TwUtc $obj.lastGeneratedAt
    if ($obj.policies) {
        foreach ($prop in $obj.policies.PSObject.Properties) {
            $state.policies[$prop.Name] = @{
                host      = [string] $prop.Value.host
                expiresAt = ConvertTo-TwUtc $prop.Value.expiresAt
                servers   = @($prop.Value.servers)
            }
        }
    }
    return $state
}

function Save-TwState {
    param([string] $Path, [hashtable] $State)
    $policies = [ordered]@{}
    foreach ($name in ($State.policies.Keys | Sort-Object)) {
        $p = $State.policies[$name]
        $policies[$name] = [ordered]@{
            host      = $p.host
            expiresAt = $p.expiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
            servers   = @($p.servers)
        }
    }
    $out = [ordered]@{ lastGeneratedAt = $null; policies = $policies }
    if ($State.lastGeneratedAt) { $out.lastGeneratedAt = $State.lastGeneratedAt.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, ($out | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    # [NullString]::Value: a plain $null reaches .NET as an empty string, which Replace refuses.
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
    else { [IO.File]::Move($tmp, $Path) }
}

function Get-TwPolicyNameSet {
    param([string] $Server)
    $names = @{}
    foreach ($p in @(Get-DnsServerQueryResolutionPolicy -ComputerName $Server -ErrorAction Stop)) {
        if ($null -ne $p) { $names[[string] $p.Name] = $true }
    }
    return $names
}

# ----- config ------------------------------------------------------------------------------------

$script:LogPath = $null
try {
    $cfg = Get-Content -Raw -LiteralPath $ConfigPath | ConvertFrom-Json
    foreach ($field in @('FeedUrl', 'AccountId', 'StatePath', 'LogPath')) {
        if (-not ($cfg.PSObject.Properties.Name -contains $field) -or [string]::IsNullOrWhiteSpace([string] $cfg.$field)) {
            throw "config field $field is missing"
        }
    }
    $script:LogPath = [string] $cfg.LogPath
    if (-not ([string] $cfg.FeedUrl).StartsWith('https://')) { throw 'FeedUrl must be https' }
    $servers = @($env:COMPUTERNAME)
    if ($cfg.PSObject.Properties.Name -contains 'DnsServers' -and @($cfg.DnsServers).Count -gt 0) { $servers = @($cfg.DnsServers) }
    $maxNew = 50
    if ($cfg.PSObject.Properties.Name -contains 'MaxNewPerRun') { $maxNew = [int] $cfg.MaxNewPerRun }
    if ($maxNew -lt 1 -or $maxNew -gt 1000) { throw 'MaxNewPerRun must be 1 to 1000' }
    $action = 'DENY'
    if ($cfg.PSObject.Properties.Name -contains 'Action') { $action = ([string] $cfg.Action).ToUpperInvariant() }
    if (@('DENY', 'IGNORE') -notcontains $action) { throw 'Action must be DENY or IGNORE' }
    $prefix = 'TW-Block-'
    if ($cfg.PSObject.Properties.Name -contains 'PolicyPrefix') { $prefix = [string] $cfg.PolicyPrefix }
    if ($prefix -cnotmatch '^[A-Za-z0-9-]{1,32}$') { throw 'PolicyPrefix must be 1 to 32 letters, digits or dashes' }
    $localProtected = @()
    if ($cfg.PSObject.Properties.Name -contains 'ProtectedDomains') {
        $localProtected = @($cfg.ProtectedDomains | ForEach-Object { ([string] $_).Trim().ToLowerInvariant().TrimEnd('.') } | Where-Object { $_ })
    }
} catch {
    Write-Error "Threat Watcher DNS sync: bad config: $_" -ErrorAction Continue
    if ($script:LogPath) { Write-TwLog 'config_error' @{ error = "$_" } }
    exit 1
}

$Now = ConvertTo-TwUtc $Now
if (-not (Get-Command Add-DnsServerQueryResolutionPolicy -ErrorAction SilentlyContinue)) {
    Import-Module DnsServer -ErrorAction Stop
}

$state = Read-TwState ([string] $cfg.StatePath)
$exitCode = 0

# ----- 1. local expiry first, feed or no feed ----------------------------------------------------

foreach ($name in @($state.policies.Keys)) {
    $p = $state.policies[$name]
    if ($null -ne $p.expiresAt -and $p.expiresAt -gt $Now) { continue }
    $left = @()
    foreach ($server in $p.servers) {
        try {
            $present = Get-TwPolicyNameSet $server
            if ($present.ContainsKey($name) -and $PSCmdlet.ShouldProcess("$server", "Remove expired policy $name")) {
                Remove-DnsServerQueryResolutionPolicy -Name $name -ComputerName $server -Force
                Write-TwLog 'expired' @{ server = $server; policy = $name; host = $p.host }
            } elseif ($present.ContainsKey($name)) { $left += $server }
        } catch {
            $left += $server
            $exitCode = 4
            Write-TwLog 'server_error' @{ server = $server; error = "$_" }
        }
    }
    if ($left.Count -eq 0) { $state.policies.Remove($name) } else { $p.servers = $left }
}

# ----- 2. fetch and check the feed ---------------------------------------------------------------

$feed = $null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { Write-Verbose 'TLS setting not changed' }
try {
    $feed = Invoke-RestMethod -Uri ([string] $cfg.FeedUrl) -Method Get -UseBasicParsing -TimeoutSec 60
} catch {
    $exitCode = 2
    Write-TwLog 'feed_unreachable' @{ error = "$_" }
}

if ($null -ne $feed) {
    $why = $null
    $generatedAt = ConvertTo-TwUtc (Get-TwProp $feed 'generatedAt')
    $notAfter = ConvertTo-TwUtc (Get-TwProp $feed 'notAfter')
    if ((Get-TwProp $feed 'v') -ne 1) { $why = 'version' }
    elseif ([string] (Get-TwProp $feed 'account') -ne [string] $cfg.AccountId) { $why = 'account' }
    elseif ($null -eq $generatedAt -or $null -eq $notAfter) { $why = 'times' }
    elseif ($notAfter -le $Now) { $why = 'stale' }
    elseif ($null -ne $state.lastGeneratedAt -and $generatedAt -lt $state.lastGeneratedAt) { $why = 'older_than_last' }
    if ($why) {
        $exitCode = 3
        Write-TwLog 'feed_refused' @{ reason = $why }
        $feed = $null
    }
}

# ----- 3. what should exist ----------------------------------------------------------------------

if ($null -ne $feed) {
    $protected = @($localProtected)
    foreach ($p in @(Get-TwProp $feed 'protected')) {
        if ($p) { $protected += ([string] $p).Trim().ToLowerInvariant().TrimEnd('.') }
    }
    $desired = @{}
    foreach ($e in @(Get-TwProp $feed 'entries')) {
        if ($null -eq $e) { continue }
        $h = ([string] (Get-TwProp $e 'host')).Trim().ToLowerInvariant()
        $exp = ConvertTo-TwUtc (Get-TwProp $e 'expiresAt')
        $reason = $null
        if (-not (Test-TwHost $h)) { $reason = 'host' }
        elseif ($null -eq $exp -or $exp -le $Now) { $reason = 'expired' }
        elseif ($exp -gt $Now.AddDays($MaxDays)) { $reason = 'expiry_too_far' }
        elseif (Test-TwProtected $h $protected) { $reason = 'protected' }
        if ($reason) {
            Write-TwLog 'entry_dropped' @{ host = $h; reason = $reason }
            continue
        }
        $desired[$prefix + $h] = @{ host = $h; expiresAt = $exp }
    }

    # ----- 4. apply on each server ---------------------------------------------------------------

    $added = 0
    $capLogged = $false
    foreach ($server in $servers) {
        try {
            $present = Get-TwPolicyNameSet $server
            # removals: ours, on this server, no longer wanted
            foreach ($name in @($state.policies.Keys)) {
                $p = $state.policies[$name]
                if ($desired.ContainsKey($name) -or ($p.servers -notcontains $server)) { continue }
                if ($present.ContainsKey($name)) {
                    if (-not $PSCmdlet.ShouldProcess("$server", "Remove policy $name")) { continue }
                    Remove-DnsServerQueryResolutionPolicy -Name $name -ComputerName $server -Force
                    Write-TwLog 'removed' @{ server = $server; policy = $name; host = $p.host }
                }
                $p.servers = @($p.servers | Where-Object { $_ -ne $server })
                if ($p.servers.Count -eq 0) { $state.policies.Remove($name) }
            }
            # adds
            foreach ($name in ($desired.Keys | Sort-Object)) {
                $d = $desired[$name]
                $ours = $state.policies.ContainsKey($name) -and ($state.policies[$name].servers -contains $server)
                if ($ours) {
                    $state.policies[$name].expiresAt = $d.expiresAt
                    continue
                }
                if ($present.ContainsKey($name)) {
                    Write-TwLog 'foreign_policy' @{ server = $server; policy = $name }
                    continue
                }
                $isNew = -not $state.policies.ContainsKey($name)
                if ($isNew -and $added -ge $maxNew) {
                    if (-not $capLogged) { Write-TwLog 'cap_reached' @{ max = $maxNew }; $capLogged = $true }
                    continue
                }
                if (-not $PSCmdlet.ShouldProcess("$server", "Add $action policy $name")) { continue }
                $criterion = "EQ,$($d.host),*.$($d.host)"
                Add-DnsServerQueryResolutionPolicy -Name $name -Action $action -Fqdn $criterion -ComputerName $server -PassThru | Out-Null
                if ($isNew) {
                    $state.policies[$name] = @{ host = $d.host; expiresAt = $d.expiresAt; servers = @() }
                    $added += 1
                }
                $state.policies[$name].servers = @($state.policies[$name].servers) + $server
                Write-TwLog 'added' @{ server = $server; policy = $name; host = $d.host; expiresAt = $d.expiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ') }
            }
        } catch {
            $exitCode = 4
            Write-TwLog 'server_error' @{ server = $server; error = "$_" }
        }
    }
    if ($exitCode -eq 0 -or $exitCode -eq 4) { $state.lastGeneratedAt = $generatedAt }
}

# ----- 5. save -----------------------------------------------------------------------------------

if (-not $WhatIfPreference) {
    Save-TwState ([string] $cfg.StatePath) $state
}
exit $exitCode
