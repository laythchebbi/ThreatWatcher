#Requires -Version 5.1
<#
.SYNOPSIS
    Offline harness for Sync-ThreatWatcherDnsPolicy.ps1. No DNS server, no network.

.DESCRIPTION
    Replaces the three DnsServer cmdlets and Invoke-RestMethod with functions backed by an
    in-memory set of DNS servers, then runs the script through a list of cases. Prints one line
    per case and exits with the number of failures.

    Runs on Windows PowerShell 5.1 (powershell -File Harness.ps1) and PowerShell 7 (pwsh).

.PARAMETER NodeFeedPath
    Also run one case on a feed file built by the Node app (tests/dnsfilter-script.test.js).
#>
[CmdletBinding()]
param([string] $NodeFeedPath)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Script = Join-Path (Split-Path -Parent $PSScriptRoot) 'Sync-ThreatWatcherDnsPolicy.ps1'
$Account = '65f0c0ffee0000000000abcd'
$Now = [datetime]::SpecifyKind([datetime]'2026-11-29T12:00:00', [DateTimeKind]::Utc)

# ----- in-memory DNS servers and feed -----------------------------------------------------------

$global:TwServers = @{}
$global:TwFeedJson = $null
$global:TwFeedDown = $false
$global:TwCalls = New-Object System.Collections.ArrayList

function global:Get-DnsServerQueryResolutionPolicy {
    [CmdletBinding()]
    param([string] $Name, [string] $ComputerName)
    $server = $global:TwServers[$ComputerName]
    if ($null -eq $server) { throw "DNS server $ComputerName unreachable" }
    foreach ($p in $server.Values) {
        if (-not $Name -or $p.Name -eq $Name) { $p }
    }
}

function global:Add-DnsServerQueryResolutionPolicy {
    [CmdletBinding()]
    param([string] $Name, [string] $Action, [string] $Fqdn, [string] $ComputerName, [switch] $PassThru)
    $server = $global:TwServers[$ComputerName]
    if ($null -eq $server) { throw "DNS server $ComputerName unreachable" }
    if ($server.ContainsKey($Name)) { throw "Policy $Name already exists" }
    [void] $global:TwCalls.Add("add $ComputerName $Name $Action $Fqdn")
    $server[$Name] = [pscustomobject]@{ Name = $Name; Action = $Action; Fqdn = $Fqdn; Level = 'Server' }
}

function global:Remove-DnsServerQueryResolutionPolicy {
    [CmdletBinding()]
    param([string] $Name, [string] $ComputerName, [switch] $Force)
    $server = $global:TwServers[$ComputerName]
    if (-not $server.ContainsKey($Name)) { throw "Policy $Name not found" }
    [void] $global:TwCalls.Add("remove $ComputerName $Name")
    $server.Remove($Name)
}

function global:Invoke-RestMethod {
    [CmdletBinding()]
    param([string] $Uri, [string] $Method, [switch] $UseBasicParsing, [int] $TimeoutSec)
    if ($global:TwFeedDown) { throw 'The remote name could not be resolved' }
    # Same parser the real cmdlet uses on this PowerShell version (5.1 keeps dates as strings).
    return ($global:TwFeedJson | ConvertFrom-Json)
}

# ----- helpers -----------------------------------------------------------------------------------

function Iso([datetime] $d) { return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }

function New-Feed {
    param(
        [object[]] $Entries = @(),
        [string[]] $Protected = @('acme.com'),
        [datetime] $GeneratedAt = $Now,
        [string] $AccountId = $Account,
        [int] $Version = 1
    )
    $feed = [ordered]@{
        v           = $Version
        account     = $AccountId
        generatedAt = (Iso $GeneratedAt)
        notAfter    = (Iso $GeneratedAt.AddHours(72))
        protected   = $Protected
        entries     = @($Entries)
    }
    return ($feed | ConvertTo-Json -Depth 5)
}

function Entry([string] $HostName, [double] $Days = 10) {
    return [ordered]@{ id = [guid]::NewGuid().ToString('N'); host = $HostName; expiresAt = (Iso $Now.AddDays($Days)) }
}

function New-Case {
    param([string[]] $Servers = @('dns1'), [hashtable] $Extra = @{})
    $global:TwServers = @{}
    foreach ($s in $Servers) { $global:TwServers[$s] = @{} }
    $global:TwCalls = New-Object System.Collections.ArrayList
    $global:TwFeedDown = $false
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("tw-dns-" + [guid]::NewGuid().ToString('N'))
    [void] (New-Item -ItemType Directory -Path $dir)
    $cfg = [ordered]@{
        FeedUrl          = 'https://watch.example/dns-filters/feed/TOKEN/windows.json'
        AccountId        = $Account
        DnsServers       = $Servers
        ProtectedDomains = @('intranet.acme.local', 'partner.example')
        StatePath        = (Join-Path $dir 'state.json')
        LogPath          = (Join-Path $dir 'log.jsonl')
        MaxNewPerRun     = 50
        Action           = 'DENY'
    }
    foreach ($k in $Extra.Keys) { $cfg[$k] = $Extra[$k] }
    $path = Join-Path $dir 'config.json'
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8
    return [pscustomobject]@{ Dir = $dir; Config = $path; State = $cfg.StatePath; Log = $cfg.LogPath }
}

function Run([object] $Case, [datetime] $At = $Now, [switch] $WhatIf) {
    $global:LASTEXITCODE = 0
    if ($WhatIf) { & $Script -ConfigPath $Case.Config -Now $At -WhatIf 6>$null | Out-Null }
    else { & $Script -ConfigPath $Case.Config -Now $At 6>$null | Out-Null }
    return $global:LASTEXITCODE
}

function Names([string] $Server = 'dns1') { return @($global:TwServers[$Server].Keys | Sort-Object) }

function LogEvents([object] $Case) {
    if (-not (Test-Path $Case.Log)) { return @() }
    return @(Get-Content $Case.Log | ForEach-Object { ($_ | ConvertFrom-Json).event })
}

$results = New-Object System.Collections.ArrayList
function Check([string] $Name, [scriptblock] $Body) {
    try {
        & $Body
        [void] $results.Add([pscustomobject]@{ name = $Name; ok = $true; error = $null })
        Write-Output "ok   $Name"
    } catch {
        [void] $results.Add([pscustomobject]@{ name = $Name; ok = $false; error = "$_" })
        Write-Output "FAIL $Name :: $_"
    }
}
function Assert([bool] $Cond, [string] $Msg) { if (-not $Cond) { throw $Msg } }
function AssertEq($Actual, $Expected, [string] $Msg) {
    # Arrays unroll on return (one item becomes a scalar, none becomes $null); compare as arrays.
    if ($Expected -is [array]) {
        if ($null -eq $Actual) { $Actual = @() } else { $Actual = @($Actual) }
    }
    $a = ConvertTo-Json -InputObject $Actual -Compress -Depth 5
    $e = ConvertTo-Json -InputObject $Expected -Compress -Depth 5
    if ($a -ne $e) { throw "$Msg; expected $e, got $a" }
}

# ----- cases -------------------------------------------------------------------------------------

Check 'adds one DENY policy per entry covering the name and its subdomains' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'), (Entry 'acme-pay.com'))
    AssertEq (Run $c) 0 'exit code'
    AssertEq (Names) @('TW-Block-acme-login.com', 'TW-Block-acme-pay.com') 'policies'
    $p = $global:TwServers['dns1']['TW-Block-acme-login.com']
    AssertEq $p.Fqdn 'EQ,acme-login.com,*.acme-login.com' 'fqdn criterion'
    AssertEq $p.Action 'DENY' 'action'
    Assert ((LogEvents $c) -contains 'added') 'log has added'
}

Check 'a second run with the same feed changes nothing' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    Run $c | Out-Null
    $n = $global:TwCalls.Count
    AssertEq (Run $c) 0 'exit code'
    AssertEq $global:TwCalls.Count $n 'no new calls'
}

Check 'an entry that left the feed is removed' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'), (Entry 'acme-pay.com'))
    Run $c | Out-Null
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-pay.com')) -GeneratedAt $Now.AddMinutes(5)
    AssertEq (Run $c $Now.AddMinutes(6)) 0 'exit code'
    AssertEq (Names) @('TW-Block-acme-pay.com') 'policies'
}

Check 'expired policies are removed from local state even when the feed is down' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com' 1), (Entry 'acme-pay.com' 20))
    Run $c | Out-Null
    $global:TwFeedDown = $true
    $code = Run $c $Now.AddDays(2)
    AssertEq $code 2 'exit code says the feed was unreachable'
    AssertEq (Names) @('TW-Block-acme-pay.com') 'only the unexpired policy is left'
    Assert ((LogEvents $c) -contains 'expired') 'log has expired'
}

Check 'a stale feed (notAfter passed) is refused and nothing is added' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com' 30)) -GeneratedAt $Now.AddDays(-4)
    AssertEq (Run $c) 3 'exit code'
    AssertEq (Names) @() 'no policies'
    Assert ((LogEvents $c) -contains 'feed_refused') 'log has feed_refused'
}

Check 'an older feed than the last one applied is refused' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    Run $c | Out-Null
    $global:TwFeedJson = New-Feed -Entries @() -GeneratedAt $Now.AddHours(-1)
    AssertEq (Run $c $Now.AddMinutes(1)) 3 'exit code'
    AssertEq (Names) @('TW-Block-acme-login.com') 'policy kept'
}

Check 'a feed for another account or another version is refused' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com')) -AccountId 'someone-else'
    AssertEq (Run $c) 3 'account mismatch'
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com')) -Version 2
    AssertEq (Run $c) 3 'version mismatch'
    AssertEq (Names) @() 'no policies'
}

Check 'a malformed feed (an HTML page, missing fields) is refused without crashing' {
    $c = New-Case
    $global:TwFeedJson = '"<html>sign in</html>"'
    AssertEq (Run $c) 3 'a bare string'
    $global:TwFeedJson = '{"v":1}'
    AssertEq (Run $c) 3 'missing fields'
    $global:TwFeedJson = (New-Feed -Entries @(@{ id = 'x' }, (Entry 'ok-login.com')))
    AssertEq (Run $c) 0 'an entry without a host is dropped, the rest applied'
    AssertEq (Names) @('TW-Block-ok-login.com') 'policies'
}

Check 'protected names (local list and feed list, both directions) and bad entries are dropped' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Protected @('acme.com') -Entries @(
        (Entry 'mail.acme.com'),
        (Entry 'partner.example'),
        (Entry 'acme.local'),
        (Entry 'bad host.com'),
        (Entry 'too-long.example' 120),
        (Entry 'past.example' -1),
        (Entry 'ok-login.com')
    )
    AssertEq (Run $c) 0 'exit code'
    AssertEq (Names) @('TW-Block-ok-login.com') 'only the clean entry'
    $dropped = @(LogEvents $c | Where-Object { $_ -eq 'entry_dropped' })
    AssertEq $dropped.Count 6 'six drops logged'
}

Check 'a policy with our name that we did not create is left alone' {
    $c = New-Case
    $global:TwServers['dns1']['TW-Block-acme-login.com'] = [pscustomobject]@{ Name = 'TW-Block-acme-login.com'; Action = 'IGNORE'; Fqdn = 'x'; Level = 'Server' }
    $global:TwServers['dns1']['Admin-Policy'] = [pscustomobject]@{ Name = 'Admin-Policy'; Action = 'IGNORE'; Fqdn = 'y'; Level = 'Server' }
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    AssertEq (Run $c) 0 'exit code'
    AssertEq $global:TwServers['dns1']['TW-Block-acme-login.com'].Action 'IGNORE' 'not overwritten'
    $global:TwFeedJson = New-Feed -Entries @() -GeneratedAt $Now.AddMinutes(1)
    Run $c $Now.AddMinutes(2) | Out-Null
    AssertEq (Names) @('Admin-Policy', 'TW-Block-acme-login.com') 'neither removed'
    Assert ((LogEvents $c) -contains 'foreign_policy') 'log has foreign_policy'
}

Check 'MaxNewPerRun caps the adds; the next run adds the rest' {
    $c = New-Case -Extra @{ MaxNewPerRun = 2 }
    $global:TwFeedJson = New-Feed -Entries @((Entry 'a-login.com'), (Entry 'b-login.com'), (Entry 'c-login.com'))
    AssertEq (Run $c) 0 'exit code'
    AssertEq (Names).Count 2 'two added'
    Assert ((LogEvents $c) -contains 'cap_reached') 'log has cap_reached'
    Run $c $Now.AddMinutes(1) | Out-Null
    AssertEq (Names).Count 3 'third added next run'
}

Check '-WhatIf changes nothing and saves no state' {
    $c = New-Case
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    AssertEq (Run $c -WhatIf) 0 'exit code'
    AssertEq (Names) @() 'no policies'
    Assert (-not (Test-Path $c.State)) 'no state file'
}

Check 'two servers each get the policy; one unreachable server does not stop the other' {
    $c = New-Case -Servers @('dns1', 'dns2', 'dns3')
    $global:TwServers.Remove('dns3')
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    AssertEq (Run $c) 4 'exit code says a server failed'
    AssertEq (Names 'dns1') @('TW-Block-acme-login.com') 'dns1'
    AssertEq (Names 'dns2') @('TW-Block-acme-login.com') 'dns2'
    Assert ((LogEvents $c) -contains 'server_error') 'log has server_error'
}

Check 'IGNORE is accepted as the action, anything else stops the run' {
    $c = New-Case -Extra @{ Action = 'IGNORE' }
    $global:TwFeedJson = New-Feed -Entries @((Entry 'acme-login.com'))
    AssertEq (Run $c) 0 'exit code'
    AssertEq $global:TwServers['dns1']['TW-Block-acme-login.com'].Action 'IGNORE' 'action'
    $bad = New-Case -Extra @{ Action = 'ALLOW' }
    AssertEq (Run $bad) 1 'config refused'
    AssertEq (Names) @() 'nothing added'
}

if ($NodeFeedPath) {
    Check 'a feed built by the Node app is applied' {
        $c = New-Case
        $global:TwFeedJson = Get-Content -Raw -Path $NodeFeedPath
        $feed = $global:TwFeedJson | ConvertFrom-Json
        $cfg = Get-Content -Raw $c.Config | ConvertFrom-Json
        $cfg.AccountId = $feed.account
        $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path $c.Config -Encoding UTF8
        AssertEq (Run $c ([datetime]::UtcNow)) 0 'exit code'
        $expected = @($feed.entries | ForEach-Object { 'TW-Block-' + $_.host } | Sort-Object)
        AssertEq (Names) $expected 'policies match the Node feed'
    }
}

$failed = @($results | Where-Object { -not $_.ok }).Count
Write-Output ("{0} passed, {1} failed (PowerShell {2})" -f ($results.Count - $failed), $failed, $PSVersionTable.PSVersion)
exit $failed
