#Requires -Version 5.1
<#
.SYNOPSIS
    Offline tests for Sync-ThreatWatcherBlockList.ps1. No tenant, no network.

.DESCRIPTION
    Stubs Connect-/Disconnect-ExchangeOnline, the four *-TenantAllowBlockListItems cmdlets and
    Invoke-RestMethod with an in-memory tenant, signs test feeds with a throwaway RSA key, and
    runs the sync against them. Exit code 0 when every case passes.

    powershell.exe -NoProfile -File Harness.ps1     (Windows PowerShell 5.1)
    pwsh -NoProfile -File Harness.ps1               (PowerShell 7)

.PARAMETER NodeFixture
    Optional folder with feed.json, key.json and now.txt written by the Node test, to check
    that a feed signed by the app verifies here.
#>
param([string]$NodeFixture)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Sync-ThreatWatcherBlockList.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ('tw-harness-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null

# ---------- the fake tenant ----------
$global:TW = @{ Tenant = @{}; Calls = New-Object System.Collections.ArrayList; Feed = $null; FailRemove = $false; FailGet = $false; NewReturnsNothing = $false }

function global:New-TabItem($ListType, $Value, $Action = 'Block', $Expiration = $null, $Notes = '') {
    return [pscustomobject]@{ Identity = [guid]::NewGuid().ToString(); ListType = $ListType; Value = $Value; Action = $Action; ExpirationDate = $Expiration; Notes = $Notes }
}
function global:Find-ById($id) {
    foreach ($k in @($global:TW.Tenant.Keys)) { if ($global:TW.Tenant[$k].Identity -eq $id) { return $k } }
    return $null
}
function global:Connect-ExchangeOnline {
    param($CertificateThumbprint, $AppId, $Organization, $ShowBanner)
    [void]$global:TW.Calls.Add("connect $Organization $AppId $CertificateThumbprint")
}
function global:Disconnect-ExchangeOnline {
    param([switch]$Confirm)
    [void]$global:TW.Calls.Add('disconnect')
}
function global:Get-TenantAllowBlockListItems {
    param($ListType, [string]$Entry, $ErrorAction)
    if ($global:TW.FailGet) { throw 'throttled' }
    [void]$global:TW.Calls.Add("get $ListType")
    foreach ($k in @($global:TW.Tenant.Keys)) {
        $item = $global:TW.Tenant[$k]
        if ($item.ListType -eq $ListType -and (-not $Entry -or $item.Value -eq $Entry)) { $item }
    }
}
function global:New-TenantAllowBlockListItems {
    param($ListType, [switch]$Block, [string[]]$Entries, $ExpirationDate, $Notes, $ErrorAction)
    foreach ($v in $Entries) {
        $k = "$ListType|$v"
        if ($global:TW.Tenant.ContainsKey($k)) { throw "Entry already exists: $v" }
        if (-not $Block) { throw 'harness only expects block entries' }
        if (-not ($ExpirationDate -is [datetime])) { throw 'ExpirationDate must be a DateTime' }
        $item = New-TabItem $ListType $v 'Block' $ExpirationDate $Notes
        $global:TW.Tenant[$k] = $item
        [void]$global:TW.Calls.Add("new $k")
        if (-not $global:TW.NewReturnsNothing) { $item }
    }
}
function global:Set-TenantAllowBlockListItems {
    param($ListType, [string[]]$Ids, [string[]]$Entries, $ExpirationDate, $Notes, $ErrorAction)
    if ($Entries) { throw 'the script must set by -Ids' }
    foreach ($id in $Ids) {
        $k = Find-ById $id
        if (-not $k) { throw "No entry $id" }
        $global:TW.Tenant[$k].ExpirationDate = $ExpirationDate
        [void]$global:TW.Calls.Add("set $k")
    }
}
function global:Remove-TenantAllowBlockListItems {
    param($ListType, [string[]]$Ids, [string[]]$Entries, $ErrorAction)
    if ($Entries) { throw 'the script must remove by -Ids' }
    foreach ($id in $Ids) {
        $k = Find-ById $id
        if ($global:TW.FailRemove -or -not $k) { throw "Cannot remove $id" }
        $global:TW.Tenant.Remove($k)
        [void]$global:TW.Calls.Add("remove $k")
    }
}
function global:Invoke-RestMethod {
    param($Uri, $Method, $Headers, [switch]$UseBasicParsing, $TimeoutSec)
    [void]$global:TW.Calls.Add("get $Uri auth=$($Headers['Authorization'])")
    return $global:TW.Feed
}

. $scriptPath -LoadOnly

# ---------- signing ----------
function ConvertTo-B64Url([byte[]]$b) { return [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function New-TestKey {
    if ($PSVersionTable.PSVersion.Major -lt 6) { $rsa = New-Object System.Security.Cryptography.RSACng 2048 }
    else { $rsa = [System.Security.Cryptography.RSA]::Create(2048) }
    $p = $rsa.ExportParameters($false)
    return @{ Rsa = $rsa; Public = [pscustomobject]@{ kid = '0123456789abcdef'; n = (ConvertTo-B64Url $p.Modulus); e = (ConvertTo-B64Url $p.Exponent) } }
}
$key = New-TestKey
$otherKey = New-TestKey

$account = '6750bb00bb00bb00bb00bb00'
$t0 = [datetime]::SpecifyKind([datetime]'2026-11-29T12:00:00', [DateTimeKind]::Utc)
function Iso([datetime]$d) { return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }

function New-Entries([string]$hostName, [datetime]$expires, [string]$id = '6750aa00aa00aa00aa00aa01') {
    $n = "TW ${id}: lookalike of acme-corp.com"
    return @(
        [ordered]@{ id = "${id}:s"; listType = 'Sender'; value = $hostName; expiresAt = (Iso $expires); notes = $n },
        [ordered]@{ id = "${id}:w"; listType = 'Sender'; value = "*.$hostName"; expiresAt = (Iso $expires); notes = $n },
        [ordered]@{ id = "${id}:u"; listType = 'Url'; value = $hostName; expiresAt = (Iso $expires); notes = $n }
    )
}

function New-Feed {
    param([datetime]$Generated, [object[]]$Entries, $SignWith = $key, [string]$Account = $account, [string[]]$Protected = @('acme-corp.com'), [switch]$Tamper)
    $payload = [ordered]@{
        v           = 1
        account     = $Account
        generatedAt = (Iso $Generated)
        notAfter    = (Iso $Generated.AddHours(72))
        protected   = $Protected
        entries     = @($Entries)
    }
    $json = ConvertTo-Json -InputObject $payload -Depth 6 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $sig = $SignWith.Rsa.SignData($bytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if ($Tamper) { $bytes = [Text.Encoding]::UTF8.GetBytes($json.Replace('acme-c0rp', 'acme-corp')) }
    return [pscustomobject]@{ v = 1; alg = 'RS256'; kid = $key.Public.kid; payload = [Convert]::ToBase64String($bytes); sig = [Convert]::ToBase64String($sig) }
}

function New-Config([string]$name, [int]$MaxNew = 60, [string[]]$ProtectedDomains = @()) {
    $dir = Join-Path $work $name
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $cfgPath = Join-Path $dir 'config.json'
    $cfg = [ordered]@{
        FeedUrl               = 'https://tw.example.test/blocking/feed'
        FeedToken             = ('A' * 43)
        AccountId             = $account
        PublicKey             = $key.Public
        AppId                 = '11111111-2222-3333-4444-555555555555'
        Organization          = 'contoso.onmicrosoft.com'
        CertificateThumbprint = '0123456789ABCDEF0123456789ABCDEF01234567'
        ProtectedDomains      = $ProtectedDomains
        StatePath             = (Join-Path $dir 'state\state.json')
        LogPath               = (Join-Path $dir 'sync.log')
        MaxNewPerRun          = $MaxNew
    }
    ConvertTo-Json -InputObject $cfg -Depth 5 | Set-Content -LiteralPath $cfgPath -Encoding UTF8
    return Read-SyncConfig -Path $cfgPath
}

function Reset-Tenant {
    $global:TW.Tenant = @{}
    $global:TW.Calls.Clear()
    $global:TW.FailRemove = $false
    $global:TW.FailGet = $false
    $global:TW.NewReturnsNothing = $false
}

# ---------- tiny test runner ----------
$script:failures = New-Object System.Collections.ArrayList
$script:passed = 0
function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -ne $Expected) { throw "$Message (expected '$Expected', got '$Actual')" }
}
function Assert-True($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Run-Case([string]$Name, [scriptblock]$Body) {
    Reset-Tenant
    try {
        & $Body
        $script:passed++
        Write-Host "ok   $Name"
    }
    catch {
        [void]$script:failures.Add("$Name : $($_.Exception.Message)")
        Write-Host "FAIL $Name : $($_.Exception.Message)"
    }
}
function Count-Calls([string]$Prefix) { return @($global:TW.Calls | Where-Object { $_ -like "$Prefix*" }).Count }
$exp = $t0.AddDays(30)

# ---------- cases ----------
Run-Case 'a valid feed adds three block entries with expiry and notes' {
    $c = New-Config 'add'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddMinutes(1)
    Assert-Equal $r.status 'applied' 'status'
    Assert-Equal $r.added 3 'added'
    Assert-Equal $global:TW.Tenant.Count 3 'tenant entries'
    $e = $global:TW.Tenant['Sender|*.acme-c0rp.com']
    Assert-Equal (Format-UtcDate $e.ExpirationDate) '2026-12-29T12:00:00.000Z' 'expiry'
    Assert-Equal $e.ExpirationDate.Kind 'Utc' 'expiry kind'
    Assert-True ($e.Notes -like 'TW 6750aa00aa00aa00aa00aa01*') 'notes'
    Assert-Equal (Count-Calls 'connect contoso.onmicrosoft.com') 1 'connected with app-only'
    Assert-Equal (Count-Calls 'disconnect') 1 'disconnected'
    Assert-Equal (Count-Calls ('get https://tw.example.test/blocking/feed auth=Bearer ' + ('A' * 43))) 1 'token sent as a bearer header'
    $state = Read-SyncState -Path $c.StatePath
    Assert-Equal $state.Owned.Count 3 'state owns 3'
    Assert-Equal (Format-UtcDate $state.LastGeneratedAt) '2026-11-29T12:00:00.000Z' 'last generated'
}

Run-Case 'the same entries in a newer feed change nothing; a new expiry is updated' {
    $c = New-Config 'update'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    $global:TW.Calls.Clear()
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)
    Assert-Equal ($r.added + $r.updated + $r.removed) 0 'no change'
    Assert-Equal (Count-Calls 'connect') 0 'no connection when nothing changes'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(2) -Entries (New-Entries 'acme-c0rp.com' $exp.AddDays(30))
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(2)
    Assert-Equal $r.updated 3 'updated'
    Assert-Equal (Format-UtcDate $global:TW.Tenant['Url|acme-c0rp.com'].ExpirationDate) '2027-01-28T12:00:00.000Z' 'new expiry'
}

Run-Case 'entries that leave the feed are removed; only ours' {
    $c = New-Config 'remove'
    $global:TW.Tenant['Url|admin-block.example'] = New-TabItem 'Url' 'admin-block.example'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries @()
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)
    Assert-Equal $r.removed 3 'removed'
    Assert-Equal $global:TW.Tenant.Count 1 'admin entry kept'
    Assert-True $global:TW.Tenant.ContainsKey('Url|admin-block.example') 'admin entry untouched'
    Assert-Equal (Read-SyncState -Path $c.StatePath).Owned.Count 0 'state empty'
}

Run-Case 'an entry someone else created is skipped and never removed' {
    $c = New-Config 'foreign'
    $global:TW.Tenant['Sender|acme-c0rp.com'] = New-TabItem 'Sender' 'acme-c0rp.com'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.added 2 'two added'
    Assert-Equal $r.skipped 1 'one skipped'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries @()
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1))
    Assert-True $global:TW.Tenant.ContainsKey('Sender|acme-c0rp.com') 'foreign entry kept'
}

Run-Case 'a tampered payload is refused before any connection' {
    $c = New-Config 'tamper'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp) -Tamper
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.status 'refused' 'status'
    Assert-Equal $r.reason 'refused: bad signature' 'reason'
    Assert-Equal (Count-Calls 'connect') 0 'no connection'
    Assert-True (-not (Test-Path -LiteralPath $c.StatePath)) 'no state written'
    Assert-True ((Get-Content -LiteralPath $c.LogPath -Raw) -match 'feed_refused') 'refusal logged'
}

Run-Case 'a feed signed by another key is refused' {
    $c = New-Config 'otherkey'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp) -SignWith $otherKey
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.reason 'refused: bad signature' 'reason'
    $f = New-Feed -Generated $t0 -Entries @()
    $f.kid = 'ffffffffffffffff'
    $global:TW.Feed = $f
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0).reason 'refused: signed with a different key' 'kid'
    $f = New-Feed -Generated $t0 -Entries @()
    $f.alg = 'none'
    $global:TW.Feed = $f
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0).reason 'refused: unexpected signature algorithm' 'alg'
}

Run-Case 'replayed, stale, future and foreign-account feeds are refused' {
    $c = New-Config 'replay'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)).reason 'refused: feed is not newer than the last one applied' 'replay'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries @()
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(80)).reason 'refused: feed is stale' 'stale'
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddMinutes(-30)).reason 'refused: feed is from the future' 'future'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(2) -Entries @() -Account 'someone-else'
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(2)).reason 'refused: feed is for another account' 'account'
    Assert-Equal $global:TW.Tenant.Count 3 'nothing removed by refused feeds'
}

Run-Case 'protected domains (local list and feed list) are never blocked' {
    $c = New-Config 'protected' -ProtectedDomains @('Fabrikam.com')
    $entries = @(New-Entries 'billing.fabrikam.com' $exp '6750aa00aa00aa00aa00aa02') + @(New-Entries 'acme-corp.com' $exp '6750aa00aa00aa00aa00aa03') + @(New-Entries 'acme-c0rp.com' $exp)
    $global:TW.Feed = New-Feed -Generated $t0 -Entries $entries
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.added 3 'only the real lookalike'
    Assert-Equal $r.skipped 6 'protected skipped'
    Assert-True (-not $global:TW.Tenant.ContainsKey('Url|acme-corp.com')) 'own domain not blocked'
}

Run-Case 'bad entries are skipped: list type, host, length, expiry' {
    $c = New-Config 'bad'
    $entries = @(
        [ordered]@{ id = '1'; listType = 'FileHash'; value = 'abc.com'; expiresAt = (Iso $exp) },
        [ordered]@{ id = '2'; listType = 'Url'; value = 'evil.com/login'; expiresAt = (Iso $exp) },
        [ordered]@{ id = '3'; listType = 'Url'; value = ('a' * 63 + '.' + 'b' * 63 + '.' + 'c' * 63 + '.' + 'd' * 63 + '.com'); expiresAt = (Iso $exp) },
        [ordered]@{ id = '4'; listType = 'Url'; value = 'expired.example'; expiresAt = (Iso $t0.AddDays(-1)) },
        [ordered]@{ id = '5'; listType = 'Url'; value = 'toolong.example'; expiresAt = (Iso $t0.AddDays(91)) },
        [ordered]@{ id = '6'; listType = 'Sender'; value = '*.'; expiresAt = (Iso $exp) },
        [ordered]@{ id = '7'; listType = 'Url'; value = 'fine.example'; expiresAt = (Iso $t0.AddDays(90)) }
    )
    $global:TW.Feed = New-Feed -Generated $t0 -Entries $entries
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.skipped 6 'skipped'
    Assert-Equal $r.added 1 'added'
    Assert-True $global:TW.Tenant.ContainsKey('Url|fine.example') 'the good one'
}

Run-Case 'MaxNewPerRun defers the rest to the next run' {
    $c = New-Config 'cap' -MaxNew 2
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.added 2 'two now'
    Assert-Equal $r.deferred 1 'one deferred'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)
    Assert-Equal $r.added 1 'the rest'
    Assert-Equal $global:TW.Tenant.Count 3 'all three'
}

Run-Case 'a dry run connects to nothing and changes nothing' {
    $c = New-Config 'dry'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0 -DryRun
    Assert-Equal $r.status 'dry_run' 'status'
    Assert-Equal $r.added 3 'would add'
    Assert-Equal (Count-Calls 'connect') 0 'no connection'
    Assert-Equal $global:TW.Tenant.Count 0 'no change'
    Assert-True (-not (Test-Path -LiteralPath $c.StatePath)) 'no state'
}

Run-Case 'an entry Microsoft already expired is dropped from state; a failing removal is kept' {
    $c = New-Config 'gone'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    $global:TW.Tenant.Remove('Url|acme-c0rp.com')
    $global:TW.FailRemove = $true
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries @()
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)
    Assert-Equal $r.removed 1 'the gone one counts as removed'
    Assert-Equal $r.errors 2 'the two that failed'
    Assert-Equal (Read-SyncState -Path $c.StatePath).Owned.Count 2 'still owned, retried next run'
}

Run-Case 'the config file is validated' {
    $bad = Join-Path $work 'bad.json'
    '{"FeedUrl":"http://x/blocking/feed"}' | Set-Content -LiteralPath $bad
    $threw = $false
    try { [void](Read-SyncConfig -Path $bad) } catch { $threw = $true }
    Assert-True $threw 'missing fields refused'
    '' | Set-Content -LiteralPath $bad
    $threw = $false
    try { [void](Read-SyncConfig -Path $bad) } catch { $threw = $_.Exception.Message -like '*empty*' }
    Assert-True $threw 'empty file refused'
}

Run-Case 'an entry an admin replaced with the same value is never changed or removed' {
    $c = New-Config 'replaced'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    # the admin deletes our URL entry and creates their own, never expiring, same value
    $global:TW.Tenant['Url|acme-c0rp.com'] = New-TabItem 'Url' 'acme-c0rp.com' 'Block' $null 'admin'
    $adminId = $global:TW.Tenant['Url|acme-c0rp.com'].Identity
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries (New-Entries 'acme-c0rp.com' $exp.AddDays(10))
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)
    Assert-Equal $global:TW.Tenant['Url|acme-c0rp.com'].ExpirationDate $null 'admin expiry untouched'
    Assert-Equal $r.updated 2 'our two sender entries updated'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(2) -Entries @()
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(2))
    Assert-Equal $global:TW.Tenant['Url|acme-c0rp.com'].Identity $adminId 'admin entry kept'
    Assert-Equal $global:TW.Tenant.Count 1 'ours removed, theirs kept'
}

Run-Case 'the same feed cannot be applied twice, to the millisecond' {
    $c = New-Config 'ms'
    $g = $t0.AddMilliseconds(500)
    $global:TW.Feed = New-Feed -Generated $g -Entries (New-Entries 'acme-c0rp.com' $exp)
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddMinutes(1)).status 'applied' 'first'
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddMinutes(2)).reason 'refused: feed is not newer than the last one applied' 'replay'
}

Run-Case 'when the list cannot be read nothing changes and the feed is not marked applied' {
    $c = New-Config 'getfail'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    $global:TW.FailGet = $true
    $threw = $false
    try { [void](Invoke-ThreatWatcherSync -Config $c -Now $t0) } catch { $threw = $true }
    Assert-True $threw 'run fails'
    Assert-Equal (Count-Calls 'new') 0 'nothing added'
    Assert-Equal (Count-Calls 'disconnect') 1 'still disconnected'
    $global:TW.FailGet = $false
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0).added 3 'same feed applies on the next run'
}

Run-Case 'an Identity the cmdlet did not return is learned by reading the list again' {
    $c = New-Config 'noid'
    $global:TW.NewReturnsNothing = $true
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $exp)
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    $state = Read-SyncState -Path $c.StatePath
    Assert-Equal $state.Owned['Url|acme-c0rp.com'].identity $global:TW.Tenant['Url|acme-c0rp.com'].Identity 'identity stored'
    $global:TW.Feed = New-Feed -Generated $t0.AddHours(1) -Entries @()
    Assert-Equal (Invoke-ThreatWatcherSync -Config $c -Now $t0.AddHours(1)).removed 3 'removable by identity'
}

Run-Case 'the feed protected list is normalised; one-letter TLDs are skipped' {
    $c = New-Config 'norm'
    $entries = @(New-Entries 'billing.fabrikam.com' $exp '6750aa00aa00aa00aa00aa04') + @([ordered]@{ id = 'x'; listType = 'Url'; value = 'evil.x'; expiresAt = (Iso $exp) })
    $global:TW.Feed = New-Feed -Generated $t0 -Entries $entries -Protected @('Fabrikam.COM.')
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0
    Assert-Equal $r.added 0 'nothing added'
    Assert-Equal $r.skipped 4 'all skipped'
}

Run-Case 'our entries past their expiry are forgotten without a call' {
    $c = New-Config 'expired'
    $global:TW.Feed = New-Feed -Generated $t0 -Entries (New-Entries 'acme-c0rp.com' $t0.AddDays(1))
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    $global:TW.Calls.Clear()
    $global:TW.Feed = New-Feed -Generated $t0.AddDays(2) -Entries @()
    $r = Invoke-ThreatWatcherSync -Config $c -Now $t0.AddDays(2)
    Assert-Equal $r.removed 0 'no removal call needed'
    Assert-Equal (Count-Calls 'connect') 0 'no connection'
    Assert-Equal (Read-SyncState -Path $c.StatePath).Owned.Count 0 'state empty'
}

Run-Case 'MaxNewPerRun takes entries in feed order' {
    $c = New-Config 'order' -MaxNew 3
    $entries = @(New-Entries 'zz-acme.com' $exp '6750aa00aa00aa00aa00aa05') + @(New-Entries 'aa-acme.com' $exp '6750aa00aa00aa00aa00aa06')
    $global:TW.Feed = New-Feed -Generated $t0 -Entries $entries
    [void](Invoke-ThreatWatcherSync -Config $c -Now $t0)
    Assert-True ($global:TW.Tenant.ContainsKey('Url|zz-acme.com')) 'first host complete'
    Assert-True (-not $global:TW.Tenant.ContainsKey('Sender|aa-acme.com')) 'second host waits'
}

if ($NodeFixture) {
    Run-Case 'a feed signed by the app verifies and applies' {
        $jwk = Get-Content -LiteralPath (Join-Path $NodeFixture 'key.json') -Raw | ConvertFrom-Json
        $feed = Get-Content -LiteralPath (Join-Path $NodeFixture 'feed.json') -Raw | ConvertFrom-Json
        $now = ConvertTo-UtcDate ((Get-Content -LiteralPath (Join-Path $NodeFixture 'now.txt') -Raw).Trim())
        $c = New-Config 'node'
        $c.PublicKey = $jwk
        $c.AccountId = (Get-Content -LiteralPath (Join-Path $NodeFixture 'account.txt') -Raw).Trim()
        Assert-True (Test-FeedSignature -Payload ([Convert]::FromBase64String($feed.payload)) -Signature $feed.sig -PublicKey $jwk) 'signature verifies'
        $global:TW.Feed = $feed
        $r = Invoke-ThreatWatcherSync -Config $c -Now $now
        Assert-Equal $r.status 'applied' "status ($($r.reason))"
        Assert-Equal $r.added 3 'added'
        Assert-True $global:TW.Tenant.ContainsKey('Sender|*.acme-c0rp.com') 'wildcard sender'
    }
}

Remove-Item -LiteralPath $work -Recurse -Force
Write-Host ("{0} passed, {1} failed (PowerShell {2})" -f $script:passed, $script:failures.Count, $PSVersionTable.PSVersion)
if ($script:failures.Count -gt 0) { exit 1 }
exit 0
