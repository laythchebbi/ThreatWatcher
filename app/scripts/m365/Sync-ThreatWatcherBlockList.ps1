#Requires -Version 5.1
<#
.SYNOPSIS
    Applies the Threat Watcher block feed to the Microsoft Defender for Office 365
    Tenant Allow/Block List.

.DESCRIPTION
    Downloads the signed feed, verifies its RSA SHA-256 signature against the public key
    pinned in the config file, checks every entry, then adds, updates and removes sender and
    URL block entries through Exchange Online PowerShell (certificate app-only sign-in).

    The script only ever changes or removes entries it created itself. It records the
    Identity of each entry it creates and acts on that Identity alone, so an entry an admin
    created (or re-created) with the same value is never touched.

    Runs in Windows PowerShell 5.1 and PowerShell 7 with the ExchangeOnlineManagement module.
    See README.md next to this file for setup.

.PARAMETER ConfigPath
    Path to the JSON config file (download it from the Blocking page).

.PARAMETER WhatIf
    Report what would change without connecting or changing anything.

.PARAMETER LoadOnly
    Define the functions and return. Used by the offline test harness.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File Sync-ThreatWatcherBlockList.ps1 -ConfigPath C:\ProgramData\ThreatWatcher\threatwatcher-block.json
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ConfigPath,
    [switch]$LoadOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ListTypes = @('Sender', 'Url')
# Labels of letters, digits and hyphens; the last one two or more letters (Microsoft rejects a
# one-letter or punycode top-level domain).
$script:HostPattern = '^(?=.{4,253}$)((?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$'
$script:MaxValueLength = 250
$script:ClockSkew = [TimeSpan]::FromMinutes(10)

function ConvertFrom-Base64Url {
    param([Parameter(Mandatory = $true)][string]$Value)
    $s = $Value.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) {
        2 { $s += '==' }
        3 { $s += '=' }
    }
    return [Convert]::FromBase64String($s)
}

function ConvertTo-UtcDate {
    # PowerShell 7 turns ISO strings from JSON into DateTime; 5.1 leaves them as strings.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        }
        return $Value.ToUniversalTime()
    }
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed
    }
    return $null
}

function Format-UtcDate {
    # Milliseconds kept: the replay check compares feed times to the millisecond.
    param([datetime]$Value)
    return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
}

function New-RsaVerifier {
    param([Parameter(Mandatory = $true)]$PublicKey)
    $p = New-Object System.Security.Cryptography.RSAParameters
    $p.Modulus = ConvertFrom-Base64Url ([string]$PublicKey.n)
    $p.Exponent = ConvertFrom-Base64Url ([string]$PublicKey.e)
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        # .NET Framework: RSACng handles SHA-256 whatever the default CSP is.
        $rsa = New-Object System.Security.Cryptography.RSACng
    }
    else {
        $rsa = [System.Security.Cryptography.RSA]::Create()
    }
    $rsa.ImportParameters($p)
    return $rsa
}

function Test-FeedSignature {
    # True when $Signature (base64) is RSASSA-PKCS1-v1_5 SHA-256 over $Payload by $PublicKey.
    param(
        [Parameter(Mandatory = $true)][byte[]]$Payload,
        [Parameter(Mandatory = $true)][string]$Signature,
        [Parameter(Mandatory = $true)]$PublicKey
    )
    try { $sig = [Convert]::FromBase64String($Signature) } catch { return $false }
    $rsa = New-RsaVerifier -PublicKey $PublicKey
    try {
        return [bool]$rsa.VerifyData(
            $Payload,
            $sig,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    catch { return $false }
    finally { $rsa.Dispose() }
}

function Test-HasProperty {
    param($Object, [string]$Name)
    return ($null -ne $Object) -and ($null -ne $Object.PSObject.Properties[$Name])
}

function ConvertTo-DomainName {
    param($Value)
    return ([string]$Value).Trim().TrimEnd('.').ToLowerInvariant()
}

function Read-SyncConfig {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Config file not found: $Path" }
    $raw = Get-Content -LiteralPath $Path -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) { throw "Config file is empty: $Path" }
    $c = $raw | ConvertFrom-Json
    foreach ($name in @('FeedUrl', 'FeedToken', 'AccountId', 'PublicKey', 'AppId', 'Organization', 'CertificateThumbprint', 'StatePath', 'LogPath')) {
        if (-not (Test-HasProperty $c $name) -or [string]::IsNullOrWhiteSpace([string]$c.$name)) {
            throw "Config is missing $name"
        }
    }
    if ([string]$c.FeedUrl -notmatch '^https://[^\s<>/]+(/[^\s<>]*)?/blocking/feed$') {
        throw 'FeedUrl must be the https feed URL from the Blocking page'
    }
    if ([string]$c.FeedToken -notmatch '^[A-Za-z0-9_-]{43}$') {
        throw 'FeedToken must be the 43-character token shown on the Blocking page'
    }
    foreach ($k in @('kid', 'n', 'e')) {
        if (-not (Test-HasProperty $c.PublicKey $k)) { throw "PublicKey is missing $k" }
    }
    $max = 60
    if (Test-HasProperty $c 'MaxNewPerRun') { $max = [int]$c.MaxNewPerRun }
    if ($max -lt 1 -or $max -gt 1000) { throw 'MaxNewPerRun must be 1 to 1000' }
    $days = 90
    if (Test-HasProperty $c 'MaxExpiryDays') { $days = [int]$c.MaxExpiryDays }
    if ($days -lt 1 -or $days -gt 90) { throw 'MaxExpiryDays must be 1 to 90' }
    $protected = @()
    if (Test-HasProperty $c 'ProtectedDomains') {
        $protected = @($c.ProtectedDomains | Where-Object { $_ } | ForEach-Object { ConvertTo-DomainName $_ })
    }
    return [pscustomobject]@{
        FeedUrl               = [string]$c.FeedUrl
        FeedToken             = [string]$c.FeedToken
        AccountId             = [string]$c.AccountId
        PublicKey             = $c.PublicKey
        AppId                 = [string]$c.AppId
        Organization          = [string]$c.Organization
        CertificateThumbprint = [string]$c.CertificateThumbprint
        StatePath             = [string]$c.StatePath
        LogPath               = [string]$c.LogPath
        MaxNewPerRun          = $max
        MaxExpiryDays         = $days
        ProtectedDomains      = $protected
    }
}

function Read-SyncState {
    param([Parameter(Mandatory = $true)][string]$Path)
    $state = @{ LastGeneratedAt = $null; Owned = @{} }
    if (-not (Test-Path -LiteralPath $Path)) { return $state }
    $raw = Get-Content -LiteralPath $Path -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) { return $state }
    $s = $raw | ConvertFrom-Json
    if (Test-HasProperty $s 'lastGeneratedAt') { $state.LastGeneratedAt = ConvertTo-UtcDate $s.lastGeneratedAt }
    if (Test-HasProperty $s 'entries') {
        foreach ($e in @($s.entries)) {
            if ($null -eq $e) { continue }
            $key = '{0}|{1}' -f $e.listType, $e.value
            $identity = ''
            if (Test-HasProperty $e 'identity') { $identity = [string]$e.identity }
            $state.Owned[$key] = [pscustomobject]@{
                listType  = [string]$e.listType
                value     = [string]$e.value
                expiresAt = Format-UtcDate (ConvertTo-UtcDate $e.expiresAt)
                notes     = [string]$e.notes
                identity  = $identity
            }
        }
    }
    return $state
}

function Save-SyncState {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$State)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $entries = @($State.Owned.Values | Sort-Object listType, value)
    $doc = [ordered]@{
        lastGeneratedAt = $(if ($State.LastGeneratedAt) { Format-UtcDate $State.LastGeneratedAt } else { $null })
        entries         = $entries
    }
    $tmp = "$Path.tmp"
    # -InputObject keeps a one-item or empty array an array in 5.1.
    ConvertTo-Json -InputObject $doc -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Write-SyncLog {
    param([string]$Path, [string]$Level, [string]$Action, [string]$ListType, [string]$Value, [string]$Detail)
    $line = [ordered]@{
        at       = Format-UtcDate ([datetime]::UtcNow)
        level    = $Level
        action   = $Action
        listType = $ListType
        value    = $Value
        detail   = $Detail
    }
    $json = ConvertTo-Json -InputObject $line -Compress
    if ($Path) {
        try {
            $dir = Split-Path -Parent $Path
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            Add-Content -LiteralPath $Path -Value $json -Encoding UTF8
        }
        catch { Write-Warning "Could not write the log: $($_.Exception.Message)" }
    }
    Write-Verbose $json
}

function Test-UnderDomain {
    param([string]$HostName, [string]$Parent)
    return ($HostName -eq $Parent) -or $HostName.EndsWith('.' + $Parent)
}

function Get-EntryProblem {
    # $null when the entry is safe to apply, else a short reason.
    param($Entry, [string[]]$Protected, [datetime]$Now, [int]$MaxDays)
    if ($null -eq $Entry) { return 'empty' }
    foreach ($p in @('listType', 'value', 'expiresAt')) {
        if (-not (Test-HasProperty $Entry $p)) { return "missing $p" }
    }
    $listType = [string]$Entry.listType
    if ($script:ListTypes -notcontains $listType) { return "list type $listType not allowed" }
    $value = ([string]$Entry.value).ToLowerInvariant()
    if ($value.Length -gt $script:MaxValueLength) { return 'longer than 250 characters' }
    $hostName = $value
    if ($listType -eq 'Sender' -and $value.StartsWith('*.')) { $hostName = $value.Substring(2) }
    if ($hostName -notmatch $script:HostPattern) { return 'not a host name' }
    $expires = ConvertTo-UtcDate $Entry.expiresAt
    if ($null -eq $expires) { return 'bad expiry' }
    if ($expires -le $Now) { return 'already expired' }
    if ($expires -gt $Now.AddDays($MaxDays).Add($script:ClockSkew)) { return "expiry more than $MaxDays days out" }
    foreach ($d in $Protected) {
        if (-not $d) { continue }
        if ((Test-UnderDomain $hostName $d) -or (Test-UnderDomain $d $hostName)) { return "protected domain $d" }
    }
    return $null
}

function Get-VerifiedPayload {
    # The feed payload as an object, or throws with the reason it was refused.
    param([Parameter(Mandatory = $true)]$Body, [Parameter(Mandatory = $true)]$Config, $State, [datetime]$Now)
    foreach ($p in @('v', 'alg', 'kid', 'payload', 'sig')) {
        if (-not (Test-HasProperty $Body $p)) { throw "refused: feed has no $p" }
    }
    if ([int]$Body.v -ne 1) { throw 'refused: unknown feed version' }
    if ([string]$Body.alg -ne 'RS256') { throw 'refused: unexpected signature algorithm' }
    if ([string]$Body.kid -ne [string]$Config.PublicKey.kid) { throw 'refused: signed with a different key' }
    try { $bytes = [Convert]::FromBase64String([string]$Body.payload) } catch { throw 'refused: payload is not base64' }
    if (-not (Test-FeedSignature -Payload $bytes -Signature ([string]$Body.sig) -PublicKey $Config.PublicKey)) {
        throw 'refused: bad signature'
    }
    $payload = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    if ([int]$payload.v -ne 1) { throw 'refused: unknown payload version' }
    if ([string]$payload.account -ne $Config.AccountId) { throw 'refused: feed is for another account' }
    $generated = ConvertTo-UtcDate $payload.generatedAt
    $notAfter = ConvertTo-UtcDate $payload.notAfter
    if ($null -eq $generated -or $null -eq $notAfter) { throw 'refused: bad feed dates' }
    if ($notAfter -le $Now) { throw 'refused: feed is stale' }
    if ($generated -gt $Now.Add($script:ClockSkew)) { throw 'refused: feed is from the future' }
    if ($State -and $State.LastGeneratedAt -and $generated -le $State.LastGeneratedAt) {
        throw 'refused: feed is not newer than the last one applied'
    }
    if (-not (Test-HasProperty $payload 'entries') -or $null -eq $payload.entries) { throw 'refused: feed has no entries list' }
    return $payload
}

function Get-TablSnapshot {
    # Every entry of one list type (allow and block), keyed by lowercase value. Throws when the
    # list cannot be read: the run must not guess what is in it.
    param([Parameter(Mandatory = $true)][string]$ListType)
    $map = @{}
    foreach ($item in @(Get-TenantAllowBlockListItems -ListType $ListType -ErrorAction Stop)) {
        if (-not (Test-HasProperty $item 'Value')) { continue }
        $map[([string]$item.Value).ToLowerInvariant()] = $item
    }
    return $map
}

function Get-ItemIdentity {
    param($Item)
    if (Test-HasProperty $Item 'Identity') { return [string]$Item.Identity }
    return ''
}

function Connect-Tenant {
    param($Config)
    if (-not (Get-Command Connect-ExchangeOnline -ErrorAction SilentlyContinue)) {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
    }
    Connect-ExchangeOnline -CertificateThumbprint $Config.CertificateThumbprint -AppId $Config.AppId -Organization $Config.Organization -ShowBanner:$false
}

function Invoke-ThreatWatcherSync {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [datetime]$Now = [datetime]::UtcNow,
        [switch]$DryRun
    )
    $Now = $Now.ToUniversalTime()
    $summary = [ordered]@{ status = 'applied'; reason = $null; added = 0; updated = 0; removed = 0; skipped = 0; errors = 0; deferred = 0 }
    $state = Read-SyncState -Path $Config.StatePath
    $log = $Config.LogPath

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        # .NET Framework may still default to TLS 1.0 on older Windows builds.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    # The token goes in a header so it stays out of proxy and server access logs.
    $headers = @{ Authorization = 'Bearer ' + $Config.FeedToken }
    $body = Invoke-RestMethod -Uri $Config.FeedUrl -Method Get -Headers $headers -UseBasicParsing -TimeoutSec 60
    try {
        $payload = Get-VerifiedPayload -Body $body -Config $Config -State $state -Now $Now
    }
    catch {
        $summary.status = 'refused'
        $summary.reason = $_.Exception.Message
        Write-SyncLog $log 'error' 'feed_refused' '' '' $summary.reason
        return [pscustomobject]$summary
    }

    $protected = @($Config.ProtectedDomains)
    if (Test-HasProperty $payload 'protected') {
        $protected += @($payload.protected | Where-Object { $_ } | ForEach-Object { ConvertTo-DomainName $_ })
    }

    $maxExpiry = $Now.AddDays($Config.MaxExpiryDays)
    $desired = @{}
    $order = New-Object System.Collections.ArrayList
    foreach ($e in @($payload.entries)) {
        $problem = Get-EntryProblem -Entry $e -Protected $protected -Now $Now -MaxDays $Config.MaxExpiryDays
        $value = ''
        $listType = ''
        if (Test-HasProperty $e 'value') { $value = [string]$e.value }
        if (Test-HasProperty $e 'listType') { $listType = [string]$e.listType }
        if ($problem) {
            $summary.skipped++
            Write-SyncLog $log 'warn' 'entry_skipped' $listType $value $problem
            continue
        }
        $key = '{0}|{1}' -f $listType, $value.ToLowerInvariant()
        if ($desired.ContainsKey($key)) { continue }
        $expires = ConvertTo-UtcDate $e.expiresAt
        # Within the clock-skew allowance past the cap: clamp, never exceed Microsoft's 90 days.
        if ($expires -gt $maxExpiry) { $expires = $maxExpiry }
        $notes = ''
        if (Test-HasProperty $e 'notes') { $notes = ([string]$e.notes) }
        $desired[$key] = [pscustomobject]@{
            listType  = $listType
            value     = $value.ToLowerInvariant()
            expiresAt = Format-UtcDate $expires
            notes     = $notes.Substring(0, [Math]::Min(100, $notes.Length))
            identity  = ''
        }
        [void]$order.Add($key)
    }

    # Our entries past their expiry are gone from Microsoft 365 already: forget them.
    foreach ($k in @($state.Owned.Keys)) {
        $exp = ConvertTo-UtcDate $state.Owned[$k].expiresAt
        if ($null -ne $exp -and $exp -le $Now) {
            Write-SyncLog $log 'info' 'expired' $state.Owned[$k].listType $state.Owned[$k].value ''
            $state.Owned.Remove($k)
        }
    }

    $toRemove = @($state.Owned.Keys | Where-Object { -not $desired.ContainsKey($_) } | Sort-Object)
    $toUpdate = @($order | Where-Object { $state.Owned.ContainsKey($_) -and $state.Owned[$_].expiresAt -ne $desired[$_].expiresAt })
    $toAdd = @($order | Where-Object { -not $state.Owned.ContainsKey($_) })

    if ($DryRun) {
        foreach ($k in $toRemove) { Write-SyncLog $log 'info' 'would_remove' $state.Owned[$k].listType $state.Owned[$k].value '' }
        foreach ($k in $toUpdate) { Write-SyncLog $log 'info' 'would_update' $desired[$k].listType $desired[$k].value $desired[$k].expiresAt }
        foreach ($k in $toAdd) { Write-SyncLog $log 'info' 'would_add' $desired[$k].listType $desired[$k].value $desired[$k].expiresAt }
        $summary.status = 'dry_run'
        $summary.removed = $toRemove.Count
        $summary.updated = $toUpdate.Count
        $summary.added = $toAdd.Count
        return [pscustomobject]$summary
    }

    $connected = $false
    $completed = $false
    try {
        if ($toRemove.Count + $toUpdate.Count + $toAdd.Count -gt 0) {
            Connect-Tenant -Config $Config
            $connected = $true
            $snap = @{}
            foreach ($lt in $script:ListTypes) { $snap[$lt] = Get-TablSnapshot -ListType $lt }

            foreach ($k in $toRemove) {
                $o = $state.Owned[$k]
                $item = $snap[$o.listType][$o.value]
                if ($null -eq $item) {
                    $state.Owned.Remove($k)
                    $summary.removed++
                    Write-SyncLog $log 'info' 'already_gone' $o.listType $o.value ''
                    continue
                }
                if (-not $o.identity -or (Get-ItemIdentity $item) -ne $o.identity) {
                    # Same value, different entry: an admin replaced ours. Never touch it.
                    $state.Owned.Remove($k)
                    $summary.skipped++
                    Write-SyncLog $log 'warn' 'replaced_not_ours' $o.listType $o.value ''
                    continue
                }
                try {
                    Remove-TenantAllowBlockListItems -ListType $o.listType -Ids $o.identity -ErrorAction Stop
                    $state.Owned.Remove($k)
                    $summary.removed++
                    Write-SyncLog $log 'info' 'removed' $o.listType $o.value ''
                }
                catch {
                    $summary.errors++
                    Write-SyncLog $log 'error' 'remove_failed' $o.listType $o.value $_.Exception.Message
                }
            }

            $needIdentity = New-Object System.Collections.ArrayList
            foreach ($k in $toUpdate) {
                $o = $state.Owned[$k]
                $d = $desired[$k]
                $item = $snap[$d.listType][$d.value]
                $expires = ConvertTo-UtcDate $d.expiresAt
                try {
                    if ($null -eq $item) {
                        # Ours, gone early (deleted in the portal): put it back.
                        $created = @(New-TenantAllowBlockListItems -ListType $d.listType -Block -Entries $d.value -ExpirationDate $expires -Notes $d.notes -ErrorAction Stop)
                        $d.identity = Get-ItemIdentity ($created | Where-Object { (Test-HasProperty $_ 'Value') -and ([string]$_.Value).ToLowerInvariant() -eq $d.value } | Select-Object -First 1)
                        if (-not $d.identity) { [void]$needIdentity.Add($k) }
                    }
                    elseif (-not $o.identity -or (Get-ItemIdentity $item) -ne $o.identity) {
                        $state.Owned.Remove($k)
                        $summary.skipped++
                        Write-SyncLog $log 'warn' 'replaced_not_ours' $d.listType $d.value ''
                        continue
                    }
                    else {
                        Set-TenantAllowBlockListItems -ListType $d.listType -Ids $o.identity -ExpirationDate $expires -Notes $d.notes -ErrorAction Stop | Out-Null
                        $d.identity = $o.identity
                    }
                    $state.Owned[$k] = $d
                    $summary.updated++
                    Write-SyncLog $log 'info' 'updated' $d.listType $d.value $d.expiresAt
                }
                catch {
                    $summary.errors++
                    Write-SyncLog $log 'error' 'update_failed' $d.listType $d.value $_.Exception.Message
                }
            }

            $budget = $Config.MaxNewPerRun
            foreach ($k in $toAdd) {
                $d = $desired[$k]
                if ($budget -le 0) {
                    $summary.deferred++
                    continue
                }
                if ($null -ne $snap[$d.listType][$d.value]) {
                    # Someone else's entry (an admin, a submission, an allow): never take it over.
                    $summary.skipped++
                    Write-SyncLog $log 'warn' 'exists_not_ours' $d.listType $d.value ''
                    continue
                }
                try {
                    $expires = ConvertTo-UtcDate $d.expiresAt
                    $created = @(New-TenantAllowBlockListItems -ListType $d.listType -Block -Entries $d.value -ExpirationDate $expires -Notes $d.notes -ErrorAction Stop)
                    $d.identity = Get-ItemIdentity ($created | Where-Object { (Test-HasProperty $_ 'Value') -and ([string]$_.Value).ToLowerInvariant() -eq $d.value } | Select-Object -First 1)
                    if (-not $d.identity) { [void]$needIdentity.Add($k) }
                    $state.Owned[$k] = $d
                    $summary.added++
                    $budget--
                    Write-SyncLog $log 'info' 'added' $d.listType $d.value $d.expiresAt
                }
                catch {
                    $summary.errors++
                    Write-SyncLog $log 'error' 'add_failed' $d.listType $d.value $_.Exception.Message
                }
            }

            if ($needIdentity.Count -gt 0) {
                # The cmdlet returned no Identity: read the list again to learn it.
                $fresh = @{}
                foreach ($lt in $script:ListTypes) { $fresh[$lt] = Get-TablSnapshot -ListType $lt }
                foreach ($k in $needIdentity) {
                    $d = $state.Owned[$k]
                    $d.identity = Get-ItemIdentity $fresh[$d.listType][$d.value]
                    if (-not $d.identity) {
                        # Without an Identity it can never be told apart from an admin's entry,
                        # so it is left to expire on its own.
                        $state.Owned.Remove($k)
                        Write-SyncLog $log 'warn' 'identity_unknown' $d.listType $d.value 'left to expire'
                    }
                }
            }
            if ($summary.deferred -gt 0) {
                Write-SyncLog $log 'warn' 'deferred' '' '' "$($summary.deferred) entries wait for the next run (MaxNewPerRun)"
            }
        }
        $completed = $true
    }
    finally {
        if ($connected) {
            try { Disconnect-ExchangeOnline -Confirm:$false | Out-Null } catch { Write-Warning $_.Exception.Message }
        }
        # Saved even after a failure part-way, so entries created so far stay tracked. The feed
        # time only moves on after a complete run.
        if ($completed) { $state.LastGeneratedAt = ConvertTo-UtcDate $payload.generatedAt }
        Save-SyncState -Path $Config.StatePath -State $state
    }

    Write-SyncLog $log 'info' 'run_done' '' '' ("added {0}, updated {1}, removed {2}, skipped {3}, errors {4}" -f $summary.added, $summary.updated, $summary.removed, $summary.skipped, $summary.errors)
    return [pscustomobject]$summary
}

if ($LoadOnly) { return }

if (-not $ConfigPath) {
    Write-Error 'Pass -ConfigPath with the path to the config file from the Blocking page.'
    exit 1
}

try {
    $config = Read-SyncConfig -Path $ConfigPath
    $result = Invoke-ThreatWatcherSync -Config $config -DryRun:$WhatIfPreference
    $result
    if ($result.status -eq 'refused') { exit 2 }
    if ($result.errors -gt 0) { exit 3 }
    exit 0
}
catch {
    $logPath = $null
    if (Get-Variable -Name config -ErrorAction SilentlyContinue) { $logPath = $config.LogPath }
    Write-SyncLog $logPath 'error' 'run_failed' '' '' $_.Exception.Message
    Write-Error $_.Exception.Message -ErrorAction Continue
    exit 1
}
