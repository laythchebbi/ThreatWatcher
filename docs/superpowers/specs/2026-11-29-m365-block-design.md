# Block confirmed lookalikes in the customer's Microsoft 365 (feature #3)

Date: 2026-11-29. Branch `claude/f03-m365-block-f9a9a8`, cut from `features-base`.
Row 3 of `2026-11-29-feature-research.md`. The owner approved the row as written; the calls
below are this session's and can be changed before merge.

## What it does

A signed-in customer confirms that an open lookalike is malicious. After a warning period the
lookalike is blocked in their own Microsoft 365 tenant in two places:

1. **Defender for Endpoint / Defender for Business** network indicators (`DomainName`, and
   `Url` when the customer names the phishing page). The app pushes them through the Defender
   API from the server.
2. **Defender for Office 365 Tenant Allow/Block List** (TABL): sender blocks for the domain and
   its subdomains, and a URL block. There is no Graph API, so the app serves a signed feed and
   the customer runs a PowerShell script in their tenant on a schedule. The script pulls the
   feed, checks the signature and applies the entries.

## Checked on Microsoft Learn (2026-11-29)

| Claim                        | Result                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Source                                                         |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| Endpoint                     | `POST https://api.security.microsoft.com/api/indicators`, `DELETE .../api/indicators/{id}`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Submit or Update Indicator API; Delete Indicator API           |
| Permission                   | Application `Ti.ReadWrite.All` ("Read and write All Indicators") on the WindowsDefenderATP API                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | same pages                                                     |
| Tenant limit                 | 15,000 active indicators per tenant; 100 calls per minute and 1,500 per hour                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Submit or Update Indicator API                                 |
| Token                        | client credentials, scope `https://api.securitycenter.microsoft.com/.default` (the legacy audience; a mismatch gives 403)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | "Create an app to access Defender for Endpoint without a user" |
| Multitenant                  | partner apps are multitenant; each customer admin consents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | same page                                                      |
| Defender for Business        | "APIs" is ticked for Defender for Business, P1 and P2                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Defender for Business overview                                 |
| Enforcement                  | custom network indicators must be on (Settings > Endpoints > Advanced features); network protection in block mode for non-Microsoft browsers; up to 48 h to apply, usually under 2 h                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | "Create indicators for IPs and URLs/domains"                   |
| Deprecated API               | Graph `tiIndicators` is not used                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | research doc, do-not-build list                                |
| TABL cmdlets                 | `New-/Set-/Remove-/Get-TenantAllowBlockListItems`, `-ListType Sender` or `Url`, `-Block`, `-ExpirationDate` (UTC), `-Notes`; no expiry given means 30 days                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | New-TenantAllowBlockListItems                                  |
| TABL limits                  | block entries per list type: 500 without Defender for Office 365, 1,000 with Plan 1, 10,000 with Plan 2; URL entry at most 250 characters; a specific expiry date is at most 90 days out (portal)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | same, and the URL page                                         |
| TABL syntax                  | a sender entry `contoso.com` does not cover subdomains, so `*.contoso.com` is a second entry; a URL block entry with no wildcard matches the host, its subdomains and paths; no protocol, no port                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | URL and sender pages                                           |
| App-only auth                | `Connect-ExchangeOnline -CertificateThumbprint -AppId -Organization` with `Exchange.ManageAsApp`; CNG certificates are not supported; thumbprint works on Windows only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | App-only authentication                                        |
| Role for a service principal | **Documented by composition, not end to end.** A service principal can join a custom Exchange role group (`New-ServicePrincipal`, `Add-RoleGroupMember`), and a custom role group "can contain any combination of built-in and custom roles". `Tenant AllowBlockList Manager` is a built-in Exchange Online role (default group Security Operator) and the TABL pages say it works only when assigned in Exchange RBAC. No page shows that pairing exercised. Documented fallback: the Entra **Exchange Administrator** role, which the app-only article says covers security and protection features (much wider than needed). The same article says Security Administrator lacks those permissions for app-only sign-in, although the TABL pages name it for people. | App-only auth; Permissions in Exchange Online; TABL pages      |
| PowerShell version           | ExchangeOnlineManagement works in Windows PowerShell 5.1 (2.0.5 or later) and PowerShell 7 (3.10.0+ needs 7.6+, 3.5 to 3.9.2 need 7.4+)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | About the Exchange Online PowerShell module                    |

Not found on Learn, so not relied on: whether a `DomainName` indicator also covers subdomains
(we push the exact host only); whether `Get-TenantAllowBlockListItems` output carries `Notes`
(the script tracks what it created in its own state file instead); what
`Get-TenantAllowBlockListItems -Entry` does for a value that is not in the list (the script
treats an error and an empty answer alike as "not present"); and how the REST-based cmdlets
serialise a `DateTime` passed to `-ExpirationDate` (the script passes a UTC `DateTime`, as the
cmdlet page asks).

## Guards

All guards live in `services/blocking/guards.js` and run at confirm time, at activation, before
every Defender push, on every feed pull, and every night. The script re-checks what it can on
the tenant side.

- **Confirmed only.** An entry needs a sighting of the caller's that is `open` (not dismissed or
  ignored) and an explicit confirmation box. Nothing is ever created automatically by severity.
  If the sighting is later dismissed, ignored or deleted, the next cleanup removes the block.
- **Never own or partner domains.** Refused when the host equals or sits under any of the
  customer's watched domains or partner domains, or when one of those sits under the host
  (blocking `acme.com` would also hit `mail.acme.com`). Also refused: hosts without a dot,
  single-label public suffixes and a short list of shared platforms (`onmicrosoft.com`,
  `sharepoint.com`, `azurewebsites.net`, `github.io`, ...), where a block would hit unrelated
  tenants. Partner domains are a per-account list on the Blocking page.
- **Warn before block.** The confirm page states exactly what is blocked, where, until when and
  what users will see. A new entry starts `pending` for the warning period (default 24 hours,
  1 to 72; never zero) and an email says when it becomes active and how to cancel. If the
  email fails, the entry stays and the failure is audited and shown. Nothing reaches
  Defender or the feed while pending.
- **Expiry on every entry.** 1 to 90 days, default 30 (the TABL default and its portal maximum).
  Defender gets `expirationTime`, the feed carries `expiresAt`, the script passes
  `-ExpirationDate`. Renewing sets a new expiry within the same bounds; it never removes one.
- **Nightly cleanup.** At 03:00 UTC (and once at start): expired entries are removed, entries
  whose sighting closed or that now fail a guard are removed, Defender indicators of removed
  entries are deleted (retried until Defender answers 204 or 404).
- **Audit log.** Every change (confirm, cancel, activate, push, push failure, remove, renew,
  partner list change, Defender settings, feed token rotation, feed pull) writes a `BlockAudit`
  row with actor (`user` or `system`), time and detail. The Blocking page shows the last 100.
  The script writes its own JSON-lines log in the tenant.

Other limits: our own cap on active Defender indicators per tenant (`BLOCK_MDE_MAX`, default
1,000, never above 15,000) so we never take the customer's whole quota; at most 90 Defender
calls per minute per tenant; a 429 stops that tenant's pushes until the next tick.

## Feed and signature

`GET /blocking/feed` with `Authorization: Bearer <token>` (no session; the token is 32 random
bytes, stored as a SHA-256 hash, shown once, rotatable). The token travels in a header, not
the path, because the request logger and any reverse proxy record paths while the logger
redacts `authorization`. The body is:

```json
{ "v": 1, "alg": "RS256", "kid": "<16 hex>", "payload": "<base64 JSON>", "sig": "<base64>" }
```

`sig` is RSASSA-PKCS1-v1_5 with SHA-256 over the decoded payload bytes, so no JSON
canonicalisation is needed. RSA was picked over Ed25519 because .NET Framework (Windows
PowerShell 5.1) has no Ed25519. The payload holds `account`, `generatedAt`, `notAfter`
(generatedAt + 72 h), `protected` (own and partner domains) and `entries`
(`id`, `listType`, `value`, `expiresAt`, `notes`). Only active entries whose sighting is
still open and that pass the guards are listed.

The operator's private key comes from `BLOCK_FEED_KEY_FILE` (PEM, RSA 3072 recommended;
`npm -w app run blocking:keygen` writes one). The public key (`n`, `e`, `kid`) is shown on the
Blocking page and pinned in the script's config file; the script never fetches a key.

## The script

`app/scripts/m365/Sync-ThreatWatcherBlockList.ps1`, Windows PowerShell 5.1 or PowerShell 7
(no 7-only syntax; dates parsed for both, since 7 turns ISO strings into `DateTime` and 5.1
does not). Run by Task Scheduler on the customer's server. It:

1. reads a JSON config (feed URL and token, account id, pinned key, app id, organisation,
   certificate thumbprint, local protected domains, state and log paths, `MaxNewPerRun`);
2. downloads the feed, refuses it unless the signature checks, `kid`, `alg` and `account` match,
   `notAfter` is in the future and `generatedAt` is newer than the last applied feed;
3. drops entries that fail its own checks (list type, host syntax, 250 characters, expiry in
   the future and at most 90 days out, local protected domains, the feed's `protected` list);
4. connects with certificate app-only auth, adds new entries, updates changed expiries and
   removes entries it created that left the feed. It never touches an entry it did not create:
   a value already present in the TABL is skipped and logged;
5. saves state atomically and disconnects. `-WhatIf` reports without changing anything.

Setup notes for the customer are in `app/scripts/m365/README.md`.

## Offline tests

- Node: guards, feed build and signature, Defender client against a stubbed `fetch`, jobs
  against mongodb-memory-server, routes through the real app.
- PowerShell: `app/scripts/m365/tests/Harness.ps1` stubs the Exchange cmdlets and the web
  call with an in-memory tenant, self-signs fixtures with a throwaway key, and runs 20 cases.
  `tests/blocking-script.test.js` runs it under `pwsh` when present and adds one case where the
  feed is signed by Node, to prove the two sides agree. Windows PowerShell 5.1 is not on this
  Mac, so the 5.1 run is still to do on a Windows host (`powershell -File Harness.ps1`).

## Decisions taken here

- One operator-owned multitenant Entra app for Defender (`BLOCK_MDE_CLIENT_ID`,
  `BLOCK_MDE_CLIENT_SECRET`). We hold no customer secret. A certificate credential for our
  own app is a later step.
- **The tenant is bound by a verified admin sign-in, never typed.** `/blocking/defender/connect`
  starts an OpenID Connect code flow (state and nonce in the session); the callback redeems
  the code at the token endpoint and reads `tid`, `aud`, `iss`, `nonce`, `exp` and `wids`
  from the ID token. Only a Global Administrator (`62e90394-...`) or Security Administrator
  (`194ae4cb-...`) of the tenant can connect it, one tenant belongs to one account (unique
  index), and the account must have a verified email. The admin-consent link (step 2) is
  built for the bound tenant; its callback is not trusted (Microsoft Learn: do not use its
  `tenant` value to authorise a caller). Operator app setup this needs: platform Web with
  redirect URIs `<BASE_URL>/blocking/defender/callback` and
  `<BASE_URL>/blocking/defender/consented`, `groupMembershipClaims` set to `DirectoryRole` so
  ID tokens carry `wids`, delegated `openid`, application `Ti.ReadWrite.All` on
  WindowsDefenderATP, accounts in any organisational directory.
- Feature config is parsed in `services/blocking/config.js` (zod, same pattern as `config.js`)
  so 30 parallel branches do not collide in `config.js`.
- New collections `blockentries`, `blockaudits`, `blockconfigs`; no field added to shared models.
- The Blocking page lists open sightings to review instead of adding buttons to the domain page.
  A "Block" link on the domain page is a small follow-up after merge.
- Defender action `Block` with `generateAlert: true`, severity mapped from the sighting.
- Each entry records the Defender tenant it was pushed to (`defender.tenantId`) and whether its
  indicators are live there (`defender.live`). Indicators are withdrawn when the entry is
  removed, pushing is turned off, the tenant is disconnected or replaced, or the sighting is
  dismissed (within one tick, five minutes). A new tenant gets them only after the old one
  lost them.
- State changes are conditional updates (`status` in the filter), so a cancel racing the
  activation tick, or cleanup racing a renew, cannot be overwritten by a stale document.
- Account deletion deletes blocking rows at once, except entries whose Defender indicators are
  live: those stay as `account_deleted` tombstones until the next tick deletes the indicators,
  then the row goes. TABL entries in the customer's tenant end at their expiry (90 days at most)
  or when the customer removes the script's entries.
- One Defender client lives for the scheduler's lifetime (token cache, 90 a minute and 1,400 an
  hour per tenant); an auth or rate-limit error stops that tenant for the tick.
- The jobs assume one app process, as the v2 design does. Two processes would run them twice;
  a Mongo lease is the fix if that ever changes.
- The script owns an entry by its `Identity`, not its value: it records the Identity at
  creation (from the cmdlet's output, or by reading the list again), changes and removes by
  `-Ids`, and lets go of an entry an admin replaced. It reads each list once per run and stops
  without changes if it cannot. State is saved even after a failure part-way; the feed time
  moves on only after a complete run. Feed times keep milliseconds for the replay check.
- A URL block also matches another site's link that carries the lookalike in its path or
  query (Microsoft's own examples), so some legitimate mail can be quarantined. The README
  says so.
- `npm audit` was red on `features-base` (mongoose 8.24.4, high). Pinned 8.24.11 in `app/` and
  `backend/` in its own commit, the same pin the sibling branches use.

## Out of scope

Allow entries of any kind; IP indicators; Microsoft Sentinel (feature #12); DNS filters
(feature #26, which can reuse the guards); a live run against any tenant.

## Review (2026-11-29)

Two independent reviewers read the code: one against Microsoft documentation for the script,
one for correctness and security in the app. Fixed from their findings: tenant binding
(above), stale-document races, indicators left behind on tenant change or account deletion,
dismissals waiting for the nightly run, mail failure, partner overflow, the Defender budget,
script ownership by value, the replay check losing milliseconds, TLS 1.2 on Windows PowerShell
5.1, state saved only at the end, the feed's protected list not normalised, the 90-day clamp,
one-letter TLDs, feed order for `MaxNewPerRun`, and the README's role fallback.

Still to verify against a live tenant: the role group with a service principal; whether
`Get-TenantAllowBlockListItems` without `-Entry` returns every entry with `Identity` and
`Value`; whether `New-TenantAllowBlockListItems` returns the created entry; how the cmdlets
treat the 90-day cap and a UTC `DateTime`; a Windows PowerShell 5.1 run of the harness; the
operator app's `wids` claim in a real ID token.
