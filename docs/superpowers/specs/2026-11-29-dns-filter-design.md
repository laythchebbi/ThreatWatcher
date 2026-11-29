# DNS-filter push (feature #26)

Date: 2026-11-29. Branch `claude/f26-dns-filter-379914`, cut from `features-base`.
Row 26 of `2026-11-29-feature-research.md`. The owner approved the row as written; the calls
below are this session's and can be changed before merge.

## What it does

A signed-in customer confirms that an open lookalike is malicious. After a warning period the
lookalike (and every name under it) is blocked in the DNS filters the customer already uses:

1. **Cloudflare Gateway**: items in a `DOMAIN` list the customer created for us. Their own
   Gateway DNS policy (selector "Domain", "in list") does the blocking.
2. **Cisco Umbrella**: destinations in a block destination list the customer created for us.
3. **NextDNS**: entries in one profile's denylist.
4. **RPZ feed**: a Response Policy Zone file the app serves, for Unbound, BIND or PowerDNS
   resolvers.
5. **Windows DNS Server**: a PowerShell script the customer schedules on each DNS server. It
   pulls a JSON feed and keeps one server-level query resolution policy per blocked name.

The three APIs are pushed from the server. The RPZ and Windows feeds are pulled by the customer.

## Checked against the vendors' own documentation (2026-11-29)

| Claim                      | Result                                                                                                                                                                                                                                                                                                                                                                                 | Source                                                                                                                                                      |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cloudflare append/remove   | `PATCH /client/v4/accounts/{account_id}/gateway/lists/{list_id}` with `append: [{value, description}]` and `remove: ["value"]`. `PUT` replaces the whole list, so we never use it.                                                                                                                                                                                                     | developers.cloudflare.com/api: Zero Trust Gateway Lists, "edit" and "update"                                                                                |
| Cloudflare read            | `GET .../gateway/lists/{list_id}/items?page=&per_page=` (max 1000), `result[]` of `{value, description, created_at}`, `result_info.total_pages`                                                                                                                                                                                                                                        | Lists items "list" method                                                                                                                                   |
| Cloudflare auth and limits | `Authorization: Bearer <token>`; permission "Zero Trust Write". 1,000 items per list (Standard), 5,000 (Enterprise). 600 Lists calls per minute, 1,200 calls per 5 minutes per user. List items have no expiry.                                                                                                                                                                        | create-token page; reusable-components/lists; fundamentals/api/reference/limits                                                                             |
| Cloudflare matching        | The DNS policy "Domain" selector "match[es] against a domain and all subdomains". **Not stated** for list items, and the list expression `any(dns.domains[*] in $<id>)` is not on the pages read, so the app does not create the policy; the setup notes tell the customer to build it in the dashboard.                                                                               | traffic-controls/dns-policies                                                                                                                               |
| Umbrella token             | `POST https://api.umbrella.com/auth/v2/token`, HTTP Basic `key:secret`, form `grant_type=client_credentials`; `{token_type, access_token, expires_in}`; one hour                                                                                                                                                                                                                       | developer.cisco.com/docs/cloud-security, "Getting Started with Umbrella"                                                                                    |
| Umbrella add               | `POST /policies/v2/destinationlists/{id}/destinations`, bare array of `{destination, comment}`, at most 500; scope `policies.destinations:write`                                                                                                                                                                                                                                       | Destination Lists overview and OpenAPI 2.0.0                                                                                                                |
| Umbrella read              | `GET .../destinations?page=&limit=` (limit max 100), items `{id (string), destination, type, comment, createdAt}`, `meta.total`; scope `policies.destinations:read`                                                                                                                                                                                                                    | OpenAPI 2.0.0                                                                                                                                               |
| Umbrella remove            | `DELETE .../destinations/remove`, body an array of **integer** ids (GET returns them as strings), at most 500                                                                                                                                                                                                                                                                          | OpenAPI 2.0.0                                                                                                                                               |
| Umbrella list types        | `domain` destinations allowed in block lists                                                                                                                                                                                                                                                                                                                                           | Destination Lists overview                                                                                                                                  |
| NextDNS                    | `https://api.nextdns.io`, header `X-Api-Key`; `POST /profiles/:profile/denylist` with `{id, active}`; `DELETE /profiles/:profile/denylist/:id`; `GET` the array; errors as `{errors: [...]}`, sometimes with HTTP 200; 5,000 entries; entries "apply to the domain itself and all its subdomains"; ids lowercase ASCII, Punycode, no wildcard. The API is marked beta.                 | nextdns.github.io/api                                                                                                                                       |
| RPZ records                | `name CNAME .` gives NXDOMAIN; a name and its subdomains need two records (`name` and `*.name`); every zone needs an SOA and at least one NS at the apex (`localhost.` by convention). The draft is expired and individual, but it is what Unbound, BIND and PowerDNS implement.                                                                                                       | draft-vixie-dnsop-dns-rpz-00                                                                                                                                |
| RPZ consumers              | Unbound `rpz:` takes `zonefile:` and `url:` (HTTP or HTTPS; read through a summary of the man page, not verbatim). BIND and PowerDNS load RPZ from a file or a zone transfer; neither documents an HTTP source, so the setup notes give a fetch-and-reload cron line for them.                                                                                                         | unbound.docs.nlnetlabs.nl; bind9.readthedocs.io; docs.powerdns.com                                                                                          |
| Windows DNS policy         | `Add-DnsServerQueryResolutionPolicy -Name -Action DENY` (or `IGNORE`) `-Fqdn "EQ,a,b"`; EQ values are OR'd; `*` wildcard allowed; server-level policies are "the most common use ... blocked or safe lists"; `Get-` and `Remove-DnsServerQueryResolutionPolicy` exist. Windows Server 2016 or later. Policies are not AD-integrated and not replicated, so the script runs per server. | Learn: Add-DnsServerQueryResolutionPolicy; "Use DNS Policy for Applying Filters on DNS Queries"; "DNS Policies Overview"; What's new in Windows Server 2016 |
| Windows DENY answer        | The cmdlet page contradicts itself: the description says DENY returns REFUSED, the parameter table says SERV_FAIL. Either is a failure to the client. IGNORE drops the query (the client times out). We default to DENY.                                                                                                                                                               | same page                                                                                                                                                   |

Not relied on: whether `*.name` in a Windows policy also matches `name` (we list both values).

## Guards

All guards live in `services/dnsfilter/guards.js`, with the same function names as F03's
`services/blocking/guards.js` so the two can merge into one module later. They run at confirm
time, again at activation, on every push, and again every night.

- **Confirmed only.** An entry needs a sighting of the caller's that is `open` and an explicit
  confirmation box. Nothing is created automatically. If the sighting is later dismissed,
  ignored or deleted, the next cleanup removes the block everywhere.
- **Never own or partner domains.** Refused when the host equals or sits under any watched
  domain or partner domain, or when one of those sits under the host. Also refused: hosts
  without a dot, single-label and common two-label public suffixes, and shared platforms
  (`onmicrosoft.com`, `github.io`, `pages.dev`, ...). Partner domains are a per-account list on
  the DNS filters page. The feeds also carry the protected list, and the Windows script checks
  it again, together with its own local list.
- **Warn before block.** The confirm page says exactly what is blocked, in which filters, from
  when until when, and what users will see. A new entry is `pending` for the warning period
  (default 24 hours, 0 to 72) and an email says when it activates and how to cancel. Nothing
  reaches a filter or a feed while pending.
- **Expiry on every entry.** 1 to 90 days, default 30. None of the five targets has a native
  expiry for these items, so expiry is ours: the feeds stop listing an entry the second it
  expires, the minute tick removes it from the APIs, and the Windows script removes its policy
  at `expiresAt` from its own state even when the feed cannot be reached. Renewing sets a new
  expiry within the same bounds.
- **Nightly cleanup.** 03:00 UTC (and once at start): every live entry is checked again
  (sighting still open, guards still pass, expiry); failures move to `removing`; the push step
  then deletes them from every API (retried until the vendor confirms or says not found).
- **Never remove what we did not add.** Before adding, each API's current items are read; a
  value that is already there is recorded as `preexisting` and is never removed by us. The
  Windows script only removes policies its own state file says it created.
- **Audit log.** Every change (confirm, cancel, activate, push, push failure, remove, renew,
  partner list change, provider connect or disconnect, feed token rotation) writes a
  `DnsFilterAudit` row with actor (`user` or `system`), time and detail. The page shows the
  last 100. Feed pulls are recorded as a last-pull time per feed rather than as rows, to keep
  the log readable. The script writes its own JSON-lines log on the server.

Caps: at most `DNSFILTER_MAX_ACTIVE` live entries per account (default 500, below every
vendor's list size); per tick at most one Cloudflare call, one Umbrella add and one Umbrella
remove call (500 items each), and 50 NextDNS calls per account. A 429 stops that provider for
that account until the next tick.

## Feeds

One feed token per account: 32 random bytes, stored as a SHA-256 hash, shown once, rotatable.
The token is part of the path, and pino-http serialises the URL when the request starts, so
`app.js` mounts the feed router ahead of the request logger; the feed handler writes its own log
line with the token replaced by `[token]`. A test pins that order.

- `GET /dns-filters/feed/<token>/rpz.zone`: `text/dns`. `$TTL 300`, an SOA with
  `localhost.` as primary, refresh 300, retry 60, expire 7 days, minimum 300, an NS of
  `localhost.`, then `host CNAME .` and `*.host CNAME .` for each active entry, sorted. Owner
  names are relative, so the customer picks the zone name. The serial is the Unix time (seconds)
  of the last change to the listed set (an activation, removal or expiry), so it moves only when
  the content does. `?origin=<zone>` adds a `$ORIGIN` line for loaders that do not supply the
  zone name (PowerDNS's file loader is not confirmed either way).
- `GET /dns-filters/feed/<token>/windows.json`: `{ v: 1, account, generatedAt, notAfter,
protected, entries: [{ id, host, expiresAt }] }`, `notAfter` = generatedAt + 72 h.

Not signed. F03 signs its Tenant Allow/Block List feed with RSA; here the RPZ consumers cannot
check a signature anyway, and the Windows script re-checks every entry against local rules.
If the owner wants one signing scheme for both features, the Windows feed can adopt F03's
envelope after the merge.

## The Windows script

`app/scripts/windows-dns/Sync-ThreatWatcherDnsPolicy.ps1`. Target: **Windows PowerShell 5.1**
on Windows Server 2016 or later (the DnsServer module ships with the DNS Server role and is a
Windows PowerShell module). The syntax also runs on PowerShell 7, which the offline harness uses
on this Mac. It:

1. reads a JSON config (feed URL, account id, DNS servers, local protected domains, policy
   action, state and log paths, `MaxNewPerRun`);
2. removes, from every server, the policies its state says have expired, before anything else;
3. downloads the feed and refuses it unless `v`, `account` match, `notAfter` is in the future
   and `generatedAt` is not older than the last applied feed;
4. drops entries that fail its own checks (host syntax, expiry in the future and at most 90 days
   out, local and feed protected domains);
5. on each server, adds a policy `TW-Block-<host>` with `-Fqdn "EQ,<host>,*.<host>"` for new
   entries (at most `MaxNewPerRun`), and removes policies it created whose entry left the feed.
   A policy name that exists but is not in its state is left alone and logged;
6. saves state atomically. `-WhatIf` reports without changing anything.

Exit codes: 0 ok, 1 bad config, 2 feed unreachable, 3 feed refused, 4 a DNS server failed.
Setup notes are in `app/scripts/windows-dns/README.md` (and `app/scripts/rpz/README.md` for
Unbound, BIND and PowerDNS). Signed-in customers download the script, its example config and
both notes from `/dns-filters/downloads/<name>` (fixed names only). The harness is
`app/scripts/windows-dns/tests/Harness.ps1` (stubbed DnsServer cmdlets and web call), run by
`tests/dnsfilter-script.test.js` under `pwsh` when present, plus one case on a feed built by
Node. PSScriptAnalyzer's `PSUseCompatibleSyntax` rule (targets 5.1 and 7.0) reports nothing.
Windows PowerShell 5.1 itself is not on this Mac, so a 5.1 run of the harness is still to do
on a Windows host (`powershell -NoProfile -File Harness.ps1`).

## Data

New collections only: `dnsfilterentries`, `dnsfilterconfigs`, `dnsfilteraudits`. No field
added to shared models. API credentials are sealed with AES-256-GCM under a key derived from
`SESSION_PASSWORD` (HKDF, label `threat-watcher/dnsfilter`), in `services/dnsfilter/secrets.js`.
F04 has a similar `lib/secret-box.js`; one of the two should go after the merge.

Account deletion (added at merge, 2026-11-29): live entries end at once and the feed token is
dropped. Entries already pushed to a vendor stay as `removing` with that vendor marked
disconnecting, so the next tick removes them with the stored credentials. The tick then
deletes the config, entries and audit rows of the account, or does so after 30 days even if a
vendor keeps refusing, so the credentials never outlive the account for long.

## Decisions taken here

- The customer creates the destination list, Gateway list or NextDNS profile; we only add and
  remove items in it. No Gateway policy and no Umbrella policy are created by the app.
- Disconnecting an API first removes everything we pushed there, then forgets the credentials.
- Per-feature settings parse in `services/dnsfilter/config.js` (zod), not in `src/config.js`.
- The page is `/dns-filters` with a sidebar entry under Watch. A "Block" link on the domain
  page is a small follow-up after merge.

## Out of scope

Allow lists, IP or URL entries, creating vendor policies, AXFR/IXFR serving, signing the feeds,
and any live call to a vendor.
