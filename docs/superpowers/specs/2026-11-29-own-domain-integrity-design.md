# Own-domain integrity watch — design (2026-11-29)

Feature #2 of `2026-11-29-feature-research.md`. The watch so far looks outward, at
lookalikes. This adds a look inward: change alerts on the customer's own watched domain,
and a watch on domains the customer retired.

## What raises an event

Every finding is an `Event` on the watched domain (`sightingId` empty). Payloads carry a
`subject` (the name the event is about) and a `detail` line, so the timeline and the
dashboard show them without kind-specific view code.

| Kind                    | Fires when                                                                                             | Severity                               | Source                         |
| ----------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------- | ------------------------------ |
| `own_expiring`          | RDAP `expiration` date is within N days (default 30, 1 to 365 per domain), each time the stage worsens | medium ≤ N, high ≤ 7, critical ≤ 1 day | RDAP, daily                    |
| `own_pending_delete`    | status newly contains `redemption period` or `pending delete`                                          | critical                               | RDAP, daily                    |
| `own_transfer_unlocked` | `client transfer prohibited` and `server transfer prohibited` both gone, one was there last time       | high                                   | RDAP, daily                    |
| `own_registrar_changed` | registrar name differs from the last fetch                                                             | high                                   | RDAP, daily                    |
| `own_ns_changed`        | the NS set from DNS differs from the last cycle (an empty or failed answer is not a change)            | high                                   | DNS, every cycle               |
| `own_dnssec_off`        | `secureDNS.delegationSigned` went from true to false                                                   | high                                   | RDAP, daily                    |
| `own_lame_delegation`   | a name server does not answer SOA for the zone (or its host does not resolve); new lame servers only   | medium                                 | DNS, every cycle               |
| `own_cert_unauthorized` | a new certificate for the domain or a subdomain comes from a CA the relevant CAA set does not allow    | high                                   | CT (Cert Spotter / crt.sh)     |
| `own_chain_registrable` | a domain in the SPF includes, MX hosts, NS hosts or CNAME targets can be registered by anyone          | critical                               | DNS + RDAP, chain bases weekly |
| `retired_reregistered`  | a retired domain the customer listed goes from free to registered, or its registration date moves      | high                                   | RDAP + DNS, daily              |

State conditions (expiring, pending delete, lame, unauthorized certificate, registrable
chain) also fire on the first integrity run, tagged `baseline: true` like posture events.
Pure change kinds (registrar, NS, lock, DNSSEC) need a previous value and never fire on
the first run.

## Checks

- **RDAP.** `lookupRdap` folds "not registered" (404) and "lookup failed" into `null`, and
  the integrity watch needs the difference, so `integrity/rdap.js` fetches the record
  itself through the same `rdap` token bucket and headers, and parses expiry, statuses,
  registrar, name servers and `secureDNS.delegationSigned`. Field names and status strings
  checked against the IANA RDAP JSON values registry and RFC 9083 §5.3 on 2026-11-29.
- **Registrable.** A name counts as free to register only when RDAP answers 404 **and**
  DNS answers `ENOTFOUND` for its NS. Either alone is not enough: rdap.org also answers 404
  for TLDs without an RDAP server, and a registered domain can lack a delegation. Anything
  else is "unknown" and raises nothing.
- **Registrable base.** No public suffix dependency (a lockfile change would collide with
  thirty other branches): the base is the last two labels, or three under a short built-in
  list of second-level suffixes (`co.uk`, `com.au`, `qc.ca` …). A suffix missing from the
  list gives a base like `com.pe`, which has NS records and so reads "unknown", never "free".
- **Chain.** SPF is followed through `include:` and `redirect=` (10 lookups, like the
  RFC 7208 limit), plus `a:`, `mx:` and `exists:` targets; MX exchanges; the zone's NS
  hosts; CNAME of `www`, `mail`, `autodiscover`. Bases equal to the watched domain are
  skipped. Each base is re-checked at most weekly.
- **Lame delegation.** For each NS host: resolve its IPv4 address, then ask that address
  for the zone's SOA with a 3 s, one-try resolver. No answer, an error or no address is
  lame. Private addresses are skipped, not queried. Node's resolver does not expose the AA
  flag, so a server that answers recursively instead of authoritatively passes; the check
  catches dead and refusing servers, not misconfigured recursive ones.
- **CAA.** `resolveCaa` climbs from each certificate name to the apex and uses the first
  set found (RFC 8659 §3). `issuewild` applies to wildcard names when present. An empty
  value (`;`) forbids issuance. No CAA set means any CA may issue, so nothing is checked.
  Issuer to CAA identifier: Cert Spotter's `issuer.caa_domains` (now requested with
  `expand=issuer.caa_domains`, confirmed on the SSLMate API reference 2026-11-29); for
  crt.sh rows, a small table from the issuer DN's `O=` to identifiers. An issuer in
  neither is not judged. Only certificates newer than the last check count (seven days
  on the first run); alerted certificates are remembered so a repeat fetch is silent.
  The own-domain query reuses `fetchCertificates(domain.name)`, with its own cursor.
- **Retired domains.** Up to 20 per watched domain, entered on the domain page. A new
  entry is checked on the next cycle; that first check sets its state without an event.

## Storage

New fields only: `Domain.integrity` (last snapshot: RDAP facts, live NS, lame servers,
CAA, chain bases with their verdicts, cert cursor, alerted certificate keys, expiry
stage, findings for the panel), `Domain.integrityExpiryDays` (default 30) and
`Domain.retiredDomains` (`name`, `addedAt`, `state` free/registered/unknown,
`registrar`, `registeredAt`, `checkedAt`). Retired entries are written one by one with a
positional update, so an entry the user adds during a cycle is not lost.

## Interface

- An **Integrity** panel on the domain page (partial `partials/integrity-panel.ejs`):
  expiry date and days left, registrar, transfer lock, DNSSEC, name servers with lame
  ones marked, CAA issuers, chain bases that are free, and plain-language findings.
- A **Retired domains** block in Watch settings (partial `partials/retired-domains.ejs`)
  with add and remove, plus the expiry warning window.
- Routes in a new `routes/integrity.js` under `/domains/:id/…`.
- Event labels and the payload `subject` / `detail` line reach the existing timeline,
  dashboard and `event-subject` partial.

## Not covered

- Subdomain takeover (a CNAME to an unclaimed cloud resource) is a different check: the
  base there (`azurewebsites.net`) is registered.
- `client hold` / `server hold` are not alerted; they are shown in the panel's status list.
- The registrable-base list is a subset of the public suffix list.
- No live RDAP, DNS or CT call was made while building this; all tests are offline.
