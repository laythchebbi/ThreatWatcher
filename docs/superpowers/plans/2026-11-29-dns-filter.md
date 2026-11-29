# DNS-filter push: implementation plan

Spec: `docs/superpowers/specs/2026-11-29-dns-filter-design.md`. Branch
`claude/f26-dns-filter-379914`. TDD for every task: write the test, watch it fail, write the
code, watch it pass. All paths below are under `app/`.

## Task 1: guards, config, secrets

- `tests/dnsfilter-guards.test.js`: `normaliseHost`, `isUnder`, `checkHost` (own, partner, both
  directions, public suffix, shared platform, IP, no dot), `validDays`, `validWarnHours`.
- `src/services/dnsfilter/guards.js` (same exports as F03's `services/blocking/guards.js`).
- `src/services/dnsfilter/config.js`: zod over `DNSFILTER_MAX_ACTIVE` (1 to 5000, default 500).
- `tests/dnsfilter-secrets.test.js` and `src/services/dnsfilter/secrets.js`: seal and open,
  tamper fails, label separation.

## Task 2: models and audit

- `src/models/dnsFilterEntry.js`, `dnsFilterConfig.js`, `dnsFilterAudit.js` (not added to
  `models/index.js`, so no shared edit; tests sync their indexes).
- `src/services/dnsfilter/audit.js`: append-only writer.

## Task 3: provider clients against a stubbed `fetch`

- `tests/dnsfilter-providers.test.js`: per vendor, the exact method, URL, headers and body for
  list, add and remove; pagination; 429 and error envelopes; NextDNS errors on HTTP 200;
  Umbrella token reuse and integer ids on delete; id validation refuses path injection.
- `src/services/dnsfilter/providers/{http,cloudflare,umbrella,nextdns,index}.js`.

## Task 4: feeds

- `tests/dnsfilter-feeds.test.js`: RPZ text (SOA, NS, two records per host, sorted, serial from
  last change, nothing pending or expired), Windows JSON (fields, protected list, notAfter).
- `src/services/dnsfilter/feeds.js`.

## Task 5: service and jobs (mongodb-memory-server)

- `tests/dnsfilter-jobs.test.js`: confirm refuses closed sightings, own and partner hosts and a
  second live entry; pending stays out of feeds and APIs; activation re-checks guards; push adds
  to each connected API and marks preexisting values; expiry removes; nightly cleanup removes
  entries whose sighting closed; disconnect removes then forgets; 429 leaves the target pending;
  every step writes an audit row; cap on live entries.
- `src/services/dnsfilter/{service,jobs,mail}.js`.

## Task 6: routes and views

- `tests/dnsfilter-routes.test.js` through the real app: page needs sign-in, confirm page shows
  what and until when, confirm needs the box, cancel, renew, partner list, provider forms never
  echo secrets, feed token shown once, feeds answer 404 on a bad token and serve the zone and
  JSON, the token is not in `originalUrl` after the feed handler.
- `src/routes/dnsfilters.js`, `src/views/dns-filters/{index,confirm}.ejs`.
- Shared edits, one line each: `src/app.js` (mount), `src/nav.js` (sidebar), `src/server.js`
  (start the scheduler).

## Task 7: Windows script and harness

- `scripts/windows-dns/tests/Harness.ps1`: in-memory DNS server, stubbed cmdlets and web call,
  cases for add, remove-left-feed, local expiry with feed down, stale feed, older feed, account
  mismatch, protected domain, foreign policy untouched, `MaxNewPerRun`, `-WhatIf`, two servers.
- `scripts/windows-dns/Sync-ThreatWatcherDnsPolicy.ps1`, `README.md`.
- `tests/dnsfilter-script.test.js`: runs the harness under `pwsh` (skipped when absent) and
  one case on a feed built by `feeds.js`.

## Task 8: gates and hand-over

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`; commit with
explicit paths; leave a note in the shared notes folder for F03.
