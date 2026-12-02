# Mail-ready signals: plan

Spec: `docs/superpowers/specs/2026-11-29-mail-ready-signals-design.md`. TDD: each task writes
its failing test first, then the code, then runs the four gates.

## Tasks

1. **Guarded JSON fetch.** `fetchGuarded(url, opts)` in `app/src/services/watch/http.js`:
   SSRF guard, pinned dispatcher, no redirects, capped body, timeout.
   Test `tests/http-guarded.test.js`: returns status and text through the stub; refuses a host
   that resolves to a private address without calling fetch; does not follow a 302.
2. **Mail signals module.** `app/src/services/watch/mail.js`: `parseSpfSenders`,
   `checkDkim`, `verificationsOf`, `lookupTenant` (bucket `m365`, cache `m365:<name>`),
   `checkMailSignals`, `checkMailBatch`, `isReady`. Add the `m365` bucket to `providers.js`
   and export `parseDmarc` from `posture.js`.
   Test `tests/mail-signals.test.js`: SPF provider includes and null SPF; DKIM key and CNAME
   attribution; `MS=`, Google and `_amazonses` verification; tenant found (200), not found
   (400 AADSTS90002), error (500, not cached); cache hit skips fetch and bucket; invalid
   names never fetch; ready rules.
3. **Severity.** `mail_ready` base high, campaign bump, "can do mail" bump replaces the MX-only
   bump. Test `tests/severity-mail.test.js`.
4. **Diff.** `diffDomain` takes `mail`; stores facts, fires `mail_ready` once, strips the
   transient `campaignSize`, keeps the previous tenant on a lookup error, stale RDAP lowers
   `mail_ready`. Test `tests/diff-mail.test.js`.
5. **Model and cycle.** `Sighting.mail` fields and the partial tenant index; cycle step
   `mail` after pages (due = unchecked or older than 24 h, top 50 by similarity), campaign
   sizes from the account's stored sightings plus this batch. Test `tests/cycle-mail.test.js`
   with mongodb-memory-server: facts stored, `mail_ready` raised, two lookalikes in one
   tenant raise the second to critical, a rerun inside 24 h makes no new tenant fetch.
6. **UI.** `services/campaigns.js` (`campaignsFor(userId)`), the domain route passes
   `campaigns` and a per-lookalike campaign size, `domain.ejs` shows chips, evidence and the
   "Mail campaigns" panel, `view-helpers` gets the `mail_ready` label and provider names.
   Test `tests/domain-page-mail.test.js`.
7. **Gates and commit.** `npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high
   or critical). Commit with explicit paths.

## Changes made during the build

- Task 5: the tenant lookup is gated on a mail record (spec decision 11) after the first cycle
  test run spent minutes waiting on the 30/min bucket; added `m365.skipped`.
- Task 5: lookalikes in the customer's own tenant are set to `ignored` (spec decision 12).
- Task 6 was checked in a browser against a seeded in-memory database on a spare port.

## Shared files touched

`http.js`, `providers.js`, `posture.js` (export only), `severity.js`, `diff.js`, `cycle.js`,
`models/sighting.js`, `routes/domains.js`, `views/domain.ejs`, `lib/view-helpers.js`. Every
change is additive; nothing is renamed or reformatted.
