# Takedown case tracker — implementation plan

**Spec:** `docs/superpowers/specs/2026-11-29-takedown-tracker-design.md` (feature #5).
**Branch:** `claude/f05-takedown-c3a46c`, cut from `features-base`.

## Constraints

- Nothing is sent without a person confirming; tests never reach a real API
  (`channels._setFetch` stub).
- New files first. Shared files get the smallest edit that wires the feature in.
- The four gates green: lint, typecheck, test, `npm audit` with 0 high or critical.

## Tasks

- [x] **1. Case model.** `app/src/models/takedownCase.js` (reports, timeline, removals,
      evidence, attachments for the kit) and `takedownSettings.js`; both in `models/index.js`.
- [x] **2. Case service, TDD.** `app/src/services/takedown/cases.js`: open, prepare, confirm,
      status, removed, escalate, close, reopen, status check, follow-up tick, recurrence tick,
      metrics. Tests: `app/tests/takedown-cases.test.js`.
- [x] **3. Channels, TDD.** `app/src/services/takedown/channels.js` (Netcraft and Cloudflare
      adapters, NetBeacon, APWG and ICANN prepared text) and `report-text.js`. Tests:
      `app/tests/takedown-channels.test.js` (request shape, error paths, text content).
- [x] **4. Ticker.** `app/src/services/takedown/ticker.js`: every 15 minutes, follow-ups then
      recurrence; `unref()`'d timer; started in `server.js`. Tests: `takedown-ticker.test.js`.
- [x] **5. Routes and views.** `app/src/routes/takedowns.js` at `/takedowns`; views in
      `app/src/views/takedowns/`; styles in `app/src/public/css/takedowns.css` (existing
      tokens only, so the contrast test is unaffected). Tests: `takedown-routes.test.js`.
- [x] **6. Wiring in shared files.** `app.js` (mount), `nav.js` (entry), `server.js` (ticker),
      `views/domain.ejs` (Takedown link per sighting), `routes/domains.js` (domain delete
      removes its cases), `services/account.js` (account delete removes cases and settings).
- [x] **7. Gates and commit** with explicit paths.

## Review focus

1. A report leaves without a person: only `confirmReport` submits, only from the confirm
   route, which refuses without `confirm=yes`. Pinned in the route tests.
2. A follow-up fires twice or skips a contact: `followedUpAt` stamp; pinned in case tests.
3. A reopened case keeps stale reports in flight: removal closes the round
   (`resolvedAt`, drafts discarded); pinned by the recurrence test.
4. ICANN filed for a ccTLD or the same day as the registrar report: pinned in case tests.
