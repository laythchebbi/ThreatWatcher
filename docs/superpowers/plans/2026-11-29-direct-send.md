# Direct Send exposure check — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-direct-send-design.md`. Branch
`claude/f15-direct-send-e7101f`, cut from `features-base`. TDD for every task.

## Task 1 — check module

File: `app/src/services/watch/direct-send.js`; test: `app/tests/direct-send.test.js`
(stub resolver and stub fetch, no network).

1. Tests for `isMicrosoftMx`: protection.outlook.com, mx.microsoft, legacy hosts, case and
   trailing dot; a gateway host is false.
2. Tests for `lookupTenant`: 200 with issuer gives `tenant` and the ID; 400 with AADSTS90002
   gives `none`; 500, bad JSON and a thrown fetch give `unknown`; the URL encodes the domain;
   a timeout signal is passed.
3. Tests for `checkDirectSend`: exposed; Microsoft MX clear; mixed MX judged on the most
   preferred; no MX clear; no tenant clear; DMARC reject clear; reject with pct 50 exposed;
   DMARC missing exposed; OIDC failure unknown; DNS failure on MX unknown, unless another
   condition clears it; US government cloud noted.
4. Tests for `directSendFix`: contains `Set-OrganizationConfig -RejectDirectSend $true`, the
   partner connector, the historical search, and the caveats.
5. Implement until green.

## Task 2 — model and cycle

1. `Domain.directSend` subdocument (add-only).
2. Test in `app/tests/cycle-direct-send.test.js`: a cycle stores `directSend`; it is
   refreshed weekly, not each cycle; a failing OIDC call leaves the cycle running and stores
   `unknown`.
3. One fenced step in `cycle.js` after posture.

## Task 3 — domain page

1. Test in `app/tests/direct-send-page.test.js`: an exposed domain shows the flag, the
   `RejectDirectSend` command and the "cannot see" list; a clear domain shows no command; a
   domain not yet checked says so.
2. Partial `partials/direct-send.ejs`, one include in `domain.ejs`, appended CSS.

## Task 4 — gates and hand-over

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high or critical). Mongoose
pinned to 8.24.11 the same way the f01 session did, if the audit still fails on it. Commit
explicit paths. Note for the owner in the shared notes folder.
