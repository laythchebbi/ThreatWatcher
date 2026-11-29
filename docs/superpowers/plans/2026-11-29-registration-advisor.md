# Defensive registration advisor — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-registration-advisor-design.md`. Branch
`claude/f14-reg-advisor-fd2c73`, cut from `features-base`. TDD for every task; run the four
gates before each commit with `|| { …; exit 1; }` chains.

## Task 0. Audit floor

`npm audit` on `features-base` reports a high in mongoose 8.24.4. Pin `"mongoose": "8.24.11"`
in `app/package.json` and `backend/package.json` and refresh the root lockfile (cherry-pick of the f01 session commit
c1584ee, shared note `audit-mongoose-2026-11-29.md`), so the lockfile merges cleanly. Own commit.

## Task 1. TLD data

`app/data/phishing-tlds.json`: `{ source, period, readAt, byCount: [20], byScore: [20] }`.
Test: both lists have 20 lower-case entries, no dots, and `com` heads `byCount`.

## Task 2. Ranking module `app/src/services/advisor.js`

Pure functions, no database:

- `fold(label)`: punycode to Unicode, strip accents (NFD), map Cyrillic/Greek lookalikes,
  then `0→o`, `1→l`, `i→l`, `rn→m`, `vv→w`, `cl→d`. Returns `{ skeleton, swaps }`.
- `registrable(name)`: last two labels, or three under a known two-part suffix.
- `tldRisk(tld, ownTld, data)`: `{ value, reason }`.
- `comboWord(label, brandLabel)`: the lure word or null.
- `rankCandidates({ domain, candidates, aiNames, registered, data, limit })`:
  `{ picks, highRisk, considered, excluded }`.
- `unregisteredFilter(sightings)`: the set of names with evidence of registration.
- `registerAiNameSource(fn)`, `collectAiNames(domain)`, `_resetSources()` for tests.

Tests (`app/tests/advisor.test.js`): homoglyph fold (`acme-c0rp`, `acrne-corp`, Cyrillic `а`
in punycode), TLD tiers, combosquat detection, registered and defensive names drop out, AI
names get the bonus and bypass the cut, reasons are words, limit and order, a source that
throws does not break the page.

## Task 3. Route and page

`app/src/routes/advisor.js` (`GET /:id/advisor`, mounted at `/domains` in `app.js`),
`app/src/views/advisor.ejs`, one link in `domain.ejs`. zod schema for `?ai=`.

Tests (`app/tests/advisor-page.test.js`, mongodb-memory-server): owner sees picks and reasons;
another user gets 404; a resolving sighting and a defensive one are not listed; pasted AI names
show with their reason; over-long input is 400; JSON shape; the page has no outbound link.

## Task 4. Gates and commit

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`. Commit with
explicit paths. Hand-over note for #13 in the shared notes folder.
