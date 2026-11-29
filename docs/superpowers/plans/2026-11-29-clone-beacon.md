# Clone beacon — plan

Spec: `docs/superpowers/specs/2026-11-29-clone-beacon-design.md`. TDD for every task:
failing test first, then the code, then `npm run lint && npm run typecheck && npm test`.

## Task 1: Pure pieces

- Create `app/src/services/beacon/classify.js`: `sourceHost(headers) -> string|null`,
  `classify(host, allowedHosts) -> "allowed"|"local"|"benign"|"foreign"|"none"|"invalid"`,
  `normaliseAllowed(lines) -> { ok, hosts } | { ok: false, message }`, `defaultAllowed(name)`.
- Create `app/src/services/beacon/snippets.js`: `snippets(baseUrl, token) -> { img, link, css }`.
- Create `app/src/services/beacon/limits.js`: `windowCounter({ windowMs, max, now })` with a
  sweep of expired keys, and `distinctCounter` for "new hosts per IP per hour".
- Tests: `app/tests/beacon-classify.test.js`, `app/tests/beacon-snippets.test.js`,
  `app/tests/beacon-limits.test.js`.

## Task 2: Models

- Create `app/src/models/beacon.js`, `app/src/models/beaconHit.js`; register in
  `app/src/models/index.js`; add both to `ownedModels()` in `services/account.js`.
- Test: `app/tests/beacon-models.test.js` (unique token, unique domain, unique beacon+host,
  account deletion removes both).

## Task 3: Recording service

- Create `app/src/services/beacon/index.js`: `createBeacon`, `rotateToken`, `setAllowed`,
  `allowHost`, `findByToken` (30 s cache), `recordHit({ token, headers, ip, now })`,
  `flushAllowed()`, `_reset()`.
- Rules from the spec: sighting upsert, critical event, 24 h repeat, dismissed/ignored,
  per-IP and per-beacon limits, daily new-host cap with one flood event, lazy delete when
  the domain is gone.
- Test: `app/tests/beacon-record.test.js` (clock injected).

## Task 4: Endpoint and page

- Create `app/src/routes/beacon.js`: `GET /s/:file` (public) and `/settings/beacon*`
  (signed in). Mount once in `app/src/app.js`.
- Create `app/src/views/settings/beacon.ejs`; add the tab to `views/settings/_nav.ejs`;
  add the `clone_beacon` and `clone_beacon_flood` labels to `lib/view-helpers.js`.
- Test: `app/tests/beacon-route.test.js` (headers, bodies, 404, foreign, allowed,
  no-referrer, rate limit) and `app/tests/settings-beacon.test.js` (auth, create, save
  allowed list, validation error, rotate, allow host, other user's beacon 404, the
  Microsoft 365 note).

## Task 5: Gates and commit

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`. Commit
with explicit paths.
