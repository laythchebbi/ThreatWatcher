# "Did it reach us?" check — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-reach-check-design.md`. Branch
`claude/f04-reach-check-7e09ca`, cut from `features-base`. TDD: each task writes its failing test
first, then the code, then runs `npm -w app test`. No live Microsoft calls: every test injects a
stub `fetchImpl` or a stub reach source.

## Task 1 — secret box

- Test `tests/secret-box.test.js`: round trip; a different purpose cannot open it; a tampered
  box throws; the box never contains the plaintext; two seals of one value differ.
- Code `src/lib/secret-box.js`: `seal(plain, purpose)`, `open(box, purpose)`, format
  `v1.<iv>.<tag>.<ciphertext>` base64url, key = HKDF-SHA256(SESSION_PASSWORD, purpose).

## Task 2 — models

- `src/models/m365Connection.js`: `{ userId unique, tenantId, clientId, secretBox, secretHint,
clicks, verifiedAt, lastError, lastErrorAt }`.
- `src/models/reachCheck.js`: `{ userId, domainId, sightingId unique, lookalike, status
queued|running|done|failed, requestedAt, startedAt, finishedAt, error, mail{...}, clicks{...} }`.
- Neither goes into `models/index.js` (shared); callers require the file.

## Task 3 — Graph client

- Test `tests/reach-graph.test.js`: token request shape (client credentials, `.default` scope),
  token reused until expiry; 429 with `Retry-After` retried; 401/403 map to error codes; a
  `nextLink` off `graph.microsoft.com` is refused; the secret is in no error message.
- Code `src/services/reach/graph.js`: `createGraphClient(creds, { fetchImpl, now, sleep })`.

## Task 4 — message trace counter

- Test `tests/reach-message-trace.test.js`: nine 10-day slices covering 90 days, start inside
  the limit, end at now; pages followed; sender match on the domain and its subdomains only
  (`evil-acme.com` does not match `acme.com`); distinct recipients; status counts; outbound
  replies; first/last; result holds no address.
- Code `src/services/reach/message-trace.js`: `countMail(graph, domains, opts)`.

## Task 5 — click counter

- Test `tests/reach-clicks.test.js`: KQL contains each domain once, summarises in the tenant,
  30-day window; rows map to per-domain counts; invalid hostnames are refused before any call;
  a 403 or unknown-table 400 returns `available: false` with a code.
- Code `src/services/reach/clicks.js`: `countClicks(graph, domains)`, `isHostname`.

## Task 6 — reach source and runner

- Test `tests/reach-runner.test.js` (mongodb-memory-server): queue is idempotent; one sweep
  serves every queued check of a user; results stored as counts only; a growth in recipients
  or clicks writes one `mail_reached` event, an unchanged re-check writes none; no connection,
  unreadable secret and source errors end as `failed` with a code; clicks failing keeps mail.
- Code `src/services/reach/index.js` (`createGraphReach`, `createStubReach`) and
  `src/services/reach/runner.js` (`requestCheck`, `drain`, `setSourceFactory`).

## Task 7 — routes and views

- Test `tests/reach-routes.test.js`: Settings → Microsoft 365 saves a valid connection (secret
  sealed, page shows only the last four), refuses bad GUIDs, keeps the secret when left blank,
  deletes; test-connection records success or the error; "Check mail" on another user's
  sighting is 404; on one's own it queues and the domain page shows "3 recipients · 1 click"
  after the stub run; without a connection the row links to the settings page.
- Code `src/routes/reach.js`, `views/settings/microsoft.ejs`, `views/partials/reach.ejs`;
  small edits to `app.js`, `routes/domains.js`, `views/domain.ejs`, `views/settings/_nav.ejs`,
  `lib/view-helpers.js`, `services/account.js`.

## Task 8 — gates and commit

- `npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`, each checked
  for a non-zero exit. Commit with explicit paths.
