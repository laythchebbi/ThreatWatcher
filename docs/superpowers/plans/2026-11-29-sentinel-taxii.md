# Sentinel and STIX/TAXII feed — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-sentinel-taxii-design.md`. Branch
`claude/f12-sentinel-taxii-a15735`, cut from `features-base`. TDD: each task writes its test
first, sees it fail, then builds. Gates after every task: `npm run lint`, `npm run typecheck`,
`npm test` (app workspace while iterating, root at the end), `npm audit` (0 high or critical).

## Task 1: STIX building blocks

- `app/src/services/intel/stix.js`: `uuidv5(ns, name)`, `TLP_AMBER`, `producerIdentity()`,
  `indicatorFor({ userId, sighting, domain, created, modified, validUntil })`,
  `fingerprint(obj)`, `stixTime(date)`, `CONFIDENCE`, `meetsMin(sev, min)`.
- `app/src/services/intel/stix-validate.js`: `validate(obj) -> string[]` for
  marking-definition, identity, indicator; common property checks (id shape and type prefix,
  RFC 4122 UUID, `spec_version` 2.1, `Z` timestamps with milliseconds, `modified >= created`,
  `confidence` 0..100, `lang`, `object_marking_refs` must include TLP:AMBER except on the
  TLP marking itself), indicator checks (pattern shape for `domain-name:value`, `pattern_type`,
  `valid_until > valid_from`, `indicator_types` from the vocabulary), identity checks.
- Tests `app/tests/intel-stix.test.js`: the RFC 4122 UUIDv5 test vector; stable ids; the
  TLP:AMBER object equals the OASIS text; indicator fields per severity; quote escaping in the
  pattern; validator accepts every built object and rejects each broken variant.

## Task 2: models and sync

- `models/intelFeed.js` (`IntelFeed`, one per user), `models/stixObject.js` (`StixObject`,
  latest version per `{ userId, stixId }`, index `{ userId, dateAdded, stixId }`).
- Register both in `models/index.js`; add both to `ownedModels()` in `services/account.js`.
- `services/intel/feed-sync.js`: `syncFeed(feed, { now })` builds the desired set, writes new
  versions on fingerprint change, expires dropped indicators, prunes expired ones after 30
  days, sets `feed.syncedAt`.
- Tests `app/tests/intel-sync.test.js` (mongodb-memory-server): first sync stores marking,
  identity and the eligible indicators only; a rerun with no change writes nothing; a severity
  change bumps `modified` and `dateAdded`; a dismissal expires; reopening restores; pruning;
  another user's sightings never appear.

## Task 3: Entra token and secret box

- `services/intel/secret-box.js`: `seal(text)`, `open(sealed)` (AES-256-GCM, HKDF key).
- `services/intel/entra-token.js`: `getToken({ tenantId, clientId, clientSecret, scope }, { fetch, now })`
  with a cache; throws `IntelHttpError` with status on failure; never puts the secret in an error.
- Tests: round trip, tamper detection, token form body, cache hit, refresh near expiry, error
  without secret text.

## Task 4: Logs Ingestion client

- `data/sentinel/dcr-stream.json` (stream declaration, columns and types).
- `services/intel/logs-ingestion.js`: `eventRow(event, ctx)`, `batches(rows, { maxBytes, maxRows })`,
  `pushEvents(feed, deps)`.
- Tests with a stub `fetch`: URL, headers, scope; row keys equal the declared columns;
  batches split under 1 MB; cursor advances after 2xx only; 429 keeps the cursor; minimum
  severity filter; payload cap.

## Task 5: STIX upload client

- `services/intel/sentinel-stix.js`: `pushIndicators(feed, deps)`.
- Tests with a stub: URL and api-version, `sourcesystem`, batches of 100, identity first,
  only identity and indicator types, the 200 `errors` list is recorded, 429 and 401 handling,
  invalid objects never sent.

## Task 6: TAXII 2.1 routes

- `routes/taxii.js` mounted at `/taxii2` in `app.js`; `services/intel/feeds.js` for token
  issue, hash and lookup.
- Tests `app/tests/taxii.test.js`: discovery, API root, collections, collection, objects with
  every filter and paging, object by id, versions, manifest, date-added headers, Basic and
  Bearer auth, 401, 404 for another customer's collection, 406, 405, trailing-slash paths,
  envelope validates.

## Task 7: delivery job

- `services/intel/job.js`: `createIntelJob({ intervalMs, fetch })` with `tick()`, `start()`,
  `stop()`; wired in `server.js`.
- Test: one tick syncs and pushes for an enabled feed and skips a disabled one.

## Task 8: settings page

- `routes/feeds.js` mounted at `/settings/feeds`, `views/settings/feeds.ejs`, a "Feeds" tab in
  `views/settings/_nav.ejs`.
- Tests `app/tests/settings-feeds.test.js`: sign-in required; unverified POST blocked; token
  shown once and then only its hint; rotate invalidates the old token; turn off; Sentinel form
  validation (bad GUID, non-Microsoft endpoint, bad DCR id); secret never rendered back; blank
  secret keeps the stored one.

## Task 9: wrap-up

- Root gates, `npm audit`, an offline cross-check of the built objects with the OASIS
  `stix2-validator` in a scratch virtualenv if it installs, README note, commit.
