# Executive name watch: plan

Spec: `docs/superpowers/specs/2026-11-29-exec-name-watch-design.md`. TDD for each task; gates
(`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`) before the
last commit.

1. **Names** (`app/src/services/people/names.js`, `app/data/people/common-names.json`,
   `app/tests/people-names.test.js`): `fold`, `spellKey`, first-name equivalents, `buildMatcher`,
   `matchDomain`, `matchText`, `isCommon`, `redactNames`, `registrationCandidates`.
2. **Models** (`app/src/models/watchedPerson.js`, `app/src/models/personMatch.js`,
   `app/tests/people-models.test.js`): consent fields required, TTL on `expiresAt`, unique
   `{ personId, source, ref }`.
3. **Service** (`app/src/services/people/index.js`, tests in `app/tests/people-service.test.js`):
   `addPerson` (zod-validated consent), `removePerson` (person and matches), `listPeople`.
4. **Watch run** (`app/src/services/people/watch.js`, `app/tests/people-watch.test.js`): the four
   sources with injected resolver, fetch and cache; brand corroboration; cap; baseline; scope;
   name-free logs.
5. **Retention and scheduler** (`app/src/services/people/retention.js`,
   `app/src/services/people/scheduler.js`, `app/tests/people-retention.test.js`).
6. **UI** (`app/src/routes/people.js`, `app/src/views/settings/people.ejs`,
   `app/src/views/settings/_people-notice.ejs`, `app/src/views/settings/people-notice.ejs`,
   `app/tests/people-routes.test.js`), mount in `app.js`, tab in `_nav.ejs`, models in
   `account.ownedModels`, scheduler in `server.js`.
7. Gates, README line, commit with explicit paths.
