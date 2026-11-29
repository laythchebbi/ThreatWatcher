# Code-host and package watch — plan

Spec: `docs/superpowers/specs/2026-11-29-code-package-watch-design.md`. TDD for every task: write
the failing test, watch it fail, write the code, watch it pass. Gates at the end: `npm run lint`,
`npm run typecheck`, `npm test`, `npm audit --audit-level=high`.

## Task 1 — name matching (pure)

- Test `app/tests/code-match.test.js`: normalisation (PyPI PEP 503, npm scopes), compact form,
  Damerau-Levenshtein, every match type in the spec table, owned names and accounts skipped,
  4-character terms only as whole tokens, the 30-day bump, no critical.
- Code `app/src/services/codewatch/match.js`: `normalise`, `compact`, `distance`, `matchName`,
  `severityFor`, `pypiCandidates`.

## Task 2 — sources (stubbed fetch)

- Test `app/tests/code-sources.test.js` with a fake `fetchImpl` and unlimited buckets: request
  URLs and query strings per source, result mapping, links built from names, 404 on PyPI means
  absent, other statuses throw, NuGet service index host check, 5 MB cap, label cache hit costs no
  call, bucket `take()` called once per request.
- Code `app/src/services/codewatch/sources.js`; five buckets in `services/watch/providers.js`.

## Task 3 — models and the run

- Test `app/tests/code-watch-run.test.js` (mongodb-memory-server, stub sources): disabled watch
  runs nothing; terms from domains; baseline events flagged; second run silent for known rows and
  loud for new ones; dismissed reopens only on a higher severity; owned accounts skipped; one
  failing source recorded in `lastErrors` while the others still produce; `nextRunAt` moves 24 h;
  scheduler claims only enabled, due rows.
- Code `app/src/models/codeWatch.js`, `app/src/models/codeSighting.js`,
  `app/src/services/codewatch/run.js`, `app/src/services/codewatch/scheduler.js`; start it in
  `server.js`; account deletion covers both collections.

## Task 4 — page and routes

- Test `app/tests/code-watch-page.test.js`: sign-in required; page shows the opt-in form and the
  sidebar entry; saving parses the lists and refuses bad lines with 400; enabling sets `nextRunAt`;
  Run now refused within 10 minutes; Dismiss, Reopen and Ours change state and only for the
  owner's rows; an event label exists for `code_lookalike`.
- Code `app/src/schemas/code-watch.js`, `app/src/routes/code-watch.js`,
  `app/src/views/code-watch.ejs`; mount in `app.js`; nav entry; event label.

## Task 5 — gates and hand-over

Run all four gates, fix, commit with explicit paths, leave a note for sibling sessions in the
shared notes folder.
