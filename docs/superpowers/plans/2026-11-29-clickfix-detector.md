# ClickFix detector plan

Spec: `docs/superpowers/specs/2026-11-29-clickfix-detector-design.md`. TDD, one commit per task.

## Task 1. Fixtures and detector

- Fixtures in `app/tests/fixtures/clickfix/`: fake CAPTCHA with `writeText` and a PowerShell
  line plus Win+R steps; mshta in a hidden textarea with `execCommand("copy")`; French Win+R
  variant; macOS Terminal + `curl | bash`; FileFix (Explorer address bar). Negatives: a real
  reCAPTCHA page with a coupon copy button, an IT help page that explains Win+R with no copy,
  a docs page showing a PowerShell line in a `<pre>` only, the existing marketing and login
  fixtures.
- `app/tests/clickfix.test.js`: positives flag with the right signals and evidence; negatives
  do not; evidence is capped and stripped of control characters; script is never executed
  (a fixture whose script would throw or loop still returns).
- `app/src/services/watch/clickfix.js`.

## Task 2. Wire as a signal

- Tests first: `http.test.js` (page facts carry `clickfix`), `diff-signals.test.js`
  (`page_clickfix` once, critical, not baseline-tagged, not lowered when stale), a model
  round-trip, `view-helpers` label, the domain page line.
- Edit `http.js` `analyse()`, `models/sighting.js`, `diff.js`, `severity.js`,
  `lib/view-helpers.js`, `views/domain.ejs`.

## Task 3. Gates

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`, each checked on
its own exit code.
