# Triage rules and learning from ratings — plan

Spec: `docs/superpowers/specs/2026-11-29-triage-rules-design.md`. TDD for every task: write the
test, watch it fail, write the code, watch it pass. Gates at the end: lint, typecheck, test,
audit (0 high or critical).

## Task 0 — audit pin

- `app/package.json`: `mongoose` 8.24.11; refresh the root lockfile.

## Task 1 — features and model (pure)

- `app/src/services/triage/features.js`: `FEATURES` (key, label), `featuresOf(sighting, domain)`.
- `app/src/services/triage/model.js`: `train(examples)`, `score(model, features)`,
  `explain(...)`, `ready(counts)`.
- Tests: `app/tests/triage-model.test.js` (separable data learns the right sign, balanced
  weights, contributions add up to the logit, too few ratings gives no model, deterministic).

## Task 2 — rules and lists (pure)

- `app/src/services/triage/rules.js`: `ruleSchema` (zod), `matchRule`, `matchList`,
  `firstMatch`.
- `app/src/services/triage/import.js`: `parseDomainList(text, defaultKind)`.
- Tests: `app/tests/triage-rules.test.js`, `app/tests/triage-import.test.js`.

## Task 3 — models and the cycle hook

- New models `rating.js`, `triageRule.js`, `listedDomain.js`, `triageModel.js`; register in
  `models/index.js`; add to `ownedModels()` in `services/account.js`; `Sighting.suppressed`.
- `app/src/services/triage/apply.js`: `applyTriage`, `hideMatching`, `releaseRule`,
  `releaseListed`, `previewRule`.
- `app/src/services/triage/ratings.js`: `rate`, `unrate`, `retrain`, `scoreOpen`.
- `cycle.js`: run `applyTriage` after `diffDomain` inside `step()`.
- Tests: `app/tests/triage-apply.test.js` (db), one cycle test that a rule hides a new
  lookalike and drops its events.

## Task 4 — routes and UI

- `app/src/routes/triage.js` mounted at `/triage`; `app/src/views/triage.ejs`,
  `triage-preview.ejs`; `public/js/triage.js` (file picker into the import textarea);
  nav entry "Triage".
- Tests: `app/tests/triage-routes.test.js` (auth, ownership 404, rate and clear, preview,
  save and delete rule, import, model explanation rendered).

## Task 5 — gates and commit

Explicit paths only.
